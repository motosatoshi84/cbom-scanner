#!/usr/bin/env bash
# Orchestrates the full pipeline: cdxgen + cbomkit-theia (single container),
# sonar-scanner against the SonarQube+sonar-cryptography service, then
# merges all three CBOM outputs into one deduped inventory.
#
# Usage: ./run-pipeline.sh /path/to/source [output_dir]
set -euo pipefail

SCAN_DIR="${1:?usage: run-pipeline.sh <scan-dir> [output-dir]}"
SCAN_DIR="$(cd "$SCAN_DIR" && pwd)"
OUTPUT_DIR="${2:-output}"
mkdir -p "$OUTPUT_DIR"
# docker run -v requires an absolute host path; a relative one is silently
# treated as a named volume instead of a bind mount to this directory.
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
NETWORK="cbom-scanner_default"
PROJECT_KEY="$(basename "$SCAN_DIR")"
SCAN_TMP_DIR="$(pwd)/.scan-tmp"

# Runs on any exit - success, failure, or interruption - so a killed or
# failed run never leaves a source copy behind.
trap 'rm -rf "$SCAN_TMP_DIR"' EXIT

echo "==> [1/6] Starting SonarQube stack"
docker compose up -d sonarqube-db sonarqube

echo "==> [2/6] Bootstrapping SonarQube (idempotent)"
BOOTSTRAP_OUT="$(./sonarqube-bootstrap.sh)"
echo "$BOOTSTRAP_OUT" | grep -v '^SONAR_TOKEN='
SONAR_TOKEN="$(echo "$BOOTSTRAP_OUT" | grep '^SONAR_TOKEN=' | cut -d= -f2)"

echo "==> [3/6] Running cdxgen + cbomkit-theia"
if docker run --rm \
  -v "$SCAN_DIR":/workspace:ro \
  -v "$OUTPUT_DIR":/output \
  cbom-scanner:local; then
  :
else
  echo "warning: cdxgen+cbomkit-theia container failed - continuing to sonar-scanner regardless" >&2
fi

echo "==> [4/6] Running sonar-scanner (sonar-cryptography)"
# Scratch dir must live under this project (which Colima/Docker Desktop
# share with the VM) rather than system mktemp: on macOS that resolves to
# /var/folders/..., which is NOT visible inside the VM, so a bind mount of
# it would appear empty to the container (same class of bug the original
# /tmp mount had).
SONAR_WORK_DIR="$SCAN_TMP_DIR/src"
mkdir -p "$SONAR_WORK_DIR"
cp -a "$SCAN_DIR/." "$SONAR_WORK_DIR/"
# sonar-scanner-cli runs as a non-root UID (1000) inside its container.
# On native Linux Docker (e.g. GitHub Actions runners) the copied files
# keep whatever restrictive permissions the checkout had, which usually
# doesn't include write access for UID 1000 - it writes cbom.json here,
# so without this the plugin silently fails to write its output (logs
# "Could not write CBOM file" immediately followed by a misleading
# "successfully generated" line). macOS/Colima's more permissive
# filesystem sharing masks this locally, which is why it wasn't caught
# until running on an actual Linux CI runner. This is a throwaway
# scratch copy, not the original source, so opening permissions wide is
# safe.
chmod -R a+rwX "$SONAR_WORK_DIR"

# SonarQube's Java analyzer needs compiled classes (unlike the Python/JS/Go
# analyzers, which work on raw source) - without sonar.java.binaries it
# throws AnalysisException and fails the ENTIRE scan, not just Java, since
# the whole analysis report is submitted as one unit. Best-effort compile
# any Maven module found so Java (and every other language in the same
# scan) still gets analyzed.
JAVA_BINARIES=""
POM_DIRS="$(find "$SONAR_WORK_DIR" -name pom.xml -not -path '*/target/*' -exec dirname {} \;)"
if [[ -n "$POM_DIRS" ]]; then
  echo "==> Compiling Java module(s) so sonar-java has classes to analyze"
  while IFS= read -r pom_dir; do
    rel="${pom_dir#"$SONAR_WORK_DIR"/}"
    [[ "$rel" == "$SONAR_WORK_DIR" ]] && rel="."
    echo "  - mvn compile in ${rel}"
    # maven:3.9-eclipse-temurin-21, pinned by digest
    if docker run --rm -v "$SONAR_WORK_DIR":/src -w "/src/${rel}" \
        maven@sha256:c07f7ccfb8ca6c9fa29ee523f00afa7d2ca6132c92f8652c4aebb5ee3491f502 \
        mvn -q -B -DskipTests compile > "$OUTPUT_DIR/maven-$(basename "$pom_dir").log" 2>&1; then
      if [[ -d "${pom_dir}/target/classes" ]]; then
        bin_path="${rel}/target/classes"
        [[ "$rel" == "." ]] && bin_path="target/classes"
        JAVA_BINARIES="${JAVA_BINARIES:+${JAVA_BINARIES},}${bin_path}"
      fi
    else
      echo "warning: mvn compile failed for ${rel}, see maven-$(basename "$pom_dir").log - Java analysis may fail" >&2
    fi
  done <<< "$POM_DIRS"
fi

SONAR_ARGS=(-Dsonar.projectKey="${PROJECT_KEY}" -Dsonar.sources=.)
[[ -n "$JAVA_BINARIES" ]] && SONAR_ARGS+=(-Dsonar.java.binaries="${JAVA_BINARIES}")

# A scanner failure (e.g. an unrelated language sensor error) must not take
# down results the other two tools already produced successfully - only
# the merge step below decides what's usable, based on which files exist.
if docker run --rm \
  --network "$NETWORK" \
  -v "$SONAR_WORK_DIR":/usr/src \
  -e SONAR_HOST_URL="http://sonarqube:9000" \
  -e SONAR_TOKEN="$SONAR_TOKEN" \
  sonarsource/sonar-scanner-cli@sha256:23ca0f137965d9dff2198074043fd48d386280bc5d0ccac8c8349cea4cf096a9 \
  "${SONAR_ARGS[@]}"; then
  :
else
  echo "warning: sonar-scanner run failed - continuing with whichever sources succeeded" >&2
fi

if [[ -f "$SONAR_WORK_DIR/cbom.json" ]]; then
  cp "$SONAR_WORK_DIR/cbom.json" "$OUTPUT_DIR/sonar-cbom.json"
else
  echo "warning: sonar-cryptography did not produce cbom.json (no crypto assets found, or scan failed)" >&2
fi

echo "==> [5/6] Merging results"
MERGE_ARGS=(-i cdxgen "$OUTPUT_DIR/cdxgen-cbom.json")
[[ -f "$OUTPUT_DIR/theia-dir-cbom.json" ]] && MERGE_ARGS+=(-i cbomkit-theia "$OUTPUT_DIR/theia-dir-cbom.json")
[[ -f "$OUTPUT_DIR/sonar-cbom.json" ]] && MERGE_ARGS+=(-i sonar-cryptography "$OUTPUT_DIR/sonar-cbom.json")

python3 merge_cbom.py "${MERGE_ARGS[@]}" -o "$OUTPUT_DIR/merged-cbom.json"
echo "==> Done: $OUTPUT_DIR/merged-cbom.json"

echo "==> [6/6] Uploading merged CBOM to CBOMkit (viewer/storage, best-effort)"
CBOMKIT_URL="${CBOMKIT_URL:-http://localhost:8081}"
if curl -sf -o /dev/null "${CBOMKIT_URL}/api"; then
  status=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
    "${CBOMKIT_URL}/api/v1/cbom/${PROJECT_KEY}" \
    -H "Content-Type: application/json" \
    --data-binary "@${OUTPUT_DIR}/merged-cbom.json")
  if [[ "$status" == "200" ]]; then
    echo "==> Uploaded to CBOMkit: ${CBOMKIT_URL} (project '${PROJECT_KEY}')"
  else
    echo "warning: CBOMkit upload returned HTTP $status" >&2
  fi
else
  echo "note: CBOMkit not reachable at ${CBOMKIT_URL}, skipping upload (start it with: docker compose up -d cbomkit-db cbomkit-backend cbomkit-frontend)" >&2
fi

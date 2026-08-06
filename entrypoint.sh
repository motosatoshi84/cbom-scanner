#!/usr/bin/env bash
set -euo pipefail

SCAN_DIR="${SCAN_DIR:-/workspace}"
OUTPUT_DIR="${OUTPUT_DIR:-/output}"
IMAGE_REF="${IMAGE_REF:-}"

mkdir -p "$OUTPUT_DIR"

# SCAN_DIR is typically bind-mounted read-only from the host for safety.
# cdxgen needs to write (npm install, lockfile generation, etc.) so scan a
# writable scratch copy instead of the mount itself.
WORK_DIR="$(mktemp -d)/src"
mkdir -p "$WORK_DIR"
cp -a "$SCAN_DIR/." "$WORK_DIR/"

echo "==> [1/3] Running cdxgen against $SCAN_DIR"
MERGE_ARGS=()
if cdxgen --include-crypto --evidence --deep -o "$OUTPUT_DIR/cdxgen-cbom.json" "$WORK_DIR"; then
  MERGE_ARGS+=(-i cdxgen "$OUTPUT_DIR/cdxgen-cbom.json")
else
  echo "warning: cdxgen failed - continuing so cbomkit-theia's results aren't lost too" >&2
fi

echo "==> [2/3] Running cbomkit-theia against $SCAN_DIR"
if cbomkit-theia dir "$WORK_DIR" > "$OUTPUT_DIR/theia-dir-cbom.json" 2>"$OUTPUT_DIR/theia-dir.log"; then
  MERGE_ARGS+=(-i cbomkit-theia "$OUTPUT_DIR/theia-dir-cbom.json")
else
  echo "warning: cbomkit-theia dir scan failed, see theia-dir.log" >&2
fi

if [[ -n "$IMAGE_REF" ]]; then
  if [[ -S /var/run/docker.sock ]] || [[ -n "${DOCKER_HOST:-}" ]]; then
    echo "==> Running cbomkit-theia against image $IMAGE_REF"
    if cbomkit-theia image "$IMAGE_REF" > "$OUTPUT_DIR/theia-image-cbom.json" 2>"$OUTPUT_DIR/theia-image.log"; then
      MERGE_ARGS+=(-i cbomkit-theia-image "$OUTPUT_DIR/theia-image-cbom.json")
    else
      echo "warning: cbomkit-theia image scan failed, see theia-image.log" >&2
    fi
  else
    echo "warning: IMAGE_REF set but no docker socket available (mount /var/run/docker.sock or set DOCKER_HOST) - skipping image scan" >&2
  fi
fi

if [[ ${#MERGE_ARGS[@]} -eq 0 ]]; then
  echo "error: both cdxgen and cbomkit-theia failed - nothing to merge" >&2
  exit 1
fi

echo "==> [3/3] Merging and deduping results"
# Named distinctly from run-pipeline.sh's final merged-cbom.json: this is
# only the cdxgen+theia partial merge, not the full multi-tool result.
python3 /app/merge_cbom.py "${MERGE_ARGS[@]}" -o "$OUTPUT_DIR/cdxgen-theia-merged.json"

echo "==> Done. Partial merge (cdxgen+theia) at $OUTPUT_DIR/cdxgen-theia-merged.json"

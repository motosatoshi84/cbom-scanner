# cbom-scanner

Generates a deduplicated Cryptography Bill of Materials (CBOM) for a codebase by combining four
independent open-source tools, then makes the result browsable.

## Why four tools

No single open-source CBOM tool is both broad (many languages) and precise (algorithm-level
detection with exact source locations). Each tool here covers a different gap:

| Tool | Covers | Gap it fills |
|---|---|---|
| [cdxgen](https://github.com/CycloneDX/cdxgen) | Source + dependencies, many languages | Broad coverage, hash/library detection |
| [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) | Certificates, secrets, OpenSSL configs | Crypto *artifacts*, not source calls |
| [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) (via SonarQube) | Java/Python/Go algorithm calls | Precise, line-level algorithm detection cdxgen misses |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | - | Post-merge viewer/dashboard, not a scan source |

Testing against a real mixed-language repo confirmed this isn't redundant: cdxgen alone caught
only hash-function calls (e.g. SHA-256), while sonar-cryptography caught the AES/RSA/ECDSA usage
cdxgen missed. `merge_cbom.py` combines both, deduping by cryptographic properties (not by tool or
file location), and keeps every source location as provenance.

## Architecture

```
                cdxgen ──┐
                          ├─→ merge_cbom.py ─→ merged-cbom.json ─→ CBOMkit (viewer)
    cbomkit-theia ────────┤
                          │
sonar-cryptography ───────┘
   (via SonarQube)
```

`run-pipeline.sh` orchestrates all of it: starts SonarQube, activates the sonar-cryptography
Inventory rules (inactive by default - see Known limitations), runs cdxgen+cbomkit-theia in one
container, runs sonar-scanner, merges everything, and uploads the result to CBOMkit if it's
running.

This is built for the **self-contained, ephemeral-per-run model**: every CI run stands up its own
SonarQube + CBOMkit from scratch and (ideally) tears them down after. No shared infrastructure to
host or secure. Tradeoff: slower per-run (SonarQube alone takes ~1-2 min to become healthy), and
CBOMkit's history/dashboard resets every run unless you keep its database volume around across
runs. If you'd rather point at one persistent, shared SonarQube/CBOMkit instance instead, see
"Persistent instances" below.

## Prerequisites

- Docker with `docker compose` v2 (`docker compose version` should work)
- ~10GB free disk for images/build cache on first run

## Quick start

```bash
docker build -t cbom-scanner:local .
docker compose build sonarqube
./run-pipeline.sh /path/to/your/source output
```

Result: `output/merged-cbom.json`. Also produced along the way: `output/cdxgen-cbom.json`,
`output/theia-dir-cbom.json`, `output/sonar-cbom.json` (the raw per-tool outputs, useful for
debugging), and a CBOMkit upload if `cbomkit-backend` is running.

To also bring up the CBOMkit dashboard (`http://localhost:8001`):

```bash
docker compose up -d cbomkit-db cbomkit-backend cbomkit-frontend
```

## CI/CD

See [`.github/workflows/cbom-scan.yml`](.github/workflows/cbom-scan.yml) for a working GitHub
Actions example. The same three steps (build images → `./run-pipeline.sh` → archive
`merged-cbom.json`) translate directly to GitLab CI, Jenkins, or any CI system that can run Docker
- swap the step syntax, keep the commands.

Point `SCAN_DIR` (the first argument to `run-pipeline.sh`) at your actual application source, not
the whole repo checkout if `cbom-scanner/` is vendored inside it as a subdirectory - otherwise
you'll scan the tooling itself too.

## Configuration

Copy `.env.example` to `.env` and edit as needed. Covers: database credentials, SonarQube admin
bootstrap credentials, JVM heap sizes (defaults assume a ~7GB+ RAM CI runner; lower them for
constrained dev machines), and admin-password rotation. See the comments in `.env.example` for
details on each.

## Persistent instances

To point at an existing, persistent SonarQube/CBOMkit instead of the ephemeral stack this repo
brings up: set `SONAR_URL` and `CBOMKIT_URL` env vars, and run `sonarqube-bootstrap.sh` once
against that instance (store its output token as a CI secret) instead of every run. This isn't
wired up as a toggle in `run-pipeline.sh` yet - the script currently assumes the local
`docker compose` stack; adapting it to skip the `docker compose up sonarqube` step and take
`SONAR_HOST_URL`/`SONAR_TOKEN` as pre-supplied secrets is the next step if you need this.

## Known limitations

- **CBOMkit's compliance-check UI is broken (upstream bug, not ours).** Its built-in
  `BasicQuantumSafeComplianceService` throws a `NullPointerException` on any CBOM check - confirmed
  by reading its source and reproducing the crash on both our data and CBOMkit's own
  self-generated scans. A proper fix exists (`opa/policies/quantum_safe.rego`, written and tested
  working standalone against OPA directly) but CBOMkit's OPA integration code isn't in any
  published image yet (verified: it's on the `main` branch on GitHub, not in the `2.2.0` release we
  run). The `opa` service and related env vars in `docker-compose.yml` are inert until CBOMkit
  ships that feature - documented inline where they're defined.
- **sonar-cryptography's Inventory rules are not active by default.** `sonarqube-bootstrap.sh`
  handles this (copies the built-in profile, activates the rule, sets it as default) - if you
  bypass the bootstrap script, compliance results will silently be empty.
- **SonarQube's Java analyzer needs compiled classes.** `run-pipeline.sh` best-effort compiles any
  Maven module it finds before scanning; Gradle projects aren't handled yet. Without compiled
  classes, Java analysis fails - and because SonarQube submits one combined analysis report, that
  failure blocks results for *every* language in that scan, not just Java. `run-pipeline.sh`
  compiles first specifically to avoid this.
- **cdxgen's algorithm-level detection is real but shallow.** It reliably catches hash-function
  calls and library-level dependencies, but missed AES/RSA primitive usage in testing that
  sonar-cryptography caught. This is why the merge across tools matters - no single tool here is
  a complete CBOM on its own.
- **`cbomkit-theia`'s `dir` scan doesn't look at source code algorithm calls at all** - its four
  plugins look for certificate files, secrets, OpenSSL configs, and problematic CAs. In this
  pipeline it's adding cert/secret/key-file coverage, not algorithm coverage.

## Repo layout

```
Dockerfile                 cdxgen + cbomkit-theia, single image
entrypoint.sh               orchestrates that image's two tools + partial merge
sonarqube/Dockerfile         SonarQube + sonar-cryptography plugin
sonarqube-bootstrap.sh      activates Inventory rules, issues a scan token (idempotent)
docker-compose.yml          the full service stack
run-pipeline.sh             top-level orchestrator - the thing you actually run
merge_cbom.py               dedup/merge logic across all tool outputs
opa/policies/quantum_safe.rego   tested-working compliance policy, not yet usable (see above)
.github/workflows/cbom-scan.yml  CI example
test-fixtures/               small example project for trying the pipeline out
```

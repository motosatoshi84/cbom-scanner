#!/usr/bin/env bash
# One-time (idempotent) setup for a fresh SonarQube instance:
#   - activates the sonar-cryptography "Inventory" rule per language, since
#     it is NOT active in the built-in "Sonar way" profile by default
#   - issues an auth token for the scanner to use
#
# SECURITY NOTE: this uses SonarQube's default admin/admin credentials by
# default, appropriate for the ephemeral-per-CI-run model this pipeline is
# built for (ADR: ephemeral, ADR: self-contained). Override
# SONARQUBE_ADMIN_USER / SONARQUBE_ADMIN_PASSWORD for a dedicated service
# account instead. Set ROTATE_ADMIN_PASSWORD=true to have this script
# rotate away from the default password once it's done needing it - only
# do this if you're certain this instance's volumes get torn down and
# recreated fresh every run: rotating breaks re-running this script a
# second time against the SAME instance, since the new password is
# intentionally discarded, not handed back.
set -euo pipefail

SONAR_URL="${SONAR_URL:-http://localhost:9000}"
SONARQUBE_ADMIN_USER="${SONARQUBE_ADMIN_USER:-admin}"
SONARQUBE_ADMIN_PASSWORD="${SONARQUBE_ADMIN_PASSWORD:-admin}"
TOKEN_NAME="${TOKEN_NAME:-cbom-scanner-ci}"
ROTATE_ADMIN_PASSWORD="${ROTATE_ADMIN_PASSWORD:-false}"
AUTH=(-u "${SONARQUBE_ADMIN_USER}:${SONARQUBE_ADMIN_PASSWORD}")

echo "==> Waiting for SonarQube at $SONAR_URL to be UP"
for i in $(seq 1 60); do
  status=$(curl -s "${SONAR_URL}/api/system/status" | python3 -c "import json,sys; print(json.load(sys.stdin).get('status',''))" 2>/dev/null || true)
  if [[ "$status" == "UP" ]]; then
    echo "==> SonarQube is UP"
    break
  fi
  sleep 5
  if [[ "$i" == 60 ]]; then
    echo "error: SonarQube did not become UP in time" >&2
    exit 1
  fi
done

# Parallel arrays instead of an associative array: macOS ships bash 3.2,
# which predates `declare -A` support, and CI runners shouldn't be assumed
# to have a newer bash either.
LANGS=(py java go)
RULES=("sonar-python-crypto:Inventory" "sonar-java-crypto:Inventory" "sonar-go-crypto:Inventory")

for idx in "${!LANGS[@]}"; do
  lang="${LANGS[$idx]}"
  rule="${RULES[$idx]}"
  profile_name="CBOM Scanner - ${lang}"

  existing_key=$(curl -s "${AUTH[@]}" "${SONAR_URL}/api/qualityprofiles/search?language=${lang}" \
    | python3 -c "
import json, sys
d = json.load(sys.stdin)
for p in d['profiles']:
    if p['name'] == '${profile_name}':
        print(p['key'])
        break
")

  if [[ -z "$existing_key" ]]; then
    echo "==> [$lang] Creating profile '$profile_name' from built-in 'Sonar way'"
    builtin_key=$(curl -s "${AUTH[@]}" "${SONAR_URL}/api/qualityprofiles/search?language=${lang}" \
      | python3 -c "
import json, sys
d = json.load(sys.stdin)
for p in d['profiles']:
    if p['name'] == 'Sonar way':
        print(p['key'])
        break
")
    existing_key=$(curl -s "${AUTH[@]}" -X POST "${SONAR_URL}/api/qualityprofiles/copy" \
      -d "fromKey=${builtin_key}" -d "toName=${profile_name}" \
      | python3 -c "import json,sys; print(json.load(sys.stdin)['key'])")
  else
    echo "==> [$lang] Profile '$profile_name' already exists, reusing"
  fi

  echo "==> [$lang] Activating rule $rule"
  curl -s "${AUTH[@]}" -X POST "${SONAR_URL}/api/qualityprofiles/activate_rule" \
    -d "key=${existing_key}" -d "rule=${rule}" > /dev/null || true

  echo "==> [$lang] Setting '$profile_name' as default"
  curl -s "${AUTH[@]}" -X POST "${SONAR_URL}/api/qualityprofiles/set_default" \
    -d "qualityProfile=${profile_name}" -d "language=${lang}" > /dev/null
done

echo "==> Reissuing scanner token '$TOKEN_NAME'"
curl -s "${AUTH[@]}" -X POST "${SONAR_URL}/api/user_tokens/revoke" -d "name=${TOKEN_NAME}" > /dev/null || true
TOKEN=$(curl -s "${AUTH[@]}" -X POST "${SONAR_URL}/api/user_tokens/generate" -d "name=${TOKEN_NAME}" \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['token'])")

# Opt-in defense-in-depth: rotate away from the SonarQube-shipped default
# password once we're done needing it. Off by default - see the note at
# the top of this file about why this isn't safe to enable unconditionally.
if [[ "$ROTATE_ADMIN_PASSWORD" == "true" && "$SONARQUBE_ADMIN_PASSWORD" == "admin" ]]; then
  echo "==> Rotating default admin password"
  NEW_PASSWORD="$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")"
  curl -s "${AUTH[@]}" -X POST "${SONAR_URL}/api/users/change_password" \
    -d "login=${SONARQUBE_ADMIN_USER}" -d "previousPassword=${SONARQUBE_ADMIN_PASSWORD}" -d "password=${NEW_PASSWORD}" \
    > /dev/null
  # Not printed anywhere, including logs - this instance is torn down after
  # the run, so the new password is intentionally discarded, not handed back.
fi

echo "==> Bootstrap complete"
echo "SONAR_TOKEN=${TOKEN}"

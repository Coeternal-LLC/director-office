#!/usr/bin/env bash
# One read-only observation. A workflow may repeat it without redeploying.
set -euo pipefail
[[ ${EXPECTED_APP:?} =~ ^[a-f0-9]{40}$ && ${EXPECTED_COMPOSE:?} =~ ^[a-f0-9]{64}$ ]]
[[ ${HEALTH_URL:?} == "https://$EXPECTED_APP-8080."*/health ]]
fetch() { curl -qfs --max-time 10 --max-filesize 2097152 "$1"; }
fetch "$HEALTH_URL" | jq -es --arg v "${EXPECTED_VERSION:?}" '
  length==1 and (.[0] | .ok == true and .version == $v)
' >/dev/null 2>&1
fetch "${HEALTH_URL%/health}/identity" | jq -es --arg app "$EXPECTED_APP" --arg hash "$EXPECTED_COMPOSE" '
  length==1 and (.[0] | .startup_error == null and .attest_error == null and
   .app.in_tee == true and .app.error == null and .app.app_id == $app and
   (.app.compose_hash | ascii_downcase | sub("^0x";"")) == $hash)
' >/dev/null 2>&1

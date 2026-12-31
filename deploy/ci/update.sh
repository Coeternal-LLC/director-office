#!/usr/bin/env bash
# Only update an existing, pinned app. No provisioning fallback on a failed
# lookup, missing target or ambiguous provider response.
set -euo pipefail
umask 077
case ${CVM:?} in
  director-office) app=3e3b98d2063fe0568e0ad99763e49527023dac72 ;;
  director-office-staging) app=deefd97fe8236f7f3f67b8e239aef8c36af8b494 ;;
  *) echo "::error::unknown deployment target"; exit 1 ;;
esac
phala=deploy/ci/node_modules/.bin/phala
tmp=$(mktemp -d "${RUNNER_TEMP:?}/office-deploy.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
fail() { echo "::error::$1" >&2; exit 1; }

# Do not pass the Office's credentials to unrelated subprocesses.
names=(MODEL_API_KEY MANAGER_API_KEY AUDITOR_API_KEY PHALA_READ_API_KEY GITHUB_READ_TOKEN CLOUDFLARE_AUDIT_TOKEN
  TEST_SHIP_TO PRINTIFY_API_TOKEN COMPUTER_TOKEN CARDS_CANCEL_URL CARDS_PRICES CARDS_PRINT CARDS_SHIPPING_RATES
  CARDS_SUCCESS_URL STRIPE_SECRET_KEY STRIPE_WEBHOOK_SECRET)
export -n "${names[@]}" PRIVATE_KEY STAGING_CLAUDE_TRIGGER_TOKEN
[[ -n ${PHALA_CLOUD_API_KEY:-} ]] || fail 'missing environment-specific provider credential'
if [[ $CVM == director-office-staging ]]; then
  COMPOSE=staging-compose.yml
  DIGEST=${STAGING_DIGEST:?}
  [[ -n ${STAGING_CLAUDE_TRIGGER_TOKEN:-} && $STAGING_CLAUDE_TRIGGER_TOKEN != *[[:space:]]* ]] || fail 'missing staging caller'
  caller=$(printf %s "$STAGING_CLAUDE_TRIGGER_TOKEN" | shasum -a 256 | cut -d ' ' -f1)
  unset STAGING_CLAUDE_TRIGGER_TOKEN
  [[ $(grep -c 'TRIGGER_TOKENS_SHA256:' "$COMPOSE") == 1 ]] && ! grep -Fqi "$caller" "$COMPOSE" ||
    fail 'missing caller map or reuse of a production caller'
  # Replace the complete production map. The only caller for staging is its own.
  sed "s/^      TRIGGER_TOKENS_SHA256: .*/      TRIGGER_TOKENS_SHA256: '{\"claude\":\"$caller\"}'/" "$COMPOSE" >"$tmp/isolated.yml"
  grep -Fxq "      TRIGGER_TOKENS_SHA256: '{\"claude\":\"$caller\"}'" "$tmp/isolated.yml" ||
    fail 'unexpected staging caller configuration'
  COMPOSE="$tmp/isolated.yml"
fi
[[ ${DIGEST:-} =~ ^sha256:[0-9a-f]{64}$ && $(grep -c '^[[:space:]]*image:' "${COMPOSE:?}") == 1 ]] &&
  grep -Fxq "    image: ghcr.io/coeternal-llc/director-office@$DIGEST" "$COMPOSE" || fail 'unexpected compose image'

status() {
  "$phala" cvms get "app_$app" "$@" --json >"$tmp/info" 2>"$tmp/err" &&
    jq -ers --arg id "$app" --arg name "$CVM" '
      select(length == 1) | .[0] | select(.success == true and .app_id == $id and .name == $name) | .status
    ' "$tmp/info" 2>/dev/null
}
state=$(status) || fail 'cannot verify pinned CVM'
if [[ $CVM == director-office-staging ]]; then
  if [[ $state == stopped ]]; then
    PHALA="$phala" ops/staging-power/staging.sh start
    state=$(status) || fail 'cannot verify staging after start'
  fi
  [[ $state == running ]] || fail 'staging unavailable'
  # The CLI reads one variable per line. Reject embedded line breaks.
  {
    echo 'TRIGGER_TOKEN='
    if [[ -n ${STRIPE_SECRET_KEY:-} ]]; then echo 'CARDS=sandbox'; else echo 'CARDS='; fi
    for name in "${names[@]}"; do
      value=${!name-}
      [[ $value != *$'\n'* && $value != *$'\r'* ]] || fail 'invalid multiline staging value'
      if [[ $name == TEST_SHIP_TO ]]; then
        [[ $value != *"'"* ]] || fail 'escape apostrophes in address JSON as Unicode'
        value="'$value'"
      fi
      printf '%s=%s\n' "$name" "$value"
    done
  } >"$tmp/staging.env"
  flags=(-c "$COMPOSE" -e "$tmp/staging.env" --timeout 600)
else
  [[ $state == running ]] || fail 'production unavailable'
  # The pinned CLI consumes the update signer through this argument.
  flags=(-c "${COMPOSE:?}" --private-key "${PRIVATE_KEY:?}" --timeout 300)
fi
"$phala" deploy --cvm-id "app_$app" "${flags[@]}" --wait --json >"$tmp/result" 2>"$tmp/err" ||
  fail 'provider update unconfirmed; inspect the pinned app before retrying'
jq -es --arg id "$app" '
  length == 1 and (.[0] | .success == true and (has("error") | not) and ((.app_id // $id) == $id))
' "$tmp/result" >/dev/null 2>&1 || fail 'provider did not confirm the update'
[[ $(status --include-compose) == running ]] || fail 'cannot verify running target after update'

# Dstack hashes an application envelope. Never substitute the raw YAML
# digest. Bind the provider's hash to the exact file in both readbacks.
"$phala" cvms attestation "app_$app" --json >"$tmp/attestation" 2>"$tmp/err" ||
  fail 'provider attestation unavailable; inspect the update before retrying'
compose=$(jq -ers --rawfile yaml "$COMPOSE" '
  def digest: ascii_downcase | sub("^0x";"") | select(test("^[a-f0-9]{64}$") and . != ("0"*64));
  def document: (if type=="string" then fromjson else . end) |
    type == "object" and (.runner // "docker-compose") == "docker-compose" and .docker_compose_file == $yaml;
  select(length == 3) | .[0] as $result | .[1] as $info | .[2] as $att |
  ($info.compose_hash | digest) as $hash |
  select($info.in_progress != true and ($info.compose_file | document) and
    ($result.compose_hash == null or ($result.compose_hash | digest) == $hash) and
    $att.success == true and $att.is_online == true and ($att.error // "") == "" and
    ($att.tcb_info.app_compose | document)) | $hash
' "$tmp/result" "$tmp/info" "$tmp/attestation" 2>/dev/null) ||
  fail 'compose readbacks missing or inconsistent; inspect the update before retrying'
printf 'app=%s\ncompose=%s\n' "$app" "$compose" >> "${GITHUB_OUTPUT:?}"
printf 'Provider app %s, compose %s, YAML SHA-256 %s\n' "$app" "$compose" "$(shasum -a 256 "$COMPOSE" | cut -d' ' -f1)" >> "${GITHUB_STEP_SUMMARY:?}"

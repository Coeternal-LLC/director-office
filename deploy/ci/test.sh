#!/usr/bin/env bash
# No provider, credentials, installed CLI, network or real compose file.
set -euo pipefail
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
mkdir -p "$t/deploy/ci/node_modules/.bin" "$t/ops/staging-power" "$t/private"
cp "$(dirname "$0")"/{health,update}.sh "$t/"
cd "$t"
cat > deploy/ci/node_modules/.bin/phala <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ -z ${PRIVATE_KEY:-} && -z ${MODEL_API_KEY:-} && -z ${STRIPE_SECRET_KEY:-} && -z ${STAGING_CLAUDE_TRIGGER_TOKEN:-} ]]
echo 'sensitive diagnostics' >&2
if [[ $CVM == director-office ]]; then id=3e3b98d2063fe0568e0ad99763e49527023dac72
else id=deefd97fe8236f7f3f67b8e239aef8c36af8b494; fi
if [[ $1 == cvms ]]; then
  if [[ $2 == attestation ]]; then
    [[ $* == "cvms attestation app_$id --json" ]]
    jq -n --rawfile yaml updated --arg mode "$MODE" '{success:true,is_online:true,tcb_info:{app_compose:({docker_compose_file:(if $mode=="old-tcb" then "stale" else $yaml end)}|tojson)}}'
    exit
  fi
  if [[ -f updated ]]; then
    [[ $* == "cvms get app_$id --include-compose --json" ]]
    if [[ $MODE == after ]]; then id=other; fi
    jq -n --arg id "$id" --arg name "$CVM" --arg mode "$MODE" --rawfile yaml updated '
      {success:true,name:$name,app_id:$id,status:"running",compose_hash:(if $mode=="nohash" then null else "a"*64 end),
       compose_file:{docker_compose_file:(if $mode=="old-yaml" then $yaml+" " else $yaml end)}}'
    exit
  fi
  [[ $* == "cvms get app_$id --json" ]]
  case $MODE in
    lookup) exit 4 ;;
    malformed) echo 'invalid'; exit ;;
    wrong) id=unrelated ;;
    renamed) CVM=other ;;
    restarting) echo '{"success":false}'; exit ;;
  esac
  state=running
  if [[ $MODE == stopped && ! -e started ]]; then state=stopped; fi
  echo "{\"name\":\"$CVM\",\"app_id\":\"$id\",\"success\":true,\"status\":\"$state\"}"
  exit
fi
[[ $1 == deploy && $2 == --cvm-id && $3 == app_"$id" && ! -e updated ]]
if [[ $CVM == director-office ]]; then
  [[ $* == *"--private-key synthetic"* && $* != *"-e "* ]]
else
  [[ $6 == -e && -f $7 && $* != *"--kms "* ]]
  ! grep -q production "$5" || exit 1
  map=$(cut -d"'" -f2 < <(grep 'TRIGGER_TOKENS_SHA256:' "$5"))
  jq -e --arg hash "$(printf staging-caller | shasum -a 256 | cut -d' ' -f1)" '. == {claude:$hash}' <<<"$map" >/dev/null
  grep -qx 'MODEL_API_KEY=synthetic' "$7"
  grep -qx 'CARDS=sandbox' "$7"
  grep -qx "TEST_SHIP_TO='{}'" "$7"
fi
cp "$5" updated
if [[ $MODE == wronghash ]]; then jq -n --arg id "$id" '{success:true,app_id:$id,compose_hash:("b"*64)}'; exit; fi
if [[ $MODE == exit ]]; then exit 4; fi
if [[ $MODE == failed ]]; then echo '{"success":false}'; exit; fi
echo "{\"success\":true,\"app_id\":\"$id\",\"details\":\"sensitive diagnostics\"}"
MOCK
printf '#!/bin/sh\ntest "$1" = start && touch started\n' >ops/staging-power/staging.sh
chmod +x deploy/ci/node_modules/.bin/phala ops/staging-power/staging.sh
digest="sha256:$(printf %064d 1)"
printf '    image: ghcr.io/coeternal-llc/director-office@%s\n' "$digest" > test
unexpected() { echo "unexpected result for $mode ($result)" >&2; exit 1; }
for mode in wronghash nohash old-yaml old-tcb nokey nocaller reused wrongpin nopin lookup malformed wrong renamed restarting multiline exit failed after running stopped production; do
  rm -f updated started
  cvm=director-office-staging
  model=synthetic
  if [[ $mode == production ]]; then cvm=director-office; fi
  if [[ $mode == multiline ]]; then model=$'synthetic\nOTHER=unexpected'; fi
  caller=staging-caller
  api=synthetic
  expected=$digest
  cp test staging-compose.yml
  echo "      TRIGGER_TOKENS_SHA256: '{\"claude\":\"production\"}'" >> staging-compose.yml
  case $mode in
    nokey) api="" ;;
    nocaller) caller="" ;;
    reused) printf %s "$caller" | shasum -a 256 >> staging-compose.yml ;;
    wrongpin) expected="sha256:$(printf %064d 2)" ;;
    nopin) echo > staging-compose.yml ;;
  esac
  result=error
  env -i PATH="$PATH" RUNNER_TEMP="$PWD/private" CVM="$cvm" MODE="$mode" COMPOSE=test PRIVATE_KEY=synthetic \
    GITHUB_OUTPUT="$PWD/output" GITHUB_STEP_SUMMARY="$PWD/summary" \
    PHALA_CLOUD_API_KEY="$api" STAGING_CLAUDE_TRIGGER_TOKEN="$caller" STAGING_DIGEST="$expected" DIGEST="$expected" \
    MODEL_API_KEY="$model" STRIPE_SECRET_KEY=synthetic TEST_SHIP_TO='{}' bash update.sh >log 2>&1 && result=ok
  if grep -Eq 'sensitive|synthetic' log || [[ -n $(ls -A private) ]]; then unexpected; fi
  case $mode in
    running|production|stopped) [[ $result == ok && -f updated ]] || unexpected ;;
    exit|failed|after|wronghash|nohash|old-yaml|old-tcb) [[ $result == error && -f updated ]] || unexpected ;;
    *) [[ $result == error && ! -e updated ]] || unexpected ;;
  esac
  if [[ $mode == stopped ]]; then [[ -f started ]] || unexpected; else [[ ! -e started ]] || unexpected; fi
done

cat > curl <<'MOCK'
#!/usr/bin/env bash
case "${!#}" in
  */health) echo '{"ok":true,"version":"same"}' ;;
  */identity) jq -n --arg app "$EXPECTED_APP" --arg mode "$MODE" '{app:{in_tee:($mode!="untrusted"), app_id:(if $mode=="other-app" then "other" else $app end),compose_hash:(if $mode=="old-config" then "b"*64 else "a"*64 end)}}' ;;
  *) exit 1 ;;
esac
MOCK
chmod +x curl
app=$(sed -n 's/^app=//p' output | tail -1)
compose=$(sed -n 's/^compose=//p' output | tail -1)
for mode in current old-config other-app untrusted; do
  result=error
  env -i PATH="$PWD:$PATH" MODE="$mode" HEALTH_URL="https://$app-8080.example.test/health" \
    EXPECTED_VERSION=same EXPECTED_APP="$app" EXPECTED_COMPOSE="$compose" bash health.sh && result=ok
  if [[ $mode == current ]]; then [[ $result == ok ]] || unexpected; else [[ $result == error ]] || unexpected; fi
done
echo "25 pinned deployment checks passed."

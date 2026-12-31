#!/usr/bin/env bash
# Tests staging.sh against a fake Phala CLI and a fake office. Nothing here reaches the network.
set -euo pipefail
export PHALA_CLOUD_API_KEY=synthetic
cd "$(dirname "$0")"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"

# The fake CLI keeps the CVM's state in a file and logs what it was asked to do.
cat > "$T/bin/phala" <<'F'
#!/usr/bin/env bash
[ "$1" = api ] || exit 9
case "$*" in
  *app_deefd97fe8236f7f3f67b8e239aef8c36af8b494*) ;;
  *) echo "asked about some other CVM: $*" >&2; exit 9 ;;
esac
case "$*" in
  *"-X POST"*/start) echo start >> "$T/calls"; echo starting > "$T/state"; echo '{}' ;;
  *"-X POST"*/shutdown) echo shutdown >> "$T/calls"; echo stopped > "$T/state"; echo '{}' ;;
  *"-X"*) exit 9 ;;
  *) s=$(cat "$T/state"); jq -n --arg s "$s" '{name: "director-office-staging", status: $s, node: {status: "online"}}'
     if [ "$s" = starting ]; then echo running > "$T/state"; fi ;;
esac
F
# The fake office answers only while the CVM runs.
cat > "$T/bin/curl" <<'F'
#!/usr/bin/env bash
[ "$(cat "$T/state")" = running ] && [ ! -e "$T/broken" ] || exit 7
case "$*" in
  */health*) echo "{\"ok\": true, \"entries\": $(wc -l < "$T/log")}" ;;
  */entries*) cat "$T/log" ;;
esac
F
chmod +x "$T/bin/phala" "$T/bin/curl"
export T PATH="$T/bin:$PATH" PHALA="$T/bin/phala" POLL_S=0 TRIES=5 NOW=1798300800 # 2026-12-26 16:00 UTC
unset GITHUB_STEP_SUMMARY

entry() { echo "{\"recorded_at\": \"2026-12-26T$1.123+00:00\", \"action\": \"$2\"}"; }
run() { # name, state, wanted exit code, wanted calls, wanted state after, command
  echo "$2" > "$T/state"; : > "$T/calls"
  local code=0
  ./staging.sh "$6" > "$T/out" 2>&1 || code=$?
  local calls; calls=$(paste -sd' ' "$T/calls")
  if [ "$code" != "$3" ] || [ "$calls" != "$4" ] || [ "$(cat "$T/state")" != "$5" ]; then
    echo "FAIL $1: exit $code, calls '$calls', state $(cat "$T/state")"; cat "$T/out"; exit 1
  fi
  echo "ok   $1"
}

{ entry 13:00:00 "Director call"; entry 15:50:00 "anchor log heads"; entry 15:55:00 "repo heads seen"; } > "$T/log"
run "idle: only timer entries lately, so it sleeps" running 0 shutdown stopped idle
IDLE_HOURS=4 run "idle: a longer window keeps it up" running 0 "" running idle
{ entry 13:00:00 "Director call"; entry 14:30:00 "public chat"; entry 15:55:00 "repo heads seen"; } > "$T/log"
run "idle: used 90 minutes ago, so it stays" running 0 "" running idle
IDLE_HOURS=0 run "idle: zero hours stops it now" running 0 shutdown stopped idle
{ entry 09:00:00 "Director call"; entry 15:40:00 "boot"; } > "$T/log"
run "idle: just woken, so it stays" running 0 "" running idle
run "idle: already asleep" stopped 0 "" stopped idle
: > "$T/log"
run "idle: an empty log is not idleness" running 1 "" running idle
entry 09:00:00 "Director call" > "$T/log"; touch "$T/broken"
run "idle: running but broken fails, and is left alone" running 1 "" running idle
rm "$T/broken"
IDLE_HOURS='x[$(touch "$T/pwned")]' run "idle: a bad window is refused" running 1 "" running idle
[ ! -e "$T/pwned" ]
run "wake: starts it and waits" stopped 0 start running wake
run "wake: already up" running 0 "" running wake
run "start: starts it" stopped 0 start running start
echo "all passed"

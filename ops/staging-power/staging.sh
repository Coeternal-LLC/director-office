#!/usr/bin/env bash
# Puts the staging office to sleep when nobody is using it, and wakes it.
#
#   staging.sh start   start the CVM if it is stopped, and wait until it is running
#   staging.sh wake    start, then wait until the office answers /health
#   staging.sh idle    shut the CVM down if the office has been idle for IDLE_HOURS (default 2)
#
# Idle is read from the office's own log: the newest entry that somebody or something caused.
# Anchors and repo head sightings are left out, because the office writes those on a timer. The
# entry each boot writes counts, so an office that was just woken gets the whole window. Reads
# (/health, /entries, the chat page itself) leave no entry, so the 10-minute health check never
# keeps staging awake.
#
# The app id is written here, not looked up, so this can only ever reach staging.
# Needs PHALA_CLOUD_API_KEY, jq, curl and the pinned Phala CLI (deploy/ci).
set -euo pipefail

: "${PHALA_CLOUD_API_KEY:?staging provider key required}"
APP_ID=deefd97fe8236f7f3f67b8e239aef8c36af8b494
OFFICE_URL=${OFFICE_URL:-https://$APP_ID-8080.dstack-pha1-prod5.phala.network}
PHALA=${PHALA:-deploy/ci/node_modules/.bin/phala}
IDLE_HOURS=${IDLE_HOURS:-2}
POLL_S=${POLL_S:-15}
TRIES=${TRIES:-40} # 40 polls of 15 s: 10 minutes
AUTOMATIC='["anchor log heads", "repo heads seen"]'

say() { echo "$1"; if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "$1" >> "$GITHUB_STEP_SUMMARY"; fi; }
die() { echo "::error::$1" >&2; exit 1; }

cvm() { "$PHALA" api "/cvms/app_$APP_ID" --json 2>/dev/null; }
status() {
  local s
  s=$(cvm | jq -r '[.. | objects | .status? | strings][0] // empty') || true
  [ -n "$s" ] || die "Phala did not say what state staging is in"
  echo "$s"
}
healthy() { curl -s -m 10 "$OFFICE_URL/health" | jq -e '.ok == true' >/dev/null 2>&1; }

start() {
  local s i
  s=$(status)
  for ((i = 0; i < TRIES; i++)); do
    case "$s" in
      running) return 0 ;;
      stopped)
        echo "staging is stopped; starting it"
        "$PHALA" api -X POST "/cvms/app_$APP_ID/start" >/dev/null 2>&1 || echo "Phala refused the start; trying again"
        ;;
      *) echo "staging is $s; waiting" ;;
    esac
    sleep "$POLL_S"
    s=$(status)
  done
  [ "$s" = running ] || die "staging is still $s; look at it in the Phala dashboard"
}

wake() {
  local i
  if healthy; then echo "staging is up"; return 0; fi
  start
  for ((i = 0; i < TRIES; i++)); do
    if healthy; then say "Staging is awake."; return 0; fi
    sleep "$POLL_S"
  done
  die "staging is running but does not answer /health"
}

idle() {
  local s i up='' n from last now secs
  [[ $IDLE_HOURS =~ ^[0-9]+$ ]] || die "IDLE_HOURS must be a whole number"
  s=$(status)
  if [ "$s" != running ]; then say "Staging is $s; nothing to do."; return 0; fi
  for ((i = 0; i < 10; i++)); do
    if healthy; then up=1; break; fi
    sleep "$POLL_S"
  done
  # Not answering is a fault, not idleness: leave it for a person, and fail so GitHub tells one.
  [ -n "$up" ] || die "staging is running, and billing, but does not answer /health"
  n=$(curl -s -m 20 "$OFFICE_URL/health" | jq -er '.entries')
  # Two idle hours hold about 30 automatic entries, so 300 always reaches past the window.
  from=$((n > 300 ? n - 300 : 0))
  last=$(curl -s -m 60 "$OFFICE_URL/entries?from=$from&limit=1000" | jq -ers --argjson auto "$AUTOMATIC" '
    if length == 0 then error("no entries") else . end
    | map(select(.action as $a | $auto | index($a) | not)) | last
    | if . == null then 0 else (.recorded_at | sub("\\.[0-9]+"; "") | sub("\\+00:00$"; "Z") | fromdateiso8601) end') \
    || die "could not read when staging was last used; leaving it running"
  now=${NOW:-$(date +%s)}
  secs=$((now - last))
  if ((secs < IDLE_HOURS * 3600)); then
    say "Staging was last used $((secs / 60)) minutes ago; it sleeps after $IDLE_HOURS h."
    return 0
  fi
  # shutdown lets the containers stop cleanly; the disk, keys and address stay.
  "$PHALA" api -X POST "/cvms/app_$APP_ID/shutdown" >/dev/null 2>&1
  say "Staging was idle for $IDLE_HOURS h or more; shut it down. The staging-wake workflow starts it again."
}

case "${1:-}" in
  start | wake | idle) "$1" ;;
  *) echo "usage: $0 start|wake|idle" >&2; exit 2 ;;
esac

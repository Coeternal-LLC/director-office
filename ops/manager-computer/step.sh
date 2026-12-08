#!/bin/bash
# step: runs one of the manager's steps in /workspace and reports what it changed.
#
# Input (environment): STEP_KEY, STEP_COMMAND, STEP_TIMEOUT_S, STEP_EXPECT (the workspace hash the
# office last logged, or empty on the first step). Output: one JSON object on stdout; the command's
# own stdout and stderr go to /tmp/step/stdout and /tmp/step/stderr for the Worker to collect.
#
# What it guarantees, so that tool-call logging misses nothing inside the workspace:
#   - continuity: the workspace is hashed before the command; a hash different from STEP_EXPECT
#     means something changed it between logged steps
#   - side effects: the workspace is hashed again after, with the paths added, modified or deleted
#   - no leftovers: when the command ends, every process it left behind is killed and listed
# Not covered: node_modules, .wrangler, .cache and .npm (rebuilt from lockfiles, which are covered).
set -uo pipefail

ws=${STEP_WORKSPACE:-/workspace}
rec=$ws/.record
mkdir -p "$rec" /tmp/step
: > /tmp/step/stdout
: > /tmp/step/stderr

manifest() {
  (
    cd "$ws" || exit 1
    find . \( -path ./.record -o -name node_modules -o -name .wrangler -o -path ./.cache -o -path ./.npm \) -prune \
      -o -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
    find . \( -path ./.record -o -name node_modules -o -name .wrangler -o -path ./.cache -o -path ./.npm \) -prune \
      -o -type l -printf 'link:%l  %p\n' | LC_ALL=C sort
  )
}

hash_of() { sha256sum < "$1" | cut -c1-64; }

# Before: is the workspace still what the office last saw?
manifest > "$rec/manifest.before"
before=$(hash_of "$rec/manifest.before")
expect=${STEP_EXPECT:-}
continuity=true
if [ -n "$expect" ] && [ "$expect" != "$before" ]; then continuity=false; fi

# The command, in its own session, with a hard time limit.
start=$(date +%s%3N)
cd "$ws" || exit 1
timeout -k 5 "${STEP_TIMEOUT_S:-300}" setsid bash -c "$STEP_COMMAND" </dev/null >/tmp/step/stdout 2>/tmp/step/stderr
code=$?
end=$(date +%s%3N)
timed_out=false
if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then timed_out=true; fi

# No leftovers: kill everything but init, the sandbox shim and this script's own ancestry.
protected=" 1 $$ "
p=$$
while [ "$p" -gt 1 ]; do
  p=$(awk '{print $4}' "/proc/$p/stat" 2>/dev/null || echo 1)
  protected="$protected$p "
done
killed=()
# STEP_NO_SWEEP is for testing the script outside a container; the Worker never sets it.
if [ -z "${STEP_NO_SWEEP:-}" ]; then ps -eo pid=,comm=,args= > /tmp/step/ps; else : > /tmp/step/ps; fi
while read -r pid comm args; do
  case "$protected" in *" $pid "*) continue ;; esac
  [ "$comm" = "sandbox-shim" ] && continue
  [ "$comm" = "ps" ] && continue
  if kill -KILL "$pid" 2>/dev/null; then killed+=("$pid $args"); fi
done < /tmp/step/ps

# After: what changed.
manifest > "$rec/manifest.after"
after=$(hash_of "$rec/manifest.after")
awk 'function path(l) { return substr(l, index(l, "  ") + 2) }
     NR==FNR { seen[path($0)] = $1; next }
     { p = path($0); if (!(p in seen)) print "A " p; else if (seen[p] != $1) print "M " p; delete seen[p] }
     END { for (p in seen) print "D " p }' "$rec/manifest.before" "$rec/manifest.after" | LC_ALL=C sort > "$rec/changed"
cp "$rec/manifest.after" "$rec/manifest"

jq -n \
  --arg step_key "${STEP_KEY:-}" \
  --arg before "$before" --arg after "$after" --arg expect "$expect" \
  --argjson continuity "$continuity" \
  --argjson exit_code "$code" --argjson timed_out "$timed_out" \
  --argjson duration_ms "$((end - start))" \
  --rawfile changed "$rec/changed" \
  --args '{
    step_key: $step_key,
    workspace: {before: $before, after: $after, expected: (if $expect == "" then null else $expect end),
                continuity: $continuity},
    exit_code: $exit_code, timed_out: $timed_out, duration_ms: $duration_ms,
    changed: ($changed | split("\n") | map(select(length > 0)) | .[:200]),
    changed_count: ($changed | split("\n") | map(select(length > 0)) | length),
    killed: $ARGS.positional
  }' "${killed[@]}"

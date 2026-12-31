#!/bin/sh
# Offline proof using an already-present, disposable Linux image.
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d "$PWD/.step-check.XXXXXX")
trap 'test ! -e "$out/step" || unlink "$out/step"; rmdir "$out"' EXIT
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off go build -o "$out/step" ./step
docker run -i --pull=never --platform linux/amd64 --network none --rm --pids-limit=120 \
  -v "$out/step:/usr/local/bin/step:ro" --entrypoint /bin/bash debian:stable-slim -eu <<'LINUX'
mkdir -p /workspace /run/office-step
export STEP_COMMAND='set -e
test "$(id -u)" = 1000
test "$(id -g)" = 1000
test ! -w /run/office-step
test ! -w /usr/local/bin/step
test -z "${STEP_COMMAND:-}"
test ! -r /run/office-step/stdout
echo report-test
echo demo > file
ln -s /run/office-step/stdout outside
sleep 60 &'
report=$(step)
echo "$report"
[[ "$report" == *'"exit_code":0'* && "$report" == *'"killed":['[0-9]* ]]
test "$(cat /run/office-step/stdout)" = report-test
if setpriv --reuid=1000 --regid=1000 --clear-groups step read /workspace/outside 100; then exit 1; fi
setpriv --reuid=1000 --regid=1000 --clear-groups step read /workspace/file 100
echo from-office > /run/office-step/upload
STEP_UPLOAD=/workspace/added/file step
test "$(cat /workspace/added/file)" = from-office
STEP_EXPECT=bad STEP_COMMAND='touch should-not-run' step
test ! -e /workspace/should-not-run
LINUX

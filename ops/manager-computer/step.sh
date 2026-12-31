#!/bin/sh
# Unprivileged local compatibility harness. The production image installs
# the compiled Go supervisor directly and does not contain this file.
set -eu
test "$(id -u)" -ne 0 && test "${STEP_NO_SWEEP:-}" = 1 || exit 1
cd "$(dirname "$0")"
exec go run ./step

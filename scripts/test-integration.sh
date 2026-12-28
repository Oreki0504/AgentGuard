#!/bin/sh
set -eu
# Invoke inside: systemd-run --user --scope -p Delegate=yes -- sh scripts/test-integration.sh
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
exec sh scripts/with-delegation.sh go test ./... -count=1 -v "$@"

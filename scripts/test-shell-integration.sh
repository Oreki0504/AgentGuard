#!/bin/sh
set -eu

# Invoke inside a delegated user scope, for example
# systemd-run --user --scope -p Delegate=yes -- sh scripts/test-shell-integration.sh
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export AGENTGUARD_LAUNCHER=${AGENTGUARD_LAUNCHER:-/usr/local/libexec/agentguard-launcher}
export FUSE2FS_BIN=${FUSE2FS_BIN:-$(command -v fuse2fs)}
: "${FUSE2FS_BIN:?install fuse2fs or set FUSE2FS_BIN}"
cmp "$repo/bin/agentguard-launcher" "$AGENTGUARD_LAUNCHER"
cmp "$repo/bin/agentguard-bootstrap" /usr/local/libexec/agentguard-bootstrap
if [ -z "${AGENTGUARD_CGROUP_ROOT:-}" ]; then
	scope=$(sed -n 's/^0:://p' /proc/self/cgroup)
	case "$scope" in
	*/run-*.scope)
		AGENTGUARD_CGROUP_ROOT=/sys/fs/cgroup$scope
		;;
	*)
		echo 'Use a dedicated delegated systemd user scope.' >&2
		exit 2
		;;
	esac
	manager=$AGENTGUARD_CGROUP_ROOT/manager
	mkdir "$manager"
	read -r manager_pid ignored < /proc/self/stat
	printf '%s\n' "$manager_pid" > "$manager/cgroup.procs"
	printf '+cpu +memory +pids\n' > "$AGENTGUARD_CGROUP_ROOT/cgroup.subtree_control"
	export AGENTGUARD_CGROUP_ROOT
fi

cd "$repo"
export AGENTGUARD_SHELL_BIN=$repo/bin/agentguard-shell
go build -o "$AGENTGUARD_SHELL_BIN" ./cmd/agentguard-shell
exec python3 scripts/phase3.py "$@"

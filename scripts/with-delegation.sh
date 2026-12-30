#!/bin/sh
set -eu
# Invoke with systemd-run --user --scope -p Delegate=yes -- sh scripts/with-delegation.sh COMMAND ...
# COMMAND must be a trusted host program. Guest scripts go through agentguard task.
if [ "$#" -eq 0 ]; then
  echo 'Supply a trusted host command.' >&2
  exit 2
fi
# A delegated scope starts populated, so move this process into a manager leaf
# before enabling controllers for the sibling Workload cgroups.
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
AGENTGUARD_LAUNCHER=${AGENTGUARD_LAUNCHER:-/usr/local/libexec/agentguard-launcher}
export AGENTGUARD_LAUNCHER
# Reject stale or missing installed artifacts before changing any cgroup state.
cmp "$repo/bin/agentguard-launcher" "$AGENTGUARD_LAUNCHER"
cmp "$repo/bin/agentguard-bootstrap" /usr/local/libexec/agentguard-bootstrap
# Bind the preflight to the CLI's final flag value, even through a test harness.
export AGENTGUARD_CHECKED_LAUNCHER="$AGENTGUARD_LAUNCHER"
if [ -z "${AGENTGUARD_CGROUP_ROOT:-}" ]; then
  scope=$(sed -n 's/^0:://p' /proc/self/cgroup)
  case "$scope" in */run-*.scope) ;; *) echo 'Use a dedicated systemd-run --user --scope -p Delegate=yes scope.' >&2; exit 1;; esac
  AGENTGUARD_CGROUP_ROOT=/sys/fs/cgroup$scope
  mkdir "$AGENTGUARD_CGROUP_ROOT/manager"
  read -r manager_pid ignored < /proc/self/stat
  printf '%s\n' "$manager_pid" > "$AGENTGUARD_CGROUP_ROOT/manager/cgroup.procs"
  printf '+cpu +memory +pids\n' > "$AGENTGUARD_CGROUP_ROOT/cgroup.subtree_control"
  export AGENTGUARD_CGROUP_ROOT
fi
exec "$@"

#!/bin/sh
set -eu

# Run the reference autonomous shell in a one-task FUSE filesystem. The
# caller must provide a delegated cgroup root. The launcher, Bootstrap and
# approved tool files remain the normal installed trusted artifacts.
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
launcher=${AGENTGUARD_LAUNCHER:-/usr/local/libexec/agentguard-launcher}
cgroup=${AGENTGUARD_CGROUP_ROOT:-}
fuse=${FUSE2FS_BIN:-}
source_dir=${AGENTGUARD_SHELL_SOURCE:-$repo/cmd/agentguard-shell/fixture}
if [ -z "$cgroup" ] || [ -z "$fuse" ]; then
	printf '%s\n' 'AGENTGUARD_CGROUP_ROOT and FUSE2FS_BIN are required' >&2
	exit 2
fi
bin=${AGENTGUARD_SHELL_BIN:-$repo/bin/agentguard-shell}
if [ ! -x "$bin" ] || [ ! -x "$fuse" ] || [ ! -x "$launcher" ] || [ ! -d "$source_dir" ]; then
	printf '%s\n' 'invalid trusted shell prerequisites' >&2
	exit 2
fi
if [ "${1:-}" != "--result" ] || [ -z "${2:-}" ]; then
	echo 'Usage: run-shell.sh --result NEW_FILE [shell flags]' >&2
	exit 2
fi
result=$2
shift 2

umask 077
# Only the Go helper writes audit records. Host utility diagnostics can
# include private source, volume and destination paths.
exec 4>&2 2>/dev/null
tmp=$(mktemp -d /tmp/agentguard-shell.XXXXXX)
mount_dir=$tmp/workspace
mkdir "$mount_dir"
volume=$tmp/workspace.ext2
child=
fuse_pid=
staging=
cleanup() {
	rc=$?
	trap - EXIT
	trap 'rc=143' INT TERM
	if [ -n "${child:-}" ] && kill -0 "$child" 2>/dev/null; then
		kill -TERM "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	if mountpoint -q "$mount_dir"; then
		fusermount3 -u "$mount_dir" || rc=1
	elif [ "$rc" -eq 0 ]; then
		rc=1
	fi
	if [ -n "$fuse_pid" ]; then
		if [ "$rc" -ne 0 ]; then kill -TERM "$fuse_pid" 2>/dev/null || true; fi
		wait "$fuse_pid" || rc=1
	fi
	rmdir "$mount_dir" || rc=1
	rm -f "$volume" || rc=1
	rmdir "$tmp" || rc=1
	# Link in the destination directory only after the volume was released.
	if [ -n "$staging" ]; then
		if [ "$rc" -eq 0 ]; then
			# Never reset the export budget when the Go process exits.
			IFS= read -r until_ns < "$staging/publish-before" &&
				now_ns=$(date +%s%N) &&
				[ "$now_ns" -lt "$until_ns" ] &&
				[ "$rc" -eq 0 ] &&
				ln -T -- "$staging/result" "$result" || rc=1
		fi
		rm -f -- "$staging/result" "$staging/publish-before" || rc=1
		rmdir -- "$staging" || rc=1
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 143' INT TERM

staging=$(mktemp -d -- "$(dirname -- "$result")/.agentguard-output.XXXXXX")
truncate -s 8M "$volume"
mke2fs -q -t ext2 -N 1024 -m 0 -E "root_owner=$(id -u):$(id -g)" "$volume"
"$fuse" "$volume" "$mount_dir" -f -o no_default_opts,rw,nodev,nosuid,noexec,default_permissions,auto_unmount,attr_timeout=0,entry_timeout=0,negative_timeout=0 >/dev/null 2>&1 &
fuse_pid=$!
i=250
while ! mountpoint -q "$mount_dir"; do
	if ! kill -0 "$fuse_pid" 2>/dev/null || [ "$i" -le 0 ]; then
		echo "workspace mount failed" >&4
		exit 2
	fi
	i=$((i - 1))
	sleep 0.02
done
chmod 700 "$mount_dir"

# Some fuse2fs versions leave bytes from the old file after O_TRUNC.
# Refuse such a workspace before staging any project data.
probe=$mount_dir/.rewrite-check
printf 'previous' > "$probe"
printf x > "$probe"
if ! printf x | cmp -s - "$probe"; then
	echo 'workspace truncation check failed, use a compatible fuse2fs' >&4
	exit 2
fi
rm "$probe"

# Preserve mode 0755 when the launcher stages executable tools under /bin.
# The volume stays private and the host creates result files with mode 0600.
exec 3<&0
(
	umask 022
	exec "$bin" --workspace-root "$mount_dir" --source-dir "$source_dir" \
		--launcher "$launcher" --cgroup-root "$cgroup" "$@" --stage-dir "$staging"
) <&3 3<&- 2>&4 4>&- &
child=$!
rc=0
wait "$child" || rc=$?
child=
exit "$rc"

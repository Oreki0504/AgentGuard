package scripts_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Exercise the publication ordering without mounting a filesystem or starting
// a Workload. The fake unmount checks that the owner's file is still absent.
func TestShellPublishesAfterCleanup(t *testing.T) {
	// Simulate the Workload and mount only. Execute the production publisher.
	bin := filepath.Join(t.TempDir(), "agentguard-shell")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../cmd/agentguard-shell")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v, %s", err, output)
	}
	for _, mode := range []string{"success", "failed-command", "failed-unmount", "failed-fuse", "existing", "expired", "no-cutoff", "bad-cutoff", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, src string) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+src), 0700); err != nil {
					t.Fatal(err)
				}
				return path
			}
			write("mke2fs", "exit 0")
			write("mountpoint", `test -f "$STATE/mounted"`)
			fuse := write("fake-fuse", `
touch "$STATE/mounted"
while test -f "$STATE/mounted"; do sleep 0.01; done
test "$MODE" != failed-fuse
`)
			write("fusermount3", `
if [ "$MODE" != existing ] && [ -e "$RESULT" ]; then touch "$STATE/premature"; fi
rm "$STATE/mounted"
if [ "$MODE" = canceled ]; then kill -TERM "$PPID"; fi
test "$MODE" != failed-unmount
`)
			helper := write("fake-helper", `
if [ "$1" = publish-result ]; then
	exec "$PUBLISHER" "$@"
fi
umask 077
while [ "$1" != --stage-dir ]; do shift; done
printf candidate > "$2/result"
case "$MODE" in
	no-cutoff) ;;
	bad-cutoff) echo invalid > "$2/publish-before" ;;
	expired) echo 1 > "$2/publish-before" ;;
	*) echo 8000000000000000000 > "$2/publish-before" ;;
esac
test "$MODE" != failed-command
`)
			result := filepath.Join(dir, "owner file")
			if mode == "existing" {
				if err := os.WriteFile(result, []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "run-shell.sh", "--result", result)
			cmd.WaitDelay = 5 * time.Second
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "STATE=" + dir, "RESULT=" + result, "MODE=" + mode,
				"PUBLISHER=" + bin, "AGENTGUARD_CGROUP_ROOT=" + dir, "AGENTGUARD_SHELL_BIN=" + helper, "AGENTGUARD_LAUNCHER=" + helper,
				"AGENTGUARD_SHELL_SOURCE=" + dir, "FUSE2FS_BIN=" + fuse}
			output, err := cmd.CombinedOutput()
			if bytes.Contains(output, []byte(dir)) {
				t.Fatal("diagnostics include the private host path")
			}
			if (err == nil) != (mode == "success") {
				t.Fatalf("unexpected status %v, output %s", err, output)
			}
			for _, name := range []string{"premature", "mounted"} {
				if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
					t.Fatal("unexpected state", name, err)
				}
			}
			if matches, err := filepath.Glob(filepath.Join(dir, ".agentguard-output.*")); err != nil || len(matches) != 0 {
				t.Fatal("staging directory left behind", matches, err)
			}
			data, err := os.ReadFile(result)
			switch mode {
			case "success":
				if err != nil || string(data) != "candidate" {
					t.Fatal("missing result", err)
				}
			case "existing":
				if err != nil || string(data) != "original" {
					t.Fatal("overwrote original", err)
				}
			default:
				if !os.IsNotExist(err) {
					t.Fatal("published on failure", err)
				}
			}
		})
	}
}

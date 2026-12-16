package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunProtectsMissingConfig(t *testing.T) {
	home, xdg := t.TempDir(), t.TempDir()
	if err := os.Symlink(xdg, filepath.Join(home, ".config")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		xdg  string
		args []string
		want int
	}{
		{"XDG scratch", xdg, []string{"--scratch", xdg}, exitUsage},
		{"XDG writable workspace", xdg, []string{"--workspace", xdg, "--workspace-readonly=false"}, exitUsage},
		{"HOME config symlink target", "", []string{"--scratch", xdg}, exitUsage},
		{"HOME config symlink parent", "", []string{"--scratch", home}, exitUsage},
		{"read-only workspace", xdg, []string{"--workspace", xdg}, 0},
		{"unrelated scratch", "", []string{"--scratch", t.TempDir()}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, hostWithMemory(8))
			h.environ["HOME"] = home
			h.environ["XDG_CONFIG_HOME"] = tc.xdg
			args := append([]string{"run"}, tc.args...)
			code := run(append(args, "--", "/bin/true"), h.deps)
			if code != tc.want || (code == exitUsage && (h.runtimes != 0 || !strings.Contains(h.err.String(), "inside writable"))) {
				t.Fatalf("code=%d runtimes=%d stderr=%q", code, h.runtimes, h.err.String())
			}
		})
	}
}

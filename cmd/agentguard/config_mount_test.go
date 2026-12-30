package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunProtectsCredentialStore(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	store := filepath.Join(xdg, "agentguard", "credentials")
	child := filepath.Join(store, "inner")
	sibling := store + "-backup"
	for _, dir := range []string{child, sibling} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, source := range []string{"/", xdg, filepath.Dir(store), store, child, sibling} {
		for _, mount := range [][]string{
			{"--workspace", source},
			{"--workspace", source, "--workspace-readonly=false"},
			{"--scratch", source},
		} {
			h := newHarness(t, hostWithMemory(8))
			args := append([]string{"run"}, mount...)
			code := run(append(args, "--", "/bin/true"), h.deps)
			if source == sibling {
				if code != 0 || h.runtimes != 1 {
					t.Errorf("unrelated mount rejected: %v, %s", mount, h.err.String())
				}
			} else if code != exitUsage || h.runtimes != 0 || !strings.Contains(h.err.String(), "credential") {
				t.Errorf("mount=%v code=%d runtimes=%d stderr=%q", mount, code, h.runtimes, h.err.String())
			}
		}
	}
}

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

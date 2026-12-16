package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorAppArmorProfiles(t *testing.T) {
	for _, tc := range []struct {
		name, launcher, child string
		want                  checkStatus
		detail                string
	}{
		{"enforcing", "enforce", "enforce", statusOK, "enforce"},
		{"missing launcher", "", "", statusFail, "agentguard-launcher"},
		{"missing workload", "enforce", "", statusFail, "workload"},
		{"launcher in complain", "complain", "enforce", statusFail, "complain"},
		{"workload in complain", "enforce", "complain", statusFail, "complain"},
		{"inaccessible mode", "enforce", "unreadable", statusWarn, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			add := func(parent, name, mode string) string {
				path := filepath.Join(parent, name+".123")
				if mode == "" {
					return path
				}
				if err := os.MkdirAll(filepath.Join(path, "profiles"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "name"), []byte(name+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "mode"), []byte(mode+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			// A similarly named profile and an unrelated top-level workload
			// must not satisfy the required nested profile pair.
			add(dir, "agentguard-launcher.extra", "enforce")
			add(dir, "workload", "enforce")
			launcher := add(dir, "agentguard-launcher", tc.launcher)
			child := add(filepath.Join(launcher, "profiles"), "workload", tc.child)
			if tc.child == "unreadable" {
				if os.Geteuid() == 0 {
					t.Skip("root can read mode 000 files")
				}
				if err := os.Chmod(filepath.Join(child, "mode"), 0); err != nil {
					t.Fatal(err)
				}
			}
			var r report
			checkAppArmorProfiles(&r, dir)
			if len(r.Checks) != 1 || r.Checks[0].Status != tc.want || !strings.Contains(r.Checks[0].Detail, tc.detail) {
				t.Fatalf("checks = %+v", r.Checks)
			}
		})
	}
}

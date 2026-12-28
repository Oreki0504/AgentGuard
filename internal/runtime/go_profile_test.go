package runtime

import (
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPostImportAvailableBlockBoundary(t *testing.T) {
	for _, block := range []int64{1024, 4096, 65536} {
		s := syscall.Statfs_t{Frsize: block, Bsize: 65536, Blocks: GoWorkspaceBytes / uint64(block), Bavail: GoMinFreeBytes / uint64(block), Bfree: GoWorkspaceBytes / uint64(block)}
		if !enoughFree(s, GoMinFreeBytes) || enoughFree(s, GoMinFreeBytes+1) || enoughFree(s, math.MaxUint64) {
			t.Fatal("bad free byte boundary", block)
		}
		s.Bavail--
		if enoughFree(s, GoMinFreeBytes) {
			t.Error("counted reserved blocks or preferred I/O size")
		}
		s.Bavail = math.MaxUint64
		if enoughFree(s, GoMinFreeBytes) {
			t.Error("invalid block count")
		}
		s.Frsize = 0
		if enoughFree(s, GoMinFreeBytes) {
			t.Error("missing fragment size")
		}
	}
}
func TestRejectInvalidToolchains(t *testing.T) {
	for _, kind := range []string{"missing", "wrong", "escaping", "dangling", "fifo", "writable", "incomplete"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			f := filepath.Join(dir, "VERSION")
			if kind == "fifo" {
				if err := syscall.Mkfifo(f, 0600); err != nil {
					t.Fatal(err)
				}
			} else if kind != "missing" {
				version := "go1.25.0"
				if kind == "wrong" {
					version = "go1.24.0"
				}
				if err := os.WriteFile(f, []byte(version+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "escaping" || kind == "dangling" {
				target := "missing"
				if kind == "escaping" {
					target = t.TempDir()
				}
				if err := os.Symlink(target, filepath.Join(dir, "src")); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "writable" {
				if err := os.Chmod(f, 0666); err != nil {
					t.Fatal(err)
				}
			}
			if tc, err := OpenGoToolchain(t.Context(), dir, "go1.25.0"); err == nil {
				tc.Close()
				t.Fatal("accepted incomplete release")
			}
		})
	}
}

func TestApprovedGoRelease(t *testing.T) {
	path, version := os.Getenv("AGENTGUARD_TEST_GOROOT"), os.Getenv("AGENTGUARD_TEST_GO_VERSION")
	if path == "" || version == "" {
		t.Skip("set AGENTGUARD_TEST_GOROOT and AGENTGUARD_TEST_GO_VERSION for structural checks")
	}
	tc, err := OpenGoToolchain(t.Context(), path, version)
	if err != nil {
		t.Fatal(err)
	}
	if tc.Version() != version {
		t.Fatal("version changed")
	}
	if err := tc.Close(); err != nil {
		t.Fatal(err)
	}
}

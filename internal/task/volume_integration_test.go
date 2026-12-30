package task

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/project"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

func TestPrivateVolumes(t *testing.T) {
	bin := os.Getenv("AGENTGUARD_TEST_FUSE2FS")
	if bin == "" {
		t.Skip("set AGENTGUARD_TEST_FUSE2FS to exercise real private filesystems")
	}
	t.Run("no_mount", func(t *testing.T) {
		v, err := openVolume(t.Context(), "/usr/bin/false", 8<<20, 1024)
		if err == nil || v != nil || errors.Is(err, errCleanup) {
			t.Fatalf("failed setup with a clean teardown returned %v, %v", v, err)
		}
	})
	t.Run("stalled_exit", func(t *testing.T) {
		v, err := openVolume(t.Context(), bin, 8<<20, 1024)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(v.path, "project"), []byte("private source"), 0600); err != nil {
			t.Fatal(errors.Join(err, v.Close()))
		}
		// Hold the real foreground server past successful unmount. Killing
		// and reaping it must allow disposal without making the task succeed.
		if err := v.process.Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(errors.Join(err, v.Close()))
		}
		if err := v.Close(); !errors.Is(err, context.DeadlineExceeded) {
			t.Error("missing cleanup timeout", err)
		}
		select {
		case <-v.done:
		default:
			t.Error("volume cleanup returned before Wait")
		}
		absent(t, v.dir)
	})
	for _, stage := range []string{"setup", "task", "drain", "usage"} {
		t.Run("stalled_"+stage, func(t *testing.T) {
			t.Parallel()
			testStalledVolume(t, bin, stage)
		})
	}
	for _, limits := range []struct {
		name          string
		size, entries int
	}{
		{"shell", 8 << 20, 1024}, {"workspace", agruntime.GoWorkspaceBytes, agruntime.GoWorkspaceFiles}, {"cache", agruntime.GoCacheBytes, agruntime.GoCacheFiles},
	} {
		t.Run(limits.name, func(t *testing.T) {
			v, err := openVolume(t.Context(), bin, limits.size, limits.entries)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := v.Close(); err != nil {
					t.Error(err)
				}
				if _, err := os.Lstat(v.dir); !errors.Is(err, os.ErrNotExist) {
					t.Error("retained volume")
				}
			}()
			ws, err := agruntime.OpenWorkspace("test", v.path)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			if err := ws.CheckQuota(uint64(limits.size), uint64(limits.entries)); err != nil {
				t.Fatal(err)
			}
			if limits.name == "workspace" {
				if os.Getenv("AGENTGUARD_TEST_IMPORT_LIMITS") == "1" {
					fillImportLimits(t, v.path)
				} else {
					p := filepath.Join(v.path, "bounded-input")
					if err := os.WriteFile(p, make([]byte, project.MaxImportBytes), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := ws.RequireFree(agruntime.GoMinFreeBytes); err != nil {
					t.Fatal(err)
				}
				if n := v.usedBytes(); n == nil || *n < project.MaxImportBytes || *n >= agruntime.GoWorkspaceBytes {
					t.Fatal("invalid filesystem usage measurement", n)
				} else {
					t.Logf("%d logical bytes occupy %d bytes including filesystem overhead", project.MaxImportBytes, *n)
				}
				if err := os.WriteFile(filepath.Join(v.path, "pressure"), make([]byte, 64<<20), 0600); err != nil {
					t.Fatal(err)
				}
				if err := ws.RequireFree(agruntime.GoMinFreeBytes); err == nil {
					t.Error("ignored reserved space")
				}
			}
		})
	}
}

// Stop the actual foreground server before a synchronous filesystem call.
// The normal Close path is unreachable until that call returns.
func testStalledVolume(t *testing.T, bin, stage string) {
	c := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &fakeSession{t: t, output: c.Output}
	var v *volume
	r, err := run(ctx, c, func(ctx context.Context, b binding) (*session, error) {
		s, err := f.bind(ctx, b)
		if err != nil {
			return nil, err
		}
		v, err = openVolume(ctx, bin, 8<<20, 1024)
		if err != nil {
			return nil, err
		}
		if err := v.process.Signal(syscall.SIGSTOP); err != nil {
			return nil, errors.Join(err, v.Close())
		}
		// Unstick the test even if the production watchdog regresses.
		rescue := time.AfterFunc(2*volumeTimeout, func() { v.process.Kill() })
		s.workspace = v
		cleanup := s.cleanup
		s.cleanup = func() error {
			defer rescue.Stop()
			return errors.Join(cleanup(), v.Close())
		}
		switch stage {
		case "setup":
			// Replay mount readiness on the stopped server, before any guest.
			setup, stop := context.WithTimeout(ctx, 250*time.Millisecond)
			defer stop()
			defer rescue.Stop()
			err := v.waitMounted(setup)
			if err == nil {
				t.Error("stalled mount passed readiness")
			}
			return nil, errors.Join(err, errCleanup, v.Close())
		case "task":
			cancel()
			v.usedBytes()
		case "drain":
			drain := s.drain
			s.drain = func(cancel bool) (toolgateway.TaskOutput, error) {
				v.usedBytes()
				return drain(cancel)
			}
		}
		return s, nil
	})
	if v == nil || !v.interrupted.Load() || !errors.Is(err, errCleanup) || (stage != "setup" && !f.cleaned) ||
		r.Reason != "cleanup_failed" || r.CanPublish() || r.WorkspaceUsed != nil {
		t.Fatal("stalled filesystem was not interrupted safely", r.Reason, err)
	}
	absent(t, v.dir)
	absent(t, filepath.Join(c.Output, "result/changes.patch"))
}

// Keep both dimensions at their ceilings on real storage. Each directory
// accounts for one entry, so its first file carries an extra block of data.
func fillImportLimits(t *testing.T, root string) {
	t.Helper()
	const entriesPerDir = 128
	const unit = project.MaxImportBytes / project.MaxImportEntries
	buf := make([]byte, 2*unit)
	var entries, written int
	for group := range project.MaxImportEntries / entriesPerDir {
		dir := filepath.Join(root, strconv.Itoa(group))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		entries++
		for i := range entriesPerDir - 1 {
			n := unit
			if i == 0 {
				n *= 2
			}
			if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), buf[:n], 0600); err != nil {
				t.Fatal(err)
			}
			written += n
			entries++
		}
	}
	if entries != project.MaxImportEntries || written != project.MaxImportBytes {
		t.Fatal("fixture does not cover both limits")
	}
}

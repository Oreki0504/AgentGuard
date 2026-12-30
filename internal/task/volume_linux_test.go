package task

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func temporaryVolume(t *testing.T) *volume {
	t.Helper()
	dir := owner(t)
	v := &volume{dir: dir, path: filepath.Join(dir, "mount"), image: filepath.Join(dir, "volume.ext2")}
	if err := os.Mkdir(v.path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.image, []byte("private source"), 0600); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVolumeRetainsUnconfirmedState(t *testing.T) {
	for _, step := range []string{"process_exit", "mountpoint"} {
		t.Run(step, func(t *testing.T) {
			v := temporaryVolume(t)
			if step == "process_exit" {
				// Simulate a delayed Wait acknowledgment without leaking a child.
				cmd := exec.Command("/bin/true")
				if err := cmd.Run(); err != nil {
					t.Fatal(err)
				}
				v.process, v.done = cmd.Process, make(chan struct{})
			} else if err := os.WriteFile(filepath.Join(v.path, "unexpected"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			err := v.close(0, 10*time.Millisecond)
			if err == nil || !strings.Contains(err.Error(), v.dir) || !strings.Contains(err.Error(), step) {
				t.Fatal("missing recovery location", err)
			}
			if step == "process_exit" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("lost reaping timeout", err)
			}
			info, err := os.Stat(v.path)
			if err != nil || !info.IsDir() || read(t, v.dir, "volume.ext2") != "private source" {
				t.Fatal("removed unconfirmed volume", err)
			}
			var record struct {
				Step       string `json:"failed_step"`
				Mountpoint string `json:"mountpoint"`
				Image      string `json:"image"`
				PID        int    `json:"fuse_pid"`
			}
			raw := read(t, v.dir, "recovery.json")
			if json.Unmarshal([]byte(raw), &record) != nil || record.Step != step || record.Mountpoint != v.path ||
				record.Image != v.image || strings.Contains(raw, "private source") ||
				v.process != nil && record.PID != v.process.Pid {
				t.Fatal("missing or unsafe recovery details")
			}
		})
	}
}

func TestVolumeRecoveryRecordFailureStillReportsDirectory(t *testing.T) {
	v := temporaryVolume(t)
	if err := os.WriteFile(filepath.Join(v.path, "unexpected"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v.dir, "recovery.json"), []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	err := v.Close()
	if !errors.Is(err, os.ErrExist) || !strings.Contains(err.Error(), v.dir) ||
		read(t, v.dir, "recovery.json") != "previous" || read(t, v.dir, "volume.ext2") != "private source" {
		t.Fatal("missing fallback diagnostic or overwritten recovery state", err)
	}
}

func TestVolumeTimeoutDisposesImageAndWithholdsPatch(t *testing.T) {
	c := fixture(t)
	f := &fakeSession{t: t, output: c.Output}
	v := temporaryVolume(t)
	cmd := exec.Command("/bin/sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	v.mounted, v.process, v.done = true, cmd.Process, make(chan struct{})
	defer v.process.Kill()
	go func() {
		v.exit = cmd.Wait()
		close(v.done)
	}()
	r, err := run(t.Context(), c, func(ctx context.Context, b binding) (*session, error) {
		s, err := f.bind(ctx, b)
		if err != nil {
			return nil, err
		}
		cleanup := s.cleanup
		s.cleanup = func() error {
			// The expired unmount deadline must not poison the post-kill wait.
			return errors.Join(cleanup(), v.close(0, 2*time.Second))
		}
		return s, nil
	})
	if !errors.Is(err, context.DeadlineExceeded) || r.Reason != "cleanup_failed" ||
		r.Cleanup != "failed" || r.CanPublish() {
		t.Fatal("forced cleanup allowed publication", r.Reason, err)
	}
	absent(t, v.dir)
	absent(t, filepath.Join(c.Output, "result/changes.patch"))
}

func TestVolumeWatchStopsWithCaller(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		v := temporaryVolume(t)
		cmd := exec.Command("/bin/sleep", "60")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		v.process, v.done = cmd.Process, make(chan struct{})
		defer v.process.Kill()
		go func() {
			v.exit = cmd.Wait()
			close(v.done)
		}()
		ctx, cancel := context.WithCancel(t.Context())
		grace := time.Minute
		if stalled {
			grace = 10 * time.Millisecond
		}
		v.stopWatch = watchVolumes(ctx, grace, v, nil)
		cancel()
		if stalled {
			select {
			case <-v.done:
			case <-time.After(2 * time.Second):
				t.Fatal("watchdog blocked behind volume caller")
			}
		}
		err := v.Close()
		if stalled != v.interrupted.Load() || stalled != errors.Is(err, context.DeadlineExceeded) || !stalled && err != nil {
			t.Fatalf("stalled=%v interrupted=%v err=%v", stalled, v.interrupted.Load(), err)
		}
		absent(t, v.dir)
	}
}

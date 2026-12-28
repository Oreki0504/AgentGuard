package task

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/project"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"golang.org/x/sys/unix"
)

// All output is owner-only. Keep the manifest and redacted audit even on a
// failed run. The report and any patch are committed as one new directory.
type output struct {
	dir   *os.File
	stage *os.File
}

func newOutput(name string) (*output, error) {
	if !filepath.IsAbs(name) || name == "/" || filepath.Clean(name) != name {
		return nil, errors.New("expected a new absolute output directory")
	}
	parent, err := linux.PinDirectory(filepath.Dir(name))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	info, err := parent.Stat()
	if err != nil {
		return nil, err
	}
	uid := info.Sys().(*syscall.Stat_t).Uid
	if (uid != 0 && uid != uint32(os.Geteuid())) || (info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return nil, errors.New("output parent must be trusted and protected from replacement")
	}
	dir, err := newDir(parent, filepath.Base(name))
	if err != nil {
		return nil, err
	}
	stage, err := newDir(dir, ".pending")
	if err != nil {
		dir.Close()
		return nil, err
	}
	return &output{dir: dir, stage: stage}, nil
}

func newDir(parent *os.File, name string) (*os.File, error) {
	fd := int(parent.Fd())
	if err := unix.Mkdirat(fd, name, 0700); err != nil {
		return nil, err
	}
	n, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(n), name), nil
}

func createFile(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func writeJSON(dir *os.File, name string, data any) error {
	f, err := createFile(dir, name)
	if err != nil {
		return err
	}
	e := json.NewEncoder(f)
	e.SetIndent("", "  ")
	return errors.Join(e.Encode(data), f.Sync(), f.Close())
}

func (o *output) close() {
	// If the rename succeeded the old name no longer exists. Never recurse
	// into a directory supplied by a caller or unlink a committed result.
	if o.stage != nil {
		unix.Unlinkat(int(o.stage.Fd()), "changes.patch", 0)
		unix.Unlinkat(int(o.stage.Fd()), "report.json", 0)
		o.stage.Close()
		unix.Unlinkat(int(o.dir.Fd()), ".pending", unix.AT_REMOVEDIR)
	}
	o.dir.Close()
}

func (o *output) stagePatch(ctx context.Context, snapshot *project.Snapshot, workspace string) error {
	f, err := createFile(o.stage, "changes.patch")
	if err != nil {
		return err
	}
	return errors.Join(snapshot.WritePatch(ctx, workspace, f), f.Sync(), f.Close())
}

func (o *output) commit(ctx context.Context, r *Report) error {
	if !r.CanPublish() {
		if err := unix.Unlinkat(int(o.stage.Fd()), "changes.patch", 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	} else {
		r.Candidate = "changes.patch"
		r.Partial = r.Status == agent.BudgetExceeded
	}
	if err := writeJSON(o.stage, "report.json", r); err != nil {
		return err
	}
	if err := o.stage.Sync(); err != nil {
		return err
	}
	// Final gate before a single no-replace rename. Cancellation after a
	// successful rename cannot turn an already-visible result into a failure.
	if r.CanPublish() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
	}
	fd := int(o.dir.Fd())
	if err := unix.Renameat2(fd, ".pending", fd, "result", unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	o.stage.Close()
	o.stage = nil
	return nil
}

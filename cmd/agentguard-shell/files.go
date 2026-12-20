package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

const (
	storageBytes = 8 << 20
	storageFiles = 1024
)

// Read a static project or a drained task. Reject links and special files
// and cap logical bytes even for sparse files.
func snapshotFiles(ctx context.Context, path string) (map[string][]byte, error) {
	files := make(map[string][]byte)
	if err := ctx.Err(); err != nil || path == "" {
		return files, err
	}
	// Do not let Abs clean away a link followed by "..".
	if slices.Contains(strings.Split(path, "/"), "..") {
		return nil, errors.New("invalid project root")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	pin, err := linux.PinDirectory(abs)
	if err != nil {
		return nil, err
	}
	defer pin.Close()
	root, err := openChild(pin, ".", true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	s := snapshot{files: files, remaining: storageBytes}
	if err := s.walk(ctx, root, "."); err != nil {
		return nil, err
	}
	return files, ctx.Err()
}

type snapshot struct {
	files     map[string][]byte
	remaining int64
	entries   int
}

func openChild(dir *os.File, name string, directory bool) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name)), nil
}

func (s *snapshot) walk(ctx context.Context, dir *os.File, prefix string) error {
	// WalkDir reads and sorts the entire directory before visiting an entry.
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, err := dir.ReadDir(32)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			s.entries++
			name := filepath.Join(prefix, entry.Name())
			if !fs.ValidPath(name) || len(name) >= 4096 || s.entries > storageFiles {
				return errors.New("project entry exceeds limits")
			}
			if err := s.readEntry(ctx, dir, entry, name); err != nil {
				return err
			}
		}
	}
}

func (s *snapshot) readEntry(ctx context.Context, dir *os.File, entry fs.DirEntry, name string) error {
	info, err := entry.Info()
	if err != nil || !(info.IsDir() || info.Mode().IsRegular()) {
		return errors.New("unsupported project entry")
	}
	f, err := openChild(dir, entry.Name(), info.IsDir())
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return errors.New("project entry changed")
	}
	if opened.IsDir() {
		return s.walk(ctx, f, name)
	}
	if !opened.Mode().IsRegular() || opened.Size() > s.remaining {
		return errors.New("unsupported or oversized project file")
	}
	data, err := io.ReadAll(io.LimitReader(f, opened.Size()+1))
	if err != nil || int64(len(data)) != opened.Size() {
		return errors.New("incomplete project file")
	}
	s.files[name] = data
	s.remaining -= int64(len(data))
	return nil
}

type taskResult struct {
	Partial  bool              `json:"partial"`
	Attempts uint64            `json:"attempts"`
	Admitted uint64            `json:"admitted"`
	Changes  map[string][]byte `json:"changes"`
	Deleted  []string          `json:"deleted,omitempty"`
}

// Return data to the owner, never apply guest-selected paths on the host.
func writeResult(ctx context.Context, path string, inputs map[string][]byte, out toolgateway.TaskOutput) error {
	if out.Path == "" {
		return errors.New("no verified output")
	}
	files, err := snapshotFiles(ctx, out.Path)
	if err != nil {
		return err
	}
	result := taskResult{Partial: out.Partial, Attempts: out.Attempts, Admitted: out.Admitted, Changes: files}
	for name, original := range inputs {
		if data, ok := files[name]; !ok {
			result.Deleted = append(result.Deleted, name)
		} else if bytes.Equal(data, original) {
			delete(files, name)
		}
	}
	slices.Sort(result.Deleted)
	return publish(ctx, path, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(result)
	})
}

// The link is the commit point. Recheck after staging, including Close,
// so a cancellation during the snapshot or encoding cannot publish it.
func publish(ctx context.Context, path string, write func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".agentguard-result-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := errors.Join(write(f), f.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

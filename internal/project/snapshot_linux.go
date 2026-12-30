// Package project stages explicit, bounded project selections for an offline
// task. The host supplies a stable project tree and a drained output directory.
package project

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
)

const (
	ShellImportBytes    = 8 << 20
	ShellImportEntries  = 1024
	MaxImportBytes      = 128 << 20
	MaxImportEntries    = 16384
	MaxWorkspaceBytes   = 256 << 20
	MaxWorkspaceEntries = 32768
)

type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// Manifest is a local description of the admitted bytes, not a source of
// authority for staging or exporting. Entries includes directories.
type Manifest struct {
	Files       []File   `json:"files"`
	Directories []string `json:"directories,omitempty"`
	Entries     int      `json:"entries"`
	Bytes       int64    `json:"bytes"`
	Skipped     []string `json:"skipped,omitempty"`
}

type Snapshot struct {
	files      map[string][]byte
	dirs       map[string]bool // explicit directory selections authorize additions
	executable map[string]bool
	manifest   Manifest
}

// Inputs returns a new map. Its byte slices belong to the snapshot and must
// be treated as immutable, including while the host stages a workspace.
func (s *Snapshot) Inputs() map[string][]byte { return maps.Clone(s.files) }

func (s *Snapshot) Directories() []string { return slices.Clone(s.manifest.Directories) }

func (s *Snapshot) Manifest() Manifest {
	m := s.manifest
	m.Files = slices.Clone(m.Files)
	m.Directories = s.Directories()
	m.Skipped = slices.Clone(m.Skipped)
	return m
}

func excluded(part string) bool {
	switch part {
	case ".git", ".hg", ".svn", ".env", ".ssh", ".aws", ".gnupg", ".netrc", "node_modules", "dist", "build":
		return true
	}
	return strings.HasPrefix(part, ".env.") || strings.HasSuffix(part, ".key") || strings.HasSuffix(part, ".pem")
}

// Keep names representable both in the local JSON manifest and in Git's
// quoted patch format. Do not normalize untrusted paths into accepted ones.
func valid(name string) bool {
	return name != "." && len(name) < 4096 && fs.ValidPath(name) &&
		strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

type limits struct {
	bytes   int64
	entries int
}

var errChanged = errors.New("project entry changed")

// Import reads each selected file once, even for overlapping selections.
// Required parent directories count toward the entry limit. Only an explicit
// directory selection authorizes new files below it. If supplied, admit checks
// the unique logical byte count before reading any file contents.
func Import(ctx context.Context, root string, selections []string, admit func(int64) error) (*Snapshot, error) {
	return importFiles(ctx, root, selections, limits{MaxImportBytes, MaxImportEntries}, admit)
}

func ImportShell(ctx context.Context, root string, selections []string, admit func(int64) error) (*Snapshot, error) {
	return importFiles(ctx, root, selections, limits{ShellImportBytes, ShellImportEntries}, admit)
}

func importFiles(ctx context.Context, root string, selections []string, limit limits, admit func(int64) error) (*Snapshot, error) {
	if len(selections) == 0 || len(selections) > limit.entries {
		return nil, errors.New("invalid project selection count")
	}
	s := &Snapshot{files: make(map[string][]byte), dirs: make(map[string]bool), executable: make(map[string]bool)}
	err := withTree(ctx, root, limit, func(t *tree) error {
		for _, name := range selections {
			if !valid(name) {
				return errors.New("invalid project selection")
			}
			for _, part := range strings.Split(name, "/") {
				if excluded(part) {
					return errors.New("excluded project selection")
				}
			}
			// Validate all parents individually, without scanning siblings.
			for i := range name {
				if name[i] == '/' {
					if err := t.inspect(name[:i], false); err != nil {
						return err
					}
				}
			}
			if err := t.inspect(name, true); err != nil {
				return err
			}
			if t.entries[name].IsDir() {
				s.dirs[name] = true
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if admit != nil {
			if err := admit(t.bytes); err != nil {
				return err
			}
		}
		m := &s.manifest
		m.Entries, m.Bytes, m.Skipped = len(t.entries), t.bytes, slices.Sorted(maps.Keys(t.skipped))
		for _, name := range slices.Sorted(maps.Keys(t.entries)) {
			info := t.entries[name]
			if info.IsDir() {
				m.Directories = append(m.Directories, name)
				continue
			}
			data, err := t.readFile(name)
			if err != nil {
				return err
			}
			s.files[name] = data
			s.executable[name] = info.Mode()&0111 != 0
			m.Files = append(m.Files, File{name, info.Size()})
		}
		if len(m.Files) == 0 {
			return errors.New("no selected project files")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

type tree struct {
	ctx               context.Context
	root              *os.Root
	limit             limits
	entries           map[string]os.FileInfo
	expanded, skipped map[string]bool
	bytes             int64
}

// The sandbox's directory pin rejects symlinks in the host path. os.Root
// confines later opens. Check identity and metadata after the complete walk
// so a change to an early entry also invalidates the staged result.
func withTree(ctx context.Context, path string, limit limits, visit func(*tree) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if path == "" || slices.Contains(strings.Split(path, "/"), "..") {
		return errors.New("invalid project root")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	pin, err := linux.PinDirectory(abs)
	if err != nil {
		return err
	}
	defer pin.Close()
	before, err := pin.Stat()
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return err
	}
	defer root.Close()
	if info, err := root.Stat("."); err != nil || !same(before, info) {
		return errChanged
	}
	t := &tree{ctx: ctx, root: root, limit: limit, entries: make(map[string]os.FileInfo),
		expanded: make(map[string]bool), skipped: make(map[string]bool)}
	if err := visit(t); err != nil {
		return err
	}
	for name, old := range t.entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if info, err := root.Lstat(name); err != nil || !same(old, info) {
			return errChanged
		}
	}
	if info, err := pin.Stat(); err != nil || !same(before, info) {
		return errChanged
	}
	if err := linux.CheckDirectory(pin); err != nil {
		return err
	}
	return ctx.Err()
}

func same(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() &&
		a.ModTime() == b.ModTime() && a.Sys().(*syscall.Stat_t).Ctim == b.Sys().(*syscall.Stat_t).Ctim
}

func (t *tree) inspect(name string, recursive bool) error {
	if err := t.ctx.Err(); err != nil {
		return err
	}
	info := t.entries[name]
	if info == nil {
		if !valid(name) || len(t.entries) >= t.limit.entries {
			return errors.New("invalid project path or entry limit exceeded")
		}
		var err error
		info, err = t.root.Lstat(name)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			// A hard link can give an excluded credential or an unselected
			// file an otherwise admissible name inside the project.
			if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || !recursive {
				return errors.New("unsupported project entry")
			}
			if info.Size() < 0 || info.Size() > t.limit.bytes-t.bytes {
				return errors.New("project byte limit exceeded")
			}
			t.bytes += info.Size()
		}
		t.entries[name] = info
	}
	if recursive && info.IsDir() && !t.expanded[name] {
		t.expanded[name] = true
		return t.walk(name)
	}
	return nil
}

// walk reads bounded batches, including when a directory is much larger
// than the project limit. Exclusions apply before descending on import.
// The output tree instead rejects excluded entries anywhere.
func (t *tree) walk(parent string) error {
	dir, err := t.root.OpenFile(parent, syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	if parent != "." {
		if info, err := dir.Stat(); err != nil || !same(t.entries[parent], info) {
			return errChanged
		}
	}
	for {
		if err := t.ctx.Err(); err != nil {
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
			name := filepath.Join(parent, entry.Name())
			if excluded(entry.Name()) {
				if t.skipped == nil || !valid(name) || len(t.skipped) >= t.limit.entries {
					return errors.New("excluded output or too many exclusions")
				}
				t.skipped[name] = true
				continue
			}
			if err := t.inspect(name, true); err != nil {
				return err
			}
		}
	}
}

func (t *tree) readFile(name string) ([]byte, error) {
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	f, err := t.root.OpenFile(name, syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info := t.entries[name]
	if opened, err := f.Stat(); err != nil || !same(info, opened) {
		return nil, errChanged
	}
	data := make([]byte, info.Size())
	for offset := 0; offset < len(data); {
		if err := t.ctx.Err(); err != nil {
			return nil, err
		}
		end := min(offset+64<<10, len(data))
		if _, err := io.ReadFull(f, data[offset:end]); err != nil {
			return nil, fmt.Errorf("reading project file: %w", err)
		}
		offset = end
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, errChanged
	}
	return data, nil
}

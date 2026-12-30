package runtime

import (
	"context"
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"go/version"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// GoParallelismEnv bounds default build parallelism after memory admission.
// Both values occupy the same number of bytes during preflight and launch.
func GoParallelismEnv(r workload.ResourceSpec) string {
	if r.CPUMilliCores < 2000 || r.MemoryBytes < 1<<30 {
		return "GOMAXPROCS=1"
	}
	return "GOMAXPROCS=2"
}

// The operator supplies a release verified when installed. Pin its directory
// for both the smoke run and the subsequent task. A pin does not freeze file
// contents: the operator must not modify this tree during a task.
type GoToolchain struct {
	dir     *os.File
	version string
}

func (tc *GoToolchain) Version() string { return tc.version }
func (tc *GoToolchain) Close() error    { return tc.dir.Close() }

func OpenGoToolchain(ctx context.Context, path, expected string) (*GoToolchain, error) {
	if !version.IsValid(expected) {
		return nil, errors.New("expected a Go release version such as go1.25.0")
	}
	dir, err := linux.PinDirectory(path)
	if err != nil {
		return nil, err
	}
	tc := &GoToolchain{dir: dir, version: expected}
	if err := tc.inspect(ctx); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return tc, nil
}

func (tc *GoToolchain) inspect(ctx context.Context) error {
	root, err := os.OpenRoot(tc.dir.Name())
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Stat(".")
	pinned, pinErr := tc.dir.Stat()
	if err != nil || pinErr != nil || !os.SameFile(info, pinned) {
		return errors.New("Go installation changed")
	}
	if info, err := root.Stat("VERSION"); err != nil || !info.Mode().IsRegular() {
		return errors.New("missing or invalid Go VERSION")
	}
	f, err := root.Open("VERSION")
	if err != nil {
		return errors.New("missing Go VERSION")
	}
	data, err := io.ReadAll(io.LimitReader(f, 512))
	f.Close()
	line, _, _ := strings.Cut(string(data), "\n")
	if err != nil || len(data) == 512 || line != tc.version {
		return errors.New("Go release version mismatch")
	}
	// os.Root follows relative links only within this tree. Reject dangling
	// links and external distro symlinks even if they work on this host.
	if err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := root.Stat(name)
		if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
			return fmt.Errorf("invalid Go release entry %q", name)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return fmt.Errorf("untrusted Go release entry %q", name)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, name := range []string{"src/runtime/runtime.go", "src/fmt/print.go", "pkg/include/textflag.h", "go.env"} {
		info, err := root.Stat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("missing Go support file %s", name)
		}
	}
	for _, name := range []string{"bin/go", "bin/gofmt", "pkg/tool/linux_amd64/compile", "pkg/tool/linux_amd64/asm", "pkg/tool/linux_amd64/link", "pkg/tool/linux_amd64/vet"} {
		if err := checkGoTool(root, name, tc.version); err != nil {
			return fmt.Errorf("Go tool %s: %w", name, err)
		}
	}
	return linux.CheckDirectory(tc.dir)
}

func checkGoTool(root *os.Root, name, expected string) error {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("not executable")
	}
	meta, err := buildinfo.Read(f)
	if err != nil || meta.GoVersion != expected {
		return errors.New("unexpected tool build version")
	}
	image, err := elf.NewFile(f)
	if err != nil || image.Machine != elf.EM_X86_64 || image.Class != elf.ELFCLASS64 || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return errors.New("expected an amd64 executable")
	}
	defer image.Close()
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP {
			b, err := io.ReadAll(io.LimitReader(p.Open(), 256))
			if err != nil || string(b) != "/lib64/ld-linux-x86-64.so.2\x00" {
				return errors.New("interpreter absent from shell base")
			}
		}
	}
	libs, err := image.ImportedLibraries()
	if err != nil {
		return err
	}
	for _, lib := range libs {
		if lib != "libc.so.6" {
			return errors.New("library absent from shell base")
		}
	}
	return nil
}

const (
	GoWorkspaceBytes = 256 << 20
	GoWorkspaceFiles = 32768
	GoMinFreeBytes   = 64 << 20
	GoCacheBytes     = 512 << 20
	GoCacheFiles     = 32768
)

func containsPath(parent, child string) bool {
	return parent == child || strings.HasPrefix(child, parent+"/")
}

// EnableGo attaches a private cache on a second quota-backed filesystem.
// Only the trusted binding path calls this, before the workspace is published.
// The host owns both disposable volumes. It releases them after CloseTask.
func (ws *Workspace) EnableGo(tc *GoToolchain, cacheParent string) error {
	if tc == nil || tc.dir == nil || ws.goRoot != nil {
		return errors.New("invalid Go profile binding")
	}
	if err := linux.CheckDirectory(tc.dir); err != nil {
		return err
	}
	paths := []string{tc.dir.Name(), ws.dir.Name(), cacheParent}
	for i, a := range paths {
		for _, b := range paths[i+1:] {
			if containsPath(a, b) || containsPath(b, a) {
				return errors.New("overlapping Go profile sources")
			}
		}
	}
	parent, err := OpenWorkspace("cache-root", cacheParent)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.CheckQuota(GoCacheBytes, GoCacheFiles); err != nil {
		return fmt.Errorf("Go cache quota: %w", err)
	}
	var wstat, cstat syscall.Stat_t
	if syscall.Fstat(int(ws.dir.Fd()), &wstat) != nil || syscall.Fstat(int(parent.dir.Fd()), &cstat) != nil ||
		wstat.Dev == cstat.Dev || cstat.Uid != uint32(os.Geteuid()) || cstat.Mode&0022 != 0 {
		return errors.New("Go cache requires a separate private filesystem")
	}
	root, err := os.OpenRoot(cacheParent)
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || !parent.Matches(info) {
		return errors.New("cache parent changed")
	}
	cacheName := "cache-" + filepath.Base(ws.dir.Name())
	if err := root.Mkdir(cacheName, 0700); err != nil {
		return err
	}
	cache, err := OpenWorkspace("go-cache", filepath.Join(cacheParent, cacheName))
	if err != nil {
		return err
	}
	info, err = root.Stat(cacheName)
	if err != nil || !cache.Matches(info) || parent.Check() != nil {
		cache.Close()
		return errors.New("Go cache changed during setup")
	}
	ws.goRoot, ws.goCache = tc, cache
	return nil
}

// RequireFree uses available blocks (excluding reserved blocks), on the
// actual pinned filesystem *after* staging. Logical sizes omit block padding.
func (ws *Workspace) RequireFree(bytes uint64) error {
	if err := ws.Check(); err != nil {
		return err
	}
	var s syscall.Statfs_t
	if err := syscall.Fstatfs(int(ws.dir.Fd()), &s); err != nil {
		return err
	}
	if !enoughFree(s, bytes) {
		return errors.New("insufficient free workspace storage after import")
	}
	return nil
}

func enoughFree(s syscall.Statfs_t, bytes uint64) bool {
	if s.Frsize <= 0 || s.Bavail > s.Blocks {
		return false
	}
	return bytes == 0 || s.Bavail > (bytes-1)/uint64(s.Frsize)
}

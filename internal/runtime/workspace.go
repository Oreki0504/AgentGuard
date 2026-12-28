package runtime

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// Workspace pins a trusted task directory for the lifetime of its binding.
// The Workload carries only the logical identity and authorized access.
type Workspace struct {
	id      string
	dir     *os.File
	goRoot  *GoToolchain // borrowed from the trusted operator
	goCache *Workspace
}

// OpenWorkspace rejects non-canonical paths and symlinks at any level.
func OpenWorkspace(id, path string) (*Workspace, error) {
	if id == "" || !utf8.ValidString(path) {
		return nil, fmt.Errorf("invalid workspace identity or path")
	}
	dir, err := linux.PinDirectory(path)
	if err != nil {
		return nil, err
	}
	return &Workspace{id: id, dir: dir}, nil
}

// Check rejects missing, replaced and closed bindings. The session verifies
// its own mount descriptor against the same pin again before launch.
func (ws *Workspace) Check() error {
	if ws == nil || ws.dir == nil {
		return fmt.Errorf("missing workspace binding")
	}
	if ws.goRoot != nil {
		if err := linux.CheckDirectory(ws.goRoot.dir); err != nil {
			return err
		}
		if err := ws.goCache.CheckQuota(GoCacheBytes, GoCacheFiles); err != nil {
			return err
		}
	}
	return linux.CheckDirectory(ws.dir)
}

// CheckQuota verifies a host-provisioned byte and inode ceiling on the pinned
// filesystem. Free space is not a quota. The trusted host must dedicate the
// filesystem to the task and keep its limits in force through retention.
func (ws *Workspace) CheckQuota(maxBytes, maxFiles uint64) error {
	if err := ws.Check(); err != nil {
		return err
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(ws.dir.Fd()), &fs); err != nil {
		return err
	}
	if !withinStorageLimit(fs, maxBytes, maxFiles) {
		return fmt.Errorf("workspace filesystem exceeds the configured storage bounds")
	}
	return nil
}

func withinStorageLimit(fs syscall.Statfs_t, maxBytes, maxFiles uint64) bool {
	const tmpfs, fuse = 0x01021994, 0x65735546
	// FUSE can report a preferred I/O size different from the fundamental
	// size used for block counts. Divide the ceiling to avoid overflow.
	return (fs.Type == tmpfs || fs.Type == fuse) && fs.Frsize > 0 &&
		fs.Blocks > 0 && fs.Blocks <= maxBytes/uint64(fs.Frsize) &&
		fs.Files > 0 && fs.Files <= maxFiles
}

// Matches verifies that the pin identifies an allocation recorded by its owner.
func (ws *Workspace) Matches(info os.FileInfo) bool {
	if ws == nil || ws.dir == nil || info == nil {
		return false
	}
	pinned, err := ws.dir.Stat()
	return err == nil && os.SameFile(info, pinned)
}

// Close releases the pin after all requests have drained. It never removes files.
func (ws *Workspace) Close() error {
	if ws == nil || ws.dir == nil {
		return os.ErrInvalid
	}
	err := ws.dir.Close()
	if ws.goCache != nil {
		err = errors.Join(err, ws.goCache.Close())
	}
	return err
}

func rejectWorkspace(err error) error {
	return &RejectedError{Reason: ReasonRejectedSecurity, Detail: "workspace", Err: err}
}

// forWorkspace is shared by policy preflight and execution. Only initial
// policy preflight may validate a none mapping before a directory exists.
func (base *SandboxConfig) forWorkspace(intent workload.SecuritySpec, ws *Workspace) (*SandboxConfig, error) {
	if base == nil || intent.Isolation != workload.IsolationRestricted || !intent.Workspace.Valid() {
		return nil, rejectWorkspace(fmt.Errorf("missing restricted workspace intent"))
	}
	// Discard every legacy directory mapping, including workspace and
	// scratch aliases. The Guest always has private /tmp and, for none,
	// a private /workspace. Never edit the shared backing array.
	s := *base
	s.Mounts = nil
	if ws == nil && intent.Workspace == workload.WorkspaceNone {
		return &s, nil
	}
	if ws == nil || ws.id != intent.WorkspaceID {
		return nil, rejectWorkspace(fmt.Errorf("workspace identity mismatch"))
	}
	if err := ws.Check(); err != nil {
		return nil, rejectWorkspace(err)
	}
	if ws.goRoot != nil && intent.Workspace != workload.WorkspaceNone {
		s.goRoot = ws.goRoot.dir.Name()
		s.goCache = ws.goCache.dir.Name()
	}
	path := ws.dir.Name()
	inside := func(name string) bool {
		return name == path || strings.HasPrefix(name, path+"/")
	}
	if inside(s.Launcher) || inside(linux.BootstrapPath) || inside(s.RootfsBase) {
		return nil, rejectWorkspace(fmt.Errorf("workspace overlaps sandbox infrastructure"))
	}
	for _, file := range s.Files {
		if inside(file.Source) {
			return nil, rejectWorkspace(fmt.Errorf("workspace overlaps approved file"))
		}
	}
	if intent.Workspace != workload.WorkspaceNone {
		s.Mounts = []linux.BindMount{{Source: path, Target: "/workspace", ReadOnly: intent.Workspace == workload.WorkspaceReadOnly}}
	}
	return &s, nil
}

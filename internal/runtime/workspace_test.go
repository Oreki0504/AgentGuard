package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func testWorkspace(t *testing.T) (*Workspace, string) {
	t.Helper()
	dir := t.TempDir()
	ws, err := OpenWorkspace("task-files", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	return ws, dir
}

func workspaceSpec(mode workload.WorkspaceAccess) workload.Spec {
	return testSpec(workload.Spec{Command: "/bin/sh", WorkingDir: "/workspace", Security: workload.SecuritySpec{
		Isolation: workload.IsolationRestricted, Workspace: mode, WorkspaceID: "task-files",
	}})
}

func TestWorkspaceQuotaUsesTotalCapacity(t *testing.T) {
	const size, files = 8 << 20, 1024
	fs := syscall.Statfs_t{Type: 0x65735546, Frsize: 1024, Bsize: 4096, Blocks: size / 1024, Files: files}
	if !withinStorageLimit(fs, size, files) || withinStorageLimit(fs, size-1, files) || withinStorageLimit(fs, size, files-1) {
		t.Fatal("expected exact byte and inode ceilings independent of free space and preferred I/O size")
	}
	fs.Type = 0x01021994
	if !withinStorageLimit(fs, size, files) {
		t.Fatal("rejected bounded tmpfs")
	}
	for name, change := range map[string]func(*syscall.Statfs_t){
		"unsupported filesystem": func(s *syscall.Statfs_t) { s.Type = 0 },
		"unknown block size":     func(s *syscall.Statfs_t) { s.Frsize = 0 },
		"unlimited blocks":       func(s *syscall.Statfs_t) { s.Blocks = 0 },
		"unlimited inodes":       func(s *syscall.Statfs_t) { s.Files = 0 },
		"overflow":               func(s *syscall.Statfs_t) { s.Blocks = 1 << 54 },
	} {
		invalid := fs
		change(&invalid)
		if withinStorageLimit(invalid, size, files) {
			t.Error("accepted", name)
		}
	}
}

func TestWorkspacePinRejectsUnsafePathsAndReplacement(t *testing.T) {
	ws, dir := testWorkspace(t)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Dir(dir), alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/", "relative", dir + "/.", dir + "/", dir + "/missing", "/usr/bin/dash", alias, filepath.Join(alias, filepath.Base(dir))} {
		if opened, err := OpenWorkspace("test", path); err == nil {
			opened.Close()
			t.Fatalf("accepted %q", path)
		}
	}
	if err := ws.Check(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := ws.Check(); err == nil {
		t.Fatal("accepted missing workspace")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ws.Check(); err == nil {
		t.Fatal("accepted replacement")
	}
}

func TestWorkspacePrivateMappings(t *testing.T) {
	ws, dir := testWorkspace(t)
	legacy := []linux.BindMount{
		{Source: "/old", Target: "/workspace"}, {Source: dir, Target: "/scratch"}, {Source: "/other", Target: "/data"},
	}
	base := &SandboxConfig{Mounts: slices.Clone(legacy)}
	var wg sync.WaitGroup
	for _, mode := range []workload.WorkspaceAccess{workload.WorkspaceReadOnly, workload.WorkspaceReadWrite, workload.WorkspaceNone} {
		wg.Go(func() {
			for range 8 {
				mapped, err := base.forWorkspace(workspaceSpec(mode).Security, ws)
				if err != nil {
					t.Error(err)
					return
				}
				if mode == workload.WorkspaceNone {
					if len(mapped.Mounts) != 0 {
						t.Error("none inherited a host directory")
					}
					continue
				}
				want := linux.BindMount{Source: dir, Target: "/workspace", ReadOnly: mode == workload.WorkspaceReadOnly}
				if len(mapped.Mounts) != 1 || mapped.Mounts[0] != want {
					t.Errorf("%s mapping=%v", mode, mapped.Mounts)
					return
				}
				mapped.Mounts[0].Source = "/changed"
			}
		})
	}
	wg.Wait()
	if !slices.Equal(base.Mounts, legacy) {
		t.Fatal("legacy profile changed")
	}
}

func TestWorkspacePreflightUsesActualMount(t *testing.T) {
	ws, dir := testWorkspace(t)
	rt := &Runtime{guard: testGuard(), sandbox: &SandboxConfig{
		RootfsBase: "/tmp", StartupTimeout: time.Second,
		Files: []linux.File{{Source: "/usr/bin/dash", Target: "/bin/sh"}},
	}}
	none := workspaceSpec(workload.WorkspaceNone)
	rw := workspaceSpec(workload.WorkspaceReadWrite)
	if err := rt.CheckWorkspaceSpecsForID([]workload.Spec{none}, "sample", nil); err != nil {
		t.Fatal(err)
	}
	if err := rt.CheckWorkspaceSpecsForID([]workload.Spec{none, rw}, "sample", ws); err != nil {
		t.Fatal(err)
	}
	if err := rt.CheckWorkspaceSpecsForID([]workload.Spec{rw}, "sample", nil); err == nil {
		t.Fatal("accepted unbound write")
	}
	if err := rt.CheckSandboxSpecsForID([]workload.Spec{none}, "sample"); err == nil {
		t.Fatal("legacy preflight accepted workspace intent")
	}
	// The bind path takes space in the launch frame. Authorizing a command
	// against only the empty profile must not allow an oversized bound launch.
	lifecycle, err := rt.lifecycleFor(none)
	if err != nil {
		t.Fatal(err)
	}
	none.Args = []string{""}
	cfg := rt.sandbox.launchConfig("sample", none, lifecycle, validationRootfs("/tmp"))
	frame, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	none.Args[0] = strings.Repeat("x", linux.MaxConfigSize-len(frame))
	rw.Args = none.Args
	if err := rt.CheckWorkspaceSpecsForID([]workload.Spec{none}, "sample", ws); err != nil {
		t.Fatal(err)
	}
	if err := rt.CheckWorkspaceSpecsForID([]workload.Spec{rw}, "sample", ws); err == nil {
		t.Fatal("missing mount size in preflight")
	}
	rt.sandbox.Files[0].Source = filepath.Join(dir, "tool")
	if err := rt.CheckWorkspaceSpecsForID([]workload.Spec{workspaceSpec(workload.WorkspaceNone)}, "sample", ws); err == nil {
		t.Fatal("accepted task file as an approved tool")
	}
}

func TestWorkspaceRejectsInvalidBindingBeforeAdmission(t *testing.T) {
	ws, _ := testWorkspace(t)
	for _, tc := range []struct {
		name    string
		binding *Workspace
		mode    workload.WorkspaceAccess
		legacy  bool
	}{
		{"legacy", ws, workload.WorkspaceReadOnly, true},
		{"missing", nil, workload.WorkspaceNone, false},
		{"mismatch", &Workspace{id: "different", dir: ws.dir}, workload.WorkspaceReadWrite, false},
		{"empty", &Workspace{}, workload.WorkspaceNone, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, backend, _ := newTestRuntime(nil)
			rt.sandbox = &SandboxConfig{}
			w, err := workload.New("bound", workspaceSpec(tc.mode))
			if err != nil {
				t.Fatal(err)
			}
			var result runner.Result
			if tc.legacy {
				result, err = rt.Run(context.Background(), w)
			} else {
				result, err = rt.RunWithWorkspace(context.Background(), w, tc.binding)
			}
			var rejected *RejectedError
			if !errors.As(err, &rejected) || result.Reason != ReasonRejectedSecurity || result.Detail != "workspace" ||
				w.State() != workload.StateFailed || backend.created {
				t.Fatalf("result=%+v err=%v created=%v", result, err, backend.created)
			}
		})
	}
}

func TestWorkspaceReplacedAfterAdmission(t *testing.T) {
	ws, dir := testWorkspace(t)
	rt, _, group := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		t.Error("replacement reached launcher")
		return runner.Result{}, errors.New("unexpected execution")
	})
	rt.sandbox = &SandboxConfig{RootfsBase: t.TempDir(), StartupTimeout: time.Second,
		Files: []linux.File{{Source: "/usr/bin/dash", Target: "/bin/sh"}}}
	var events []audit.Event
	rt.audit = audit.SinkFunc(func(e audit.Event) { events = append(events, e) })
	// Deterministically swap the directory after validation, just before the
	// session opens its own descriptor. A second path check alone is insufficient.
	bootstrap := rt.openBootstrap
	rt.openBootstrap = func() (*os.File, error) {
		if err := os.Rename(dir, dir+"-original"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return bootstrap()
	}
	w, err := workload.New("replaced", workspaceSpec(workload.WorkspaceReadWrite))
	if err != nil {
		t.Fatal(err)
	}
	result, err := rt.RunWithWorkspace(context.Background(), w, ws)
	if err == nil || !strings.Contains(err.Error(), "approved directory changed") ||
		result.Reason != ReasonPrepareFailed || !w.StartedAt().IsZero() || !group.removeCalled {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	for _, event := range events {
		if strings.Contains(event.Detail+event.Reason, dir) {
			t.Fatal("workspace path leaked to audit")
		}
	}
}

package toolgateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestCancellationDuringStagingLeavesNoManagedFiles(t *testing.T) {
	p := shellTestPolicy(t)
	g, _ := fakeShellGateway(t, p)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g.checkQuota = func(*agruntime.Workspace, uint64, uint64) error {
		cancel()
		return nil
	}
	opts := ShellTaskOptions{
		MaxWorkspaceAccess: workload.WorkspaceReadWrite,
		Directories:        []string{"dir/empty"}, Inputs: map[string][]byte{"dir/f": []byte("data")},
	}
	if _, err := g.BindShellTaskContext(ctx, "agent-1", "shell-1", opts); !errors.Is(err, context.Canceled) {
		t.Fatal("did not cancel staging", err)
	}
	if entries, err := os.ReadDir(p.WorkspaceRoot); err != nil || len(entries) != 0 {
		t.Fatal("leaked managed files", entries, err)
	}
}

func TestProfileCommandBytesAndAccess(t *testing.T) {
	p := shellTestPolicy(t)
	r := p.ShellRules[0]
	if r.ScriptLimit() != MaxShellScriptBytes || !slices.Equal(r.command("x").Env, []string{"LC_ALL=C", "PATH=/bin"}) {
		t.Error("changed shell authority")
	}
	r.GoToolchain = new(agruntime.GoToolchain)
	r.GoCacheRoot = "/tmp/cache"
	r.MaxStorageBytes, r.MaxStorageFiles = agruntime.GoWorkspaceBytes, agruntime.GoWorkspaceFiles
	if err := r.normalize(); err != nil {
		t.Fatal(err)
	}
	cmd := r.command("x")
	for _, pair := range []string{"PATH=/opt/go/bin:/bin", "GOWORK=off", "GOPROXY=off", "GOROOT=/opt/go", "CGO_ENABLED=0", "GOENV=off", "GOTOOLCHAIN=local", "GOCACHE=/cache/go", "GOTMPDIR=/build"} {
		if !slices.Contains(cmd.Env, pair) {
			t.Error("missing", pair)
		}
	}
	if r.ScriptLimit() >= MaxShellScriptBytes {
		t.Error("ignored profile-specific environment bytes")
	}
	// The launch-time Go parallelism setting must fit even at the exact
	// script boundary. Snapshot accounts for argv and env terminators.
	for _, extra := range []int{0, 1} {
		c := r.command(strings.Repeat("a", r.ScriptLimit()+extra))
		c.Env = append(c.Env, agruntime.GoParallelismEnv(r.Resources))
		_, err := snapshot(ToolRequest{Command: c, Capabilities: []Capability{CommandExecution}})
		if (err == nil) != (extra == 0) {
			t.Errorf("Go script boundary +%d: %v", extra, err)
		}
	}
	g := Gateway{policy: p}
	task := &task{shell: &shellTask{rule: r}, maxAccess: workload.WorkspaceReadWrite}
	for _, tt := range []struct {
		size     int
		access   workload.WorkspaceAccess
		decision Decision
	}{
		{r.ScriptLimit(), workload.WorkspaceReadOnly, Allow}, {r.ScriptLimit() + 1, workload.WorkspaceReadOnly, Deny}, {1, workload.WorkspaceNone, Deny},
	} {
		eval, _ := g.shellPolicy(task, ShellRequest{Script: strings.Repeat("a", tt.size), WorkspaceAccess: tt.access})
		if eval.Decision != tt.decision {
			t.Fatal(tt, eval)
		}
	}
}

func TestStagingStoragePressureRollsBack(t *testing.T) {
	path := t.TempDir()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("insufficient free workspace storage after import")
	opts := &ShellTaskOptions{Inputs: map[string][]byte{"internal/p/file": []byte("selected"), "go.mod": []byte("module test")},
		Directories: []string{"internal/p/empty", "internal"}}
	err = stageFiles(t.Context(), path, info, opts, func() error {
		if st, err := os.Stat(filepath.Join(path, "internal/p/empty")); err != nil || !st.IsDir() {
			t.Fatal("missing empty directory")
		}
		b, err := os.ReadFile(filepath.Join(path, "internal/p/file"))
		if err != nil || string(b) != "selected" {
			t.Fatal("checked before staging")
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatal("lost post-staging error", err)
	}
	list, err := os.ReadDir(path)
	if err != nil || len(list) != 0 {
		t.Fatal("retained failed selection", list, err)
	}
}

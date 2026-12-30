package task

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/networkgateway"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

type session struct {
	execute          func(context.Context, toolgateway.ShellRequest) toolgateway.ToolResult
	drain            func(bool) (toolgateway.TaskOutput, error)
	cleanup          func() error
	workspace, cache *volume
	scriptLimit      int
}

func (s *session) finish(cancel bool) (toolgateway.TaskOutput, error) {
	defer boundVolumeIO(s.workspace, s.cache)()
	return s.drain(cancel)
}

func (s *session) usage() (*uint64, *uint64) {
	defer boundVolumeIO(s.workspace, s.cache)()
	return s.workspace.usedBytes(), s.cache.usedBytes()
}

type binding struct {
	id, subject string
	access      workload.WorkspaceAccess
	inputs      map[string][]byte
	directories []string
	task        Sandbox
	tools       *agruntime.GoToolchain
	sink        audit.Sink
	network     *networkgateway.Gateway
}

func (s Sandbox) runtimeConfig() agruntime.Config {
	return agruntime.Config{CgroupRoot: s.CgroupRoot, Host: s.Host,
		Baseline: s.Baseline, Admission: s.Admission, Lifecycle: s.Lifecycle}
}

func (s Sandbox) admitImport(bytes int64) error {
	cfg, err := s.runtimeConfig().ResolveHost()
	if err != nil {
		return err
	}
	resources, err := ProfileResources(s.Profile, cfg.Baseline)
	if err != nil {
		return err
	}
	// Only test whether the snapshot and the profile's minimum will fit.
	// Each workload sizes its own limit from a fresh measurement at launch.
	_, err = cfg.Admission.Probe(cfg.Host, cfg.CgroupRoot, resources, bytes)
	return err
}

// The native path binds the Tool Gateway in-process. No user script is ever
// passed to a host shell or to a fallback runner on a failed preflight.
func bindSandbox(ctx context.Context, b binding) (_ *session, err error) {
	files, err := linux.OfflineFiles()
	if err != nil {
		return nil, err
	}
	if b.network != nil {
		const ca = "/etc/ssl/certs/ca-certificates.crt"
		files = append(files, linux.File{Source: ca, Target: ca})
	}
	if err := linux.CheckTaskFiles(files); err != nil {
		return nil, err
	}
	cfg := b.task.runtimeConfig()
	cfg.Audit = b.sink
	cfg.Sandbox = &agruntime.SandboxConfig{
		Network: b.network, Launcher: b.task.Launcher, RootfsBase: "/tmp",
		StartupTimeout: b.task.StartupTimeout, Files: files,
	}
	rt, err := agruntime.New(cfg)
	if err != nil {
		return nil, err
	}
	resources, err := ProfileResources(b.task.Profile, rt.Baseline())
	if err != nil {
		return nil, err
	}
	rule := toolgateway.ShellRule{
		SubjectID: b.subject, TaskID: b.id, Resource: "native-shell", MaxWorkspaceAccess: b.access,
		DefaultTimeout: b.task.ShellTimeout, MaxTimeout: b.task.maxShellTimeout(),
		Resources:       resources,
		MaxStorageBytes: 8 << 20, MaxStorageFiles: 1024,
	}
	var ws, cache *volume
	cleanup := func() error { return errors.Join(cache.Close(), ws.Close()) }
	defer func() {
		if err != nil {
			if closeErr := cleanup(); closeErr != nil {
				err = errors.Join(err, errCleanup, closeErr)
			}
		}
	}()
	if b.task.Profile == Go {
		if b.tools == nil {
			return nil, errors.New("Go requires a verified toolchain")
		}
		rule.Resource = "go-shell"
		rule.MaxStorageBytes, rule.MaxStorageFiles = agruntime.GoWorkspaceBytes, agruntime.GoWorkspaceFiles
		cache, err = openVolume(ctx, b.task.Fuse2fs, agruntime.GoCacheBytes, agruntime.GoCacheFiles)
		if err != nil {
			return nil, err
		}
		rule.GoToolchain, rule.GoCacheRoot = b.tools, cache.path
	}
	ws, err = openVolume(ctx, b.task.Fuse2fs, int(rule.MaxStorageBytes), int(rule.MaxStorageFiles))
	if err != nil {
		return nil, err
	}
	g, err := toolgateway.New(rt, toolgateway.StaticPolicy{
		ID: "native", Version: "1", WorkspaceRoot: ws.path, MaxWorkspaceAccess: b.access,
		ShellRules: []toolgateway.ShellRule{rule},
	}, b.sink)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	until, _ := ctx.Deadline()
	bound, err := g.BindShellTaskContext(ctx, b.subject, b.id, toolgateway.ShellTaskOptions{
		Inputs: b.inputs, Directories: b.directories, Deadline: until,
		MaxCalls: b.task.MaxShellCalls, MaxWorkspaceAccess: b.access,
	})
	if err != nil {
		return nil, err
	}
	return &session{
		scriptLimit: rule.ScriptLimit(), cleanup: cleanup,
		workspace: ws, cache: cache,
		execute: func(c context.Context, req toolgateway.ShellRequest) toolgateway.ToolResult {
			return g.ExecuteShell(c, bound, req)
		},
		drain: func(cancel bool) (toolgateway.TaskOutput, error) {
			if cancel {
				return g.CancelTask(bound)
			}
			return g.CloseTask(bound)
		},
	}, nil
}

const smokeScript = `set -e
go version
go build -o /build/probe .
/build/probe
go test -count=1 -v ./...
`

var errQualificationAdmission = errors.New("host declined offline Go qualification")

// Use a dedicated, offline task with fresh volumes, no user inputs, and no
// provider. Require output from both the built program and the test process.
func qualify(ctx context.Context, b binding, o *output) (time.Duration, error) {
	start := time.Now()
	b.network = nil
	b.directories = nil
	b.task.MaxShellCalls = 1
	b.access = workload.WorkspaceReadOnly
	b.inputs = map[string][]byte{
		"go.mod":       []byte("module example.invalid/probe\n\ngo 1.22\n"),
		"main.go":      []byte("package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"compiled program ran\") }\n"),
		"main_test.go": []byte("package main\nimport \"testing\"\nfunc TestProbe(t *testing.T){ t.Log(\"test binary ran\") }\n"),
	}
	s, err := bindSandbox(ctx, b)
	if err != nil {
		return 0, err
	}
	res := s.execute(ctx, toolgateway.ShellRequest{Script: smokeScript})
	out, drainErr := s.finish(ctx.Err() != nil)
	if err := errors.Join(drainErr, s.cleanup()); err != nil {
		return 0, errors.Join(errCleanup, err)
	}
	// Keep bounded compiler diagnostics local and separate from the project's
	// observations, model history and public audit records.
	if err := writeJSON(o.dir, "qualification.json", res); err != nil {
		return 0, err
	}
	if res.Reason == agruntime.ReasonRejectedAdmission {
		return 0, fmt.Errorf("%w (%s, %s)", errQualificationAdmission, res.Outcome, res.Reason)
	}
	e := res.Execution
	if res.Outcome != toolgateway.Succeeded || out.Admitted != 1 || e == nil || e.StdoutTruncated || e.StderrTruncated ||
		!strings.Contains(e.Stdout, "go version "+b.tools.Version()+" linux/amd64\n") ||
		!strings.Contains(e.Stdout, "compiled program ran\n") || !strings.Contains(e.Stdout, "test binary ran\n") ||
		!strings.Contains(e.Stdout, "--- PASS: TestProbe") {
		return 0, fmt.Errorf("offline Go qualification failed (%s, %s)", res.Outcome, res.Reason)
	}
	return time.Since(start), nil
}

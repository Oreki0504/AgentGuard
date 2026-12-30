package task

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
	"github.com/Oreki0504/AgentGuard/internal/networkgateway"
	"github.com/Oreki0504/AgentGuard/internal/project"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

const (
	Shell = "shell"
	Go    = "go"
)

type Sandbox struct {
	Profile, Launcher, CgroupRoot, Fuse2fs string
	GoRoot, GoVersion                      string
	StartupTimeout                         time.Duration
	ShellTimeout                           time.Duration
	ReadOnly                               bool
	Network                                string
	Allow                                  []string
	MaxShellCalls                          uint64
	Host                                   agruntime.HostProbe
	Baseline                               agruntime.Baseline
	Admission                              agruntime.Admission
	Lifecycle                              agruntime.Lifecycle
}

type Config struct {
	Sandbox
	Project, Output string
	Selections      []string
	Timeout         time.Duration

	// Exactly one of a model-backed goal or a sequence of host scripts.
	Scripts               []string
	Goal, Model, Endpoint string
	MaxTurns              uint64
	ContextWindow         int
	SIWC                  bool
	Credential            func(context.Context) (string, error)
}

type Report struct {
	agent.Report
	TaskID        string                   `json:"task_id"`
	SubjectID     string                   `json:"subject_id"`
	Mode          string                   `json:"mode"`
	Profile       string                   `json:"profile"`
	Network       string                   `json:"network"`
	Access        workload.WorkspaceAccess `json:"workspace_access"`
	GoVersion     string                   `json:"go_version,omitempty"`
	Qualification time.Duration            `json:"qualification_ns,omitempty"`
	Provider      string                   `json:"provider,omitempty"`
	Model         string                   `json:"model,omitempty"`
	Attempts      uint64                   `json:"shell_attempts"`
	Partial       bool                     `json:"partial"`
	Candidate     string                   `json:"candidate,omitempty"`
	Independent   string                   `json:"independent_verification"`
	Cleanup       string                   `json:"cleanup"`
	WorkspaceUsed *uint64                  `json:"workspace_used_bytes,omitempty"`
	CacheUsed     *uint64                  `json:"cache_used_bytes,omitempty"`
	CleanupTime   time.Duration            `json:"cleanup_ns,omitempty"`
	Duration      time.Duration            `json:"duration_ns"`
}

// Import and Go qualification can be rejected before any project tool call.
func (r Report) AdmissionRejected(err error) bool {
	return r.Status == agent.Failed && (r.Reason == agruntime.ReasonRejectedAdmission || errors.Is(err, errQualificationAdmission) ||
		r.LastTool != nil && r.LastTool.Reason == agruntime.ReasonRejectedAdmission)
}

func (r *Report) fail(reason string) {
	r.Status, r.Reason = agent.Failed, reason
	r.Candidate, r.Partial = "", false
}

func (r *Report) stop(err error) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		r.Status, r.Reason = agent.Timeout, "task_deadline"
	case errors.Is(err, context.Canceled):
		r.Status, r.Reason = agent.Canceled, "task_canceled"
	default:
		return
	}
	r.Candidate, r.Partial = "", false
}

func overlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// ProfileResources bounds built-in targets by the operator's ceilings. The
// same policy is used by doctor, qualification and the project workspace.
func ProfileResources(profile string, b agruntime.Baseline) (workload.ResourceSpec, error) {
	r := workload.ResourceSpec{MemoryBytes: 128 << 20, MaxTasks: 128, CPUMilliCores: 500}
	if profile == Go {
		r = workload.ResourceSpec{MemoryBytes: 2 << 30, MinMemoryBytes: 512 << 20, MaxTasks: 256, CPUMilliCores: 2000}
	} else if profile != Shell {
		return workload.ResourceSpec{}, errors.New("unknown profile")
	}
	if b.MaxMemoryBytes != 0 && r.MemoryBytes > b.MaxMemoryBytes {
		if r.MinMemoryBytes == 0 || b.MaxMemoryBytes < r.MinMemoryBytes {
			return workload.ResourceSpec{}, fmt.Errorf("%s profile exceeds limits.max_memory", profile)
		}
		r.MemoryBytes = b.MaxMemoryBytes
	}
	if b.MaxTasks != 0 {
		r.MaxTasks = min(r.MaxTasks, b.MaxTasks)
	}
	if b.MaxCPUMilliCores != 0 {
		r.CPUMilliCores = min(r.CPUMilliCores, b.MaxCPUMilliCores)
	}
	return r, nil
}

func (s Sandbox) maxShellTimeout() time.Duration {
	if s.Baseline.MaxTimeout == 0 {
		return agruntime.DefaultMaxTimeout
	}
	return min(agruntime.DefaultMaxTimeout, s.Baseline.MaxTimeout)
}

// ValidateLimits rejects an incompatible profile before credentials or
// private storage are opened. Runtime still checks effective host capacity
// and admission for each workload, including the Go qualification.
func (s Sandbox) ValidateLimits() error {
	if _, err := agruntime.ResolveMaxTimeout(s.Baseline.MaxTimeout); err != nil {
		return err
	}
	if s.ShellTimeout < 0 || s.ShellTimeout > s.maxShellTimeout() {
		return fmt.Errorf("default shell timeout must not exceed %s", s.maxShellTimeout())
	}
	_, err := ProfileResources(s.Profile, s.Baseline)
	return err
}

func (c Config) validate() error {
	if err := c.ValidateLimits(); err != nil {
		return err
	}
	if c.StartupTimeout < 0 || c.StartupTimeout > linux.MaxStartupTimeout {
		return errors.New("invalid workload startup timeout")
	}
	switch c.Network {
	case "disabled":
		if len(c.Allow) != 0 {
			return errors.New("destinations require --network controlled")
		}
	case "controlled":
		if len(c.Allow) == 0 {
			return errors.New("controlled mode requires at least one approved host and port")
		}
	default:
		return errors.New("unknown network mode")
	}
	if c.Timeout <= 0 || c.ContextWindow < 0 || len(c.Selections) == 0 ||
		!filepath.IsAbs(c.Project) || filepath.Clean(c.Project) != c.Project || c.Project == "/" ||
		overlap(c.Project, c.Output) {
		return errors.New("require explicit project inputs, a separate output directory and a positive deadline")
	}
	switch c.Profile {
	case Shell:
		if c.GoRoot != "" || c.GoVersion != "" {
			return errors.New("Go settings require the Go profile")
		}
	case Go:
		if !filepath.IsAbs(c.GoRoot) || c.GoVersion == "" || overlap(c.GoRoot, c.Project) || overlap(c.GoRoot, c.Output) {
			return errors.New("require a separate approved Go installation and version")
		}
	default:
		return errors.New("unknown profile")
	}
	if len(c.Scripts) != 0 {
		if c.Goal != "" || c.Model != "" || c.Credential != nil || c.Endpoint != "" || c.SIWC || c.MaxTurns != 0 {
			return errors.New("scripted tasks cannot select a model")
		}
	} else if strings.TrimSpace(c.Goal) == "" || c.Credential == nil || c.Model == "" || c.MaxTurns == 0 {
		return errors.New("a goal, model, credential and positive max-turns are required")
	}
	return nil
}

var errCleanup = errors.New("task cleanup unconfirmed")

// Run is the only production entry point. A timeout covers preflight, storage,
// model calls, commands, and publication. Cleanup itself must still drain.
func Run(ctx context.Context, c Config) (Report, error) {
	return run(ctx, c, bindSandbox)
}

type binder func(context.Context, binding) (*session, error)

func run(parent context.Context, c Config, bind binder) (Report, error) {
	start := time.Now()
	if c.Network == "" {
		c.Network = "disabled"
	}
	if c.ShellTimeout == 0 {
		c.ShellTimeout = min(agruntime.DefaultTimeout, c.maxShellTimeout())
	}
	r := Report{
		TaskID: "task-" + rand.Text(), SubjectID: fmt.Sprintf("uid-%d", os.Geteuid()),
		Mode: "scripts", Profile: c.Profile, Network: c.Network, Access: workload.WorkspaceReadWrite, GoVersion: c.GoVersion,
		Independent: "not_run", Cleanup: "not_started",
	}
	if c.ReadOnly {
		r.Access = workload.WorkspaceReadOnly
	}
	r.fail("invalid_task")
	if err := c.validate(); err != nil {
		return r, err
	}
	ctx, cancel := context.WithDeadline(parent, start.Add(c.Timeout))
	defer cancel()
	if ctx.Err() != nil {
		r.stop(ctx.Err())
		return r, ctx.Err()
	}
	o, err := newOutput(c.Output)
	if err != nil {
		r.fail("output_unavailable")
		return r, err
	}
	defer o.close()
	log, err := createFile(o.dir, "audit.jsonl")
	if err != nil {
		r.fail("audit_failed")
		return r, err
	}
	a := taskAudit{audit.NewStream(log, 2*time.Second, cancel), r.TaskID, r.SubjectID}
	a.Record(audit.Event{Type: "task_started", Gateway: "task"})
	err = r.perform(ctx, c, o, a, start, bind)
	if errors.Is(err, errCleanup) {
		r.Cleanup = "failed"
		r.fail("cleanup_failed")
	} else {
		r.stop(ctx.Err())
	}
	r.Duration = time.Since(start)
	a.Record(audit.Event{Type: "task_drained", Gateway: "task", Duration: r.Duration, Outcome: r.Status, Reason: r.Reason, CleanupFailed: r.Cleanup == "failed"})
	if e := errors.Join(a.stream.Close(), log.Sync(), log.Close()); e != nil {
		r.fail("audit_failed")
		err = errors.Join(err, e)
	}
	if e := o.commit(ctx, &r); e != nil {
		r.fail("publication_failed")
		r.stop(e)
		return r, errors.Join(err, e)
	}
	return r, err
}

func (r *Report) perform(ctx context.Context, c Config, o *output, a taskAudit, start time.Time, bind binder) (err error) {
	var network *networkgateway.Gateway
	if c.Network == "controlled" {
		network, err = networkgateway.New(r.TaskID, r.SubjectID, c.Allow, a)
		if err != nil {
			r.fail("invalid_network_binding")
			return err
		}
	}
	until, _ := ctx.Deadline()
	var model *modelgateway.Gateway
	if len(c.Scripts) == 0 {
		r.Mode, r.Model = "agent", c.Model
		r.Provider = "api-key"
		if c.SIWC {
			r.Provider = "chatgpt"
		}
		model, err = modelgateway.New(modelgateway.Config{
			TaskID: r.TaskID, SubjectID: r.SubjectID, Model: c.Model, Endpoint: c.Endpoint, SIWC: c.SIWC,
			EnableShell: true, Credential: c.Credential, Audit: a.model, MaxTurns: c.MaxTurns, Deadline: until,
		})
		if err != nil {
			r.fail("invalid_model_binding")
			return err
		}
		defer model.Close()
	}
	read := project.ImportShell
	if c.Profile == Go {
		read = project.Import
	}
	snap, err := read(ctx, c.Project, c.Selections, c.admitImport)
	if err != nil {
		var rejected *agruntime.RejectedError
		if errors.As(err, &rejected) {
			r.fail(rejected.Reason)
		} else {
			r.fail("import_rejected")
		}
		return err
	}
	if err := writeJSON(o.dir, "manifest.json", snap.Manifest()); err != nil {
		r.fail("manifest_failed")
		return err
	}
	b := binding{subject: r.SubjectID, id: r.TaskID, task: c.Sandbox, access: r.Access,
		inputs: snap.Inputs(), directories: snap.Directories(), sink: a}
	if c.Profile == Go {
		b.tools, err = agruntime.OpenGoToolchain(ctx, c.GoRoot, c.GoVersion)
		if err != nil {
			r.fail("invalid_toolchain")
			return err
		}
		defer func() {
			if e := b.tools.Close(); e != nil {
				err = errors.Join(err, errCleanup, e)
			}
		}()
		probe := b
		probe.id = "qualification-" + rand.Text()
		probe.sink = taskAudit{a.stream, probe.id, r.SubjectID}
		r.Qualification, err = qualify(ctx, probe, o)
		if err != nil {
			r.fail("qualification_failed")
			return err
		}
	}
	if err := a.stream.Flush(); err != nil {
		r.fail("audit_failed")
		return err
	}
	b.network = network
	s, err := bind(ctx, b)
	if err != nil {
		r.fail("sandbox_unavailable")
		return err
	}
	defer func() {
		if s.workspace != nil && ctx.Err() == nil && !errors.Is(err, errCleanup) {
			r.WorkspaceUsed, r.CacheUsed = s.usage()
		}
		start := time.Now()
		if e := s.cleanup(); e != nil {
			err = errors.Join(err, errCleanup, e)
		} else {
			r.Cleanup = "complete"
		}
		r.CleanupTime = time.Since(start)
	}()
	err = r.drive(ctx, c, o, a, start, s, model)
	out, drainErr := s.finish(!r.CanPublish() || ctx.Err() != nil)
	r.Attempts = out.Attempts
	if drainErr != nil {
		return errors.Join(err, errCleanup, drainErr)
	}
	if err != nil || !r.CanPublish() {
		return err
	}
	if out.Admitted != r.Meter.ShellCalls || out.Path == "" {
		r.fail("tool_binding_mismatch")
		return errors.New("mismatched shell accounting or missing workspace")
	}
	if err := ctx.Err(); err != nil {
		r.stop(err)
		return err
	}
	if err := a.stream.Flush(); err != nil {
		r.fail("audit_failed")
		return err
	}
	if err := o.stagePatch(ctx, snap, out.Path); err != nil {
		r.fail("export_failed")
		return err
	}
	return nil
}

func (r *Report) drive(ctx context.Context, c Config, o *output, a taskAudit, start time.Time, s *session, model *modelgateway.Gateway) error {
	// This private log is separate from the audit. Keep a bounded observation
	// per attempt for local review of failing and passing tests.
	f, err := createFile(o.dir, "observations.jsonl")
	if err != nil {
		r.fail("observation_failed")
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	enc := json.NewEncoder(f)
	execute := func(ctx context.Context, req toolgateway.ShellRequest) toolgateway.ToolResult {
		v := s.execute(ctx, req)
		if err = errors.Join(enc.Encode(v), a.stream.Flush()); err != nil {
			cancel()
		}
		return v
	}
	if model != nil {
		info := fmt.Sprintf("Workspace access: %s. Script limit: %d bytes. Default command timeout: %s. Maximum command timeout: %s. Workload networking is %s.", r.Access, s.scriptLimit, c.ShellTimeout, c.maxShellTimeout(), c.Network)
		if c.Network == "controlled" {
			info += " Only proxy-aware clients can reach the approved destinations: " + strings.Join(c.Allow, ", ") + "."
		}
		if c.Profile == Go {
			info += " An offline Go toolchain is available. The build cache starts empty and persists during this task. Cold builds can be slow. Use /build for executable output. The workspace is noexec. Workspace access none is unavailable."
		}
		r.Report = agent.Run(runCtx, model, agent.Config{Goal: c.Goal, Instructions: info, Started: start, MaxShellCalls: c.MaxShellCalls, ContextWindow: c.ContextWindow, Shell: execute})
	} else {
		r.scripts(runCtx, c, start, execute)
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		r.fail("observation_failed")
		return err
	}
	if r.Reason == "cleanup_failed" {
		return errCleanup
	}
	return nil
}

func (r *Report) scripts(ctx context.Context, c Config, start time.Time, execute func(context.Context, toolgateway.ShellRequest) toolgateway.ToolResult) {
	r.Meter.MaxShellCalls = c.MaxShellCalls
	until, _ := ctx.Deadline()
	for _, script := range c.Scripts {
		if ctx.Err() != nil {
			r.stop(ctx.Err())
			return
		}
		res := execute(ctx, toolgateway.ShellRequest{Script: script})
		r.LastTool = &res
		if res.Decision == toolgateway.Allow {
			r.Meter.ShellCalls++
		}
		r.Meter.Elapsed, r.Meter.Remaining = time.Since(start), max(0, time.Until(until))
		switch res.Outcome {
		case toolgateway.Succeeded:
		case toolgateway.CommandFailed:
			r.HadCommandFailures = true
		case toolgateway.TimedOut:
			// The task deadline, if reached, takes precedence after cleanup.
			r.HadCommandFailures = true
			r.fail("script_timeout")
			return
		case toolgateway.CleanupFailed:
			r.fail("cleanup_failed")
			return
		default:
			r.fail("script_failed")
			return
		}
	}
	r.Status, r.Reason = agent.Completed, "scripts_finished"
}

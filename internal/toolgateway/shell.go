package toolgateway

import (
	"context"
	"fmt"
	"strings"
	"time"

	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// ShellRule explicitly grants a managed task script execution. It cannot
// coexist with exact grants for the same task. Storage bounds apply to the
// underlying quota-backed filesystem, including retained results.
type ShellRule struct {
	SubjectID, TaskID, Resource      string
	Resources                        workload.ResourceSpec
	MaxWorkspaceAccess               workload.WorkspaceAccess
	DefaultTimeout, MaxTimeout       time.Duration
	MaxStorageBytes, MaxStorageFiles uint64
	// Only the trusted host can attach a verified Go release and a private
	// cache volume. The zero value preserves the Phase 3 shell profile.
	GoToolchain *agruntime.GoToolchain
	GoCacheRoot string
}

func (r *ShellRule) normalize() error {
	if r.GoToolchain != nil {
		if !cleanPath(r.GoCacheRoot) || r.GoCacheRoot == "/" ||
			r.MaxStorageBytes > agruntime.GoWorkspaceBytes || r.MaxStorageFiles > agruntime.GoWorkspaceFiles {
			return fmt.Errorf("invalid Go profile storage")
		}
	} else if r.GoCacheRoot != "" {
		return fmt.Errorf("cache requires a Go toolchain")
	}
	if r.MaxTimeout == 0 {
		r.MaxTimeout = agruntime.DefaultMaxTimeout
	}
	if r.DefaultTimeout == 0 {
		r.DefaultTimeout = min(agruntime.DefaultTimeout, r.MaxTimeout)
	}
	if !validID(r.SubjectID) || !validID(r.TaskID) || !validID(r.Resource) ||
		!r.preflight().Limits.valid() || r.DefaultTimeout <= 0 || r.DefaultTimeout > r.MaxTimeout ||
		r.MaxStorageBytes == 0 || r.MaxStorageFiles == 0 ||
		(r.MaxWorkspaceAccess != "" && !r.MaxWorkspaceAccess.Valid()) {
		return fmt.Errorf("invalid shell identity, access or limits")
	}
	return nil
}

const (
	shellExecutable = "/bin/sh"
	shellFlag       = "-c"
	shellWorkingDir = "/workspace"
	shellLocale     = "LC_ALL=C"
	shellPath       = "PATH=/bin"

	// MaxShellScriptBytes excludes the fixed invocation and the four
	// argument and environment terminators counted by snapshot.
	MaxShellScriptBytes = maxRequestBytes - len(shellExecutable) - len(shellFlag) -
		len(shellWorkingDir) - len(shellLocale) - len(shellPath) - 4
)

func shellCommand(script string) Command {
	return Command{Executable: shellExecutable, Args: []string{shellFlag, script}, WorkingDir: shellWorkingDir,
		Env: []string{shellLocale, shellPath}}
}

func (r ShellRule) command(script string) Command {
	cmd := shellCommand(script)
	if r.GoToolchain != nil {
		cmd.Env = []string{shellLocale, "PATH=/opt/go/bin:/bin", "GOROOT=/opt/go", "GOTMPDIR=/build", "GOCACHE=/cache/go", "GOTOOLCHAIN=local", "GOPROXY=off", "CGO_ENABLED=0", "GOWORK=off", "GOENV=off"}
	}
	return cmd
}

func (r ShellRule) ScriptLimit() int {
	limit := MaxShellScriptBytes + len(shellLocale) + len(shellPath) + 2
	if r.GoToolchain != nil {
		// Runtime chooses the value from the admitted cgroup limits.
		limit -= len(agruntime.GoParallelismEnv(r.Resources)) + 1
	}
	for _, e := range r.command("").Env {
		limit -= len(e) + 1
	}
	return limit
}

// Validate the largest allowed timeout and fixed invocation during setup.
// The real script, including its encoded size, is checked separately.
func (r ShellRule) preflight() Rule {
	return Rule{SubjectID: r.SubjectID, TaskID: r.TaskID, Resource: r.Resource, Command: r.command(":"),
		MaxWorkspaceAccess: r.MaxWorkspaceAccess, Limits: Limits{Timeout: r.MaxTimeout, Resources: r.Resources}}
}

// ShellTaskOptions is trusted input, never decoded from a tool call.
// Inputs are selected regular files relative to the new workspace.
type ShellTaskOptions struct {
	MaxWorkspaceAccess workload.WorkspaceAccess
	Inputs             map[string][]byte
	Directories        []string
	Deadline           time.Time // zero means no task deadline
	MaxCalls           uint64    // zero means no cap
}

type shellTask struct {
	rule     ShellRule
	deadline time.Time
	maxCalls uint64
	// Guarded by task.mu.
	attempts, admitted uint64
	busy               bool
}

// BindShellTask starts a single shell session. Rebinding is forbidden, even
// for the same owner. Callers retain the original Binding through close.
func (g *Gateway) BindShellTask(subjectID, taskID string, opts ShellTaskOptions) (Binding, error) {
	return g.BindShellTaskContext(context.Background(), subjectID, taskID, opts)
}

// BindShellTaskContext also observes the host's cancellation while copying
// selected inputs and for the lifetime of this binding.
func (g *Gateway) BindShellTaskContext(ctx context.Context, subjectID, taskID string, opts ShellTaskOptions) (Binding, error) {
	if !opts.MaxWorkspaceAccess.Valid() {
		return Binding{}, fmt.Errorf("shell task requires an explicit workspace ceiling")
	}
	return g.bind(ctx, subjectID, taskID, managed, "", opts.MaxWorkspaceAccess, &opts)
}

func (g *Gateway) shellBinding(subjectID, taskID string, opts *ShellTaskOptions) (*shellTask, error) {
	for _, r := range g.policy.ShellRules {
		if r.TaskID != taskID {
			continue
		}
		if opts == nil || r.SubjectID != subjectID {
			return nil, fmt.Errorf("shell binding required for configured owner")
		}
		if !opts.Deadline.IsZero() && !opts.Deadline.After(time.Now()) {
			return nil, fmt.Errorf("task deadline already expired")
		}
		return &shellTask{rule: r, deadline: opts.Deadline, maxCalls: opts.MaxCalls}, nil
	}
	if opts != nil {
		return nil, fmt.Errorf("missing shell rule")
	}
	return nil, nil
}

// ShellRequest has no executable, argv, environment or host configuration.
// An omitted timeout selects the rule's default. Explicit zero is invalid.
type ShellRequest struct {
	Script          string
	WorkspaceAccess workload.WorkspaceAccess
	Timeout         *time.Duration
}

func (g *Gateway) ExecuteShell(ctx context.Context, b Binding, req ShellRequest) ToolResult {
	return g.execute(ctx, b, ToolRequest{WorkspaceAccess: req.WorkspaceAccess}, &req)
}

// EvaluateShell previews policy only. No filesystem access, metering or
// reservation occurs until ExecuteShell.
func (g *Gateway) EvaluateShell(b Binding, req ShellRequest) Evaluation {
	t := g.acquire(b, false)
	if t == nil {
		return Evaluation{Decision: Deny, Reason: "unverified_binding"}
	}
	eval, _ := g.shellPolicy(t, req)
	return eval
}

func denyShell(reason string) (Evaluation, authorized) {
	return Evaluation{Decision: Deny, Reason: reason}, authorized{}
}

func (g *Gateway) shellPolicy(t *task, req ShellRequest) (Evaluation, authorized) {
	if t.shell == nil {
		return denyShell("wrong_execution_mode")
	}
	r := t.shell.rule
	duration := r.DefaultTimeout
	if req.Timeout != nil {
		duration = *req.Timeout
	}
	if duration <= 0 || duration > r.MaxTimeout {
		return denyShell("invalid_timeout")
	}
	if len(req.Script) > t.shell.rule.ScriptLimit() || strings.TrimSpace(req.Script) == "" {
		return denyShell("invalid_request")
	}
	snap, err := snapshot(ToolRequest{Command: t.shell.rule.command(req.Script), Capabilities: []Capability{CommandExecution}, WorkspaceAccess: req.WorkspaceAccess})
	if err != nil {
		return denyShell("invalid_request")
	}
	rule := r.preflight()
	rule.Limits.Timeout = duration
	maximum := g.policy.limit(rule, t)
	mode := req.WorkspaceAccess
	if mode == "" {
		mode = maximum
	} else if ceiling(mode, maximum) != mode {
		return denyShell("workspace_access_exceeded")
	}
	// A persistent build cache can contain project data. Never map it
	// for a request with no workspace authority.
	if mode == workload.WorkspaceNone && t.shell.rule.GoToolchain != nil {
		return denyShell("workspace_required")
	}
	return Evaluation{Decision: Allow, Reason: "shell_rule", GrantedAccess: mode}, authorized{request: snap, rule: rule, workspaceID: t.workspaceID, access: mode}
}

// The caller holds t.mu. A pending check never reserves the last allowance.
func (t *task) shellBlockReason(ctx context.Context) string {
	s := t.shell
	switch {
	case !s.deadline.IsZero() && !time.Now().Before(s.deadline):
		return "task_deadline"
	case t.state != active || t.cleanupFailed || t.ctx.Err() != nil:
		return "task_unavailable"
	case ctx == nil || ctx.Err() != nil:
		return "request_canceled"
	case s.maxCalls > 0 && s.admitted >= s.maxCalls:
		return "call_limit"
	case s.busy:
		return "task_busy"
	}
	return ""
}

// Reject blocked calls before probing storage. Preflight can take time, so
// recheck under the lock when reserving the slot and charging the allowance.
func (g *Gateway) admitShell(ctx context.Context, t *task, req ShellRequest) (Evaluation, authorized) {
	eval, a := g.shellPolicy(t, req)
	if eval.Decision != Allow {
		return eval, a
	}
	t.mu.Lock()
	reason := t.shellBlockReason(ctx)
	t.mu.Unlock()
	if reason != "" {
		return denyShell(reason)
	}
	if err := g.checkShellStorage(t); err != nil {
		return denyShell("storage_unavailable")
	}
	if g.check == nil || g.check([]workload.Spec{buildSpec(a)}, sampleWorkloadID, t.workspace) != nil {
		return denyShell("invalid_launch")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if reason := t.shellBlockReason(ctx); reason != "" {
		return denyShell(reason)
	}
	t.shell.busy = true
	t.shell.admitted++
	return eval, a
}

func boundShellOutput(e *Execution) {
	const maxStreamBytes = 64 << 10
	if len(e.Stdout) > maxStreamBytes {
		e.Stdout, e.StdoutTruncated = strings.Clone(e.Stdout[:maxStreamBytes]), true
	}
	if len(e.Stderr) > maxStreamBytes {
		e.Stderr, e.StderrTruncated = strings.Clone(e.Stderr[:maxStreamBytes]), true
	}
}

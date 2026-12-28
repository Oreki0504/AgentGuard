package toolgateway

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// Binding is an opaque, in-process caller/task binding. It is not a bearer
// token or an authentication mechanism. Only trusted ingress calls BindTask;
// possession of a subject/task string in an Agent request is not authority.
type Binding struct {
	gateway           *Gateway
	subjectID, taskID string
}

type runWorkspace func(context.Context, *workload.Workload, *agruntime.Workspace) (runner.Result, error)

type Gateway struct {
	policy     StaticPolicy
	audit      audit.Sink
	run        runWorkspace
	check      func([]workload.Spec, string, *agruntime.Workspace) error
	checkQuota func(*agruntime.Workspace, uint64, uint64) error
	rootInfo   os.FileInfo
	create     func(string, workload.Spec) (*workload.Workload, error)
	mu         sync.Mutex
	tasks      map[string]*task
}

// Use the same fixed-width, JSON-safe format for preflight and execution.
func newWorkloadID() string { return "tool-" + rand.Text() }

// Its size and encoding match every ID created by this process.
var sampleWorkloadID = newWorkloadID()

// New binds one immutable static policy to one trusted, preconfigured Runtime.
// Reject any rule the configured sandbox cannot enforce before accepting tasks.
// Use the same sink for Runtime audit to join events by workload_id.
func New(rt *agruntime.Runtime, policy StaticPolicy, sink audit.Sink) (*Gateway, error) {
	if rt == nil {
		return nil, fmt.Errorf("sandbox Runtime is required")
	}
	g, err := newGateway(rt.RunWithWorkspace, policy, sink)
	if err != nil {
		return nil, err
	}
	g.check = rt.CheckWorkspaceSpecsForID
	for _, t := range g.tasks {
		if err := rt.CheckTaskIdentity(t.subjectID, t.taskID); err != nil {
			return nil, err
		}
	}
	// Validate the whole policy before binding. The real directory mapping
	// is checked again at bind time, before admitting any requests.
	specs := make([]workload.Spec, len(g.policy.Rules))
	for i, rule := range g.policy.Rules {
		specs[i] = rule.Command.spec(rule.Limits, "preflight", workload.WorkspaceNone)
	}
	for _, shell := range g.policy.ShellRules {
		rule := shell.preflight()
		specs = append(specs, rule.Command.spec(rule.Limits, "preflight", workload.WorkspaceNone))
	}
	if err := g.check(specs, sampleWorkloadID, nil); err != nil {
		return nil, fmt.Errorf("incompatible tool policy: %w", err)
	}
	return g, nil
}

func newGateway(run runWorkspace, policy StaticPolicy, sink audit.Sink) (*Gateway, error) {
	p, err := compilePolicy(policy)
	if err != nil {
		return nil, err
	}
	if run == nil || audit.IsNilSink(sink) {
		return nil, fmt.Errorf("Runtime and audit sink are required")
	}
	info, err := storageRoot(p.WorkspaceRoot)
	if err != nil {
		return nil, fmt.Errorf("workspace storage: %w", err)
	}
	// Reserve configured task IDs before the first binding.
	tasks := make(map[string]*task)
	for _, rule := range p.Rules {
		tasks[rule.TaskID] = &task{subjectID: rule.SubjectID, taskID: rule.TaskID}
	}
	for _, rule := range p.ShellRules {
		tasks[rule.TaskID] = &task{subjectID: rule.SubjectID, taskID: rule.TaskID}
	}
	return &Gateway{policy: p, audit: sink, run: run, create: workload.New, tasks: tasks, rootInfo: info,
		checkQuota: (*agruntime.Workspace).CheckQuota}, nil
}

func (g *Gateway) ready() bool {
	return g != nil && g.run != nil && g.create != nil && g.audit != nil && g.tasks != nil
}

// Evaluate is an offline preview, not an execution token. Execute revalidates
// the current request; changing it after a preview cannot reuse the decision.
func (g *Gateway) Evaluate(b Binding, req ToolRequest) Evaluation {
	t := g.acquire(b, false)
	if t == nil {
		return Evaluation{Decision: Deny, Reason: "unverified_binding"}
	}
	eval, _ := decide(g.policy, t, req)
	return eval
}

type Outcome string

const (
	NotStarted    Outcome = "not_started"
	Succeeded     Outcome = "succeeded"
	CommandFailed Outcome = "command_failed"
	RuntimeFailed Outcome = "runtime_failed"
	TimedOut      Outcome = "timed_out"
	Canceled      Outcome = "canceled"
	CleanupFailed Outcome = "cleanup_failed"
)

// Execution is returned only after Runtime invocation. Output is intentionally
// returned to the caller, but never copied into audit. Error text, host paths and
// unbounded Runtime diagnostics are not exposed as audit reasons.
type Execution struct {
	State             workload.State `json:"state"`
	RuntimeReason     string         `json:"runtime_reason,omitempty"`
	ExitCode          int            `json:"exit_code"`
	LauncherSignal    int            `json:"launcher_signal,omitempty"`
	GuestExited       bool           `json:"guest_exited"`
	Stdout            string         `json:"stdout"`
	Stderr            string         `json:"stderr"`
	StdoutTruncated   bool           `json:"stdout_truncated"`
	StderrTruncated   bool           `json:"stderr_truncated"`
	Duration          time.Duration  `json:"duration_ns"`
	TimedOut          bool           `json:"timed_out"`
	Canceled          bool           `json:"canceled"`
	DescendantsKilled bool           `json:"descendants_killed"`
	CleanupFailed     bool           `json:"cleanup_failed"`
	ResourcesRetained bool           `json:"resources_retained"`
}

// Runtime reason and detail strings can contain diagnostics. Only expose
// known terminal codes, preserving timeout/cancellation evidence from flags
// even if cleanup failed and the code is missing or unknown.
func runtimeReason(run runner.Result) string {
	switch run.Reason {
	case agruntime.ReasonRejectedBaseline, agruntime.ReasonRejectedAdmission, agruntime.ReasonRejectedSecurity,
		agruntime.ReasonPrepareFailed, agruntime.ReasonStartupTimeout, agruntime.ReasonStartupFailed,
		agruntime.ReasonTimeout, agruntime.ReasonDrainTimeout, agruntime.ReasonCanceled,
		agruntime.ReasonGuestExited, agruntime.ReasonOOMKilled, agruntime.ReasonLauncherLost,
		agruntime.ReasonProtocolError, agruntime.ReasonSupervisorError, agruntime.ReasonCleanupFailed:
		return run.Reason
	}
	if run.Canceled {
		return agruntime.ReasonCanceled
	}
	if run.TimedOut {
		return agruntime.ReasonTimeout
	}
	return ""
}

// ToolResult keeps the policy decision and its DecisionReason separate from
// the final Outcome. Reason reports a denial, a pre-execution failure, or the
// Runtime reason when available. Otherwise it falls back to the outcome code.
type ToolResult struct {
	GrantedAccess  workload.WorkspaceAccess `json:"granted_access,omitempty"`
	TaskID         string                   `json:"task_id,omitempty"`
	RequestID      string                   `json:"request_id"`
	SubjectID      string                   `json:"subject_id,omitempty"`
	WorkloadID     string                   `json:"workload_id,omitempty"`
	Decision       Decision                 `json:"decision"`
	DecisionReason string                   `json:"decision_reason"`
	Reason         string                   `json:"reason"`
	Outcome        Outcome                  `json:"outcome"`
	Execution      *Execution               `json:"execution,omitempty"`
}

// Execute is the protected ingress. DENY never constructs a Workload, allocates
// a Workload ID or invokes Runtime. ALLOW never retries after a Runtime failure.
func (g *Gateway) Execute(ctx context.Context, b Binding, req ToolRequest) ToolResult {
	return g.execute(ctx, b, req, nil)
}

func (g *Gateway) execute(ctx context.Context, b Binding, req ToolRequest, shell *ShellRequest) ToolResult {
	result := ToolResult{RequestID: "req-" + rand.Text(), Outcome: NotStarted}
	t := g.acquire(b, true)
	if t != nil {
		defer func() { t.release(result) }()
	}
	log := workspaceAudit(t, req.WorkspaceAccess)
	finish := func() ToolResult {
		g.record(audit.EventToolCompleted, result, log)
		return result
	}
	eval := Evaluation{Decision: Deny, Reason: "unverified_binding"}
	var approved authorized
	if t != nil {
		result.TaskID, result.SubjectID = b.taskID, b.subjectID
		if shell != nil {
			eval, approved = g.admitShell(ctx, t, *shell)
		} else {
			eval, approved = decide(g.policy, t, req)
		}
	}
	result.Decision, result.DecisionReason, result.Reason = eval.Decision, eval.Reason, eval.Reason
	if eval.Decision == Allow {
		log.Resource = approved.rule.Resource
		result.GrantedAccess = eval.GrantedAccess
	}
	g.record(audit.EventToolDecision, result, log)
	if eval.Decision != Allow {
		return finish()
	}
	if ctx == nil {
		result.Reason = "invalid_context"
		return finish()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	if err := ctx.Err(); err != nil || t.ctx.Err() != nil {
		result.Reason = "request_canceled"
		if err == context.DeadlineExceeded {
			result.Reason = "request_deadline"
		}
		return finish()
	}
	w, err := g.create(newWorkloadID(), buildSpec(approved))
	if err != nil {
		result.Reason = "invalid_spec"
		return finish()
	}
	result.WorkloadID = w.ID()
	g.record(audit.EventToolExecution, result, log)
	// Task cancellation may have raced creation or audit delivery. Its
	// AfterFunc runs asynchronously, so propagate it here before Runtime.
	if t.ctx.Err() != nil {
		cancel()
	}
	run, err := g.run(ctx, w, t.workspace)
	failedCleanup := run.CleanupFailed || run.ResourcesRetained
	if failedCleanup {
		t.failCleanup()
	}
	result.Execution = &Execution{State: w.State(), ExitCode: run.ExitCode, LauncherSignal: run.Signal,
		GuestExited: run.GuestExited, Stdout: t.guestOutput(run.Stdout), Stderr: t.guestOutput(run.Stderr),
		StdoutTruncated: run.StdoutTruncated, StderrTruncated: run.StderrTruncated,
		Duration: run.Duration, DescendantsKilled: run.DescendantsKilled,
		RuntimeReason: runtimeReason(run), TimedOut: run.TimedOut, Canceled: run.Canceled,
		CleanupFailed: run.CleanupFailed, ResourcesRetained: run.ResourcesRetained}
	if t.shell != nil {
		boundShellOutput(result.Execution)
	}
	switch {
	case failedCleanup:
		result.Outcome = CleanupFailed
	case run.Canceled:
		result.Outcome = Canceled
	case run.TimedOut:
		result.Outcome = TimedOut
	case err != nil || result.Execution.State != workload.StateFinished:
		result.Outcome = RuntimeFailed
	case run.ExitCode != 0:
		result.Outcome = CommandFailed
	default:
		result.Outcome = Succeeded
	}
	result.Reason = result.Execution.RuntimeReason
	if result.Reason == "" {
		result.Reason = string(result.Outcome)
	}
	return finish()
}

// Only normalized modes are safe to record. Never log arbitrary request text.
func workspaceAudit(t *task, mode workload.WorkspaceAccess) audit.Event {
	requested := string(mode)
	if mode == "" {
		requested = "default"
	} else if !mode.Valid() {
		requested = "invalid"
	}
	e := audit.Event{RequestedAccess: requested}
	if t != nil {
		e.WorkspaceID, e.WorkspaceSource = t.workspaceID, t.source
	}
	return e
}

func (g *Gateway) record(kind audit.EventType, result ToolResult, event audit.Event) {
	if g == nil || g.audit == nil {
		return
	}
	outcome := string(result.Outcome)
	if kind == audit.EventToolExecution {
		outcome = "runtime_invoked"
	}
	var detail string
	if e := result.Execution; kind == audit.EventToolCompleted && e != nil {
		event.Duration = e.Duration
	}
	if e := result.Execution; kind == audit.EventToolCompleted && e != nil && result.Outcome == CleanupFailed {
		event.CleanupFailed, event.ResourcesRetained = e.CleanupFailed, e.ResourcesRetained
		detail = fmt.Sprintf("cleanup_failed=%t,resources_retained=%t", e.CleanupFailed, e.ResourcesRetained)
	}
	event.Time, event.Type, event.Gateway = time.Now(), kind, "tool"
	event.TaskID, event.RequestID, event.SubjectID = result.TaskID, result.RequestID, result.SubjectID
	event.WorkloadID, event.Action = result.WorkloadID, string(CommandExecution)
	event.PolicyID, event.PolicyVersion = g.policy.ID, g.policy.Version
	event.Decision, event.GrantedAccess = string(result.Decision), string(result.GrantedAccess)
	event.Reason, event.Detail, event.Outcome = result.Reason, detail, outcome
	g.audit.Record(event)
}

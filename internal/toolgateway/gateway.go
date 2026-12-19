package toolgateway

import (
	"context"
	"crypto/rand"
	"fmt"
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

type Gateway struct {
	policy StaticPolicy
	audit  audit.Sink
	run    func(context.Context, *workload.Workload) (runner.Result, error)
	create func(string, workload.Spec) (*workload.Workload, error)
	mu     sync.Mutex
	tasks  map[string]string
}

// Use the same fixed-width, JSON-safe format for preflight and execution.
func newWorkloadID() string { return "tool-" + rand.Text() }

// New binds one immutable static policy to one trusted, preconfigured Runtime.
// Reject any rule the configured sandbox cannot enforce before accepting tasks.
// Use the same sink for Runtime audit to join events by workload_id.
func New(rt *agruntime.Runtime, policy StaticPolicy, sink audit.Sink) (*Gateway, error) {
	if rt == nil {
		return nil, fmt.Errorf("sandbox Runtime is required")
	}
	g, err := newGateway(rt.Run, policy, sink)
	if err != nil {
		return nil, err
	}
	specs := make([]workload.Spec, len(g.policy.Rules))
	for i, rule := range g.policy.Rules {
		specs[i] = rule.Command.spec(rule.Limits)
	}
	if err := rt.CheckSandboxSpecsForID(specs, newWorkloadID()); err != nil {
		return nil, fmt.Errorf("incompatible tool policy: %w", err)
	}
	return g, nil
}

func newGateway(run func(context.Context, *workload.Workload) (runner.Result, error), policy StaticPolicy, sink audit.Sink) (*Gateway, error) {
	p, err := compilePolicy(policy)
	if err != nil {
		return nil, err
	}
	if run == nil || audit.IsNilSink(sink) {
		return nil, fmt.Errorf("Runtime and audit sink are required")
	}
	// Reserve configured task IDs so an unrelated caller cannot claim one
	// before its owner binds. Only trusted ingress can issue a Binding.
	tasks := make(map[string]string)
	for _, rule := range p.Rules {
		tasks[rule.TaskID] = rule.SubjectID
	}
	return &Gateway{policy: p, audit: sink, run: run, create: workload.New, tasks: tasks}, nil
}

// BindTask is called only after the host integration verifies caller/task
// identity. It rejects reassigning an existing task to another caller. Never
// expose this method directly as an Agent tool or populate it from request JSON.
func (g *Gateway) BindTask(subjectID, taskID string) (Binding, error) {
	if !g.ready() || !validID(subjectID) || !validID(taskID) {
		return Binding{}, fmt.Errorf("invalid trusted binding")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if subject, ok := g.tasks[taskID]; ok && subject != subjectID {
		return Binding{}, fmt.Errorf("conflicting task binding")
	}
	g.tasks[taskID] = subjectID
	return Binding{gateway: g, subjectID: subjectID, taskID: taskID}, nil
}

func (g *Gateway) ready() bool {
	return g != nil && g.run != nil && g.create != nil && g.audit != nil && g.tasks != nil
}

func (g *Gateway) bound(b Binding) bool {
	if !g.ready() || b.gateway != g {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return b.subjectID != "" && g.tasks[b.taskID] == b.subjectID
}

// Evaluate is an offline preview, not an execution token. Execute revalidates
// the current request; changing it after a preview cannot reuse the decision.
func (g *Gateway) Evaluate(b Binding, req ToolRequest) Evaluation {
	if !g.bound(b) {
		return Evaluation{Deny, "unverified_binding"}
	}
	eval, _ := decide(g.policy, b.subjectID, b.taskID, req)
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
	TaskID         string     `json:"task_id,omitempty"`
	RequestID      string     `json:"request_id"`
	SubjectID      string     `json:"subject_id,omitempty"`
	WorkloadID     string     `json:"workload_id,omitempty"`
	Decision       Decision   `json:"decision"`
	DecisionReason string     `json:"decision_reason"`
	Reason         string     `json:"reason"`
	Outcome        Outcome    `json:"outcome"`
	Execution      *Execution `json:"execution,omitempty"`
}

// Execute is the protected ingress. DENY never constructs a Workload, allocates
// a Workload ID or invokes Runtime. ALLOW never retries after a Runtime failure.
func (g *Gateway) Execute(ctx context.Context, b Binding, req ToolRequest) ToolResult {
	result := ToolResult{RequestID: "req-" + rand.Text(), Outcome: NotStarted}
	resource := ""
	finish := func() ToolResult {
		g.record(audit.EventToolCompleted, result, resource)
		return result
	}
	eval := Evaluation{Deny, "unverified_binding"}
	var approved authorized
	if g.bound(b) {
		result.TaskID, result.SubjectID = b.taskID, b.subjectID
		eval, approved = decide(g.policy, b.subjectID, b.taskID, req)
	}
	result.Decision, result.DecisionReason, result.Reason = eval.Decision, eval.Reason, eval.Reason
	if eval.Decision == Allow {
		resource = approved.rule.Resource
	}
	g.record(audit.EventToolDecision, result, resource)
	if eval.Decision != Allow {
		return finish()
	}
	if ctx == nil {
		result.Reason = "invalid_context"
		return finish()
	}
	if err := ctx.Err(); err != nil {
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
	g.record(audit.EventToolExecution, result, resource)
	run, err := g.run(ctx, w)
	result.Execution = &Execution{State: w.State(), ExitCode: run.ExitCode, LauncherSignal: run.Signal,
		GuestExited: run.GuestExited, Stdout: run.Stdout, Stderr: run.Stderr,
		StdoutTruncated: run.StdoutTruncated, StderrTruncated: run.StderrTruncated,
		Duration: run.Duration, DescendantsKilled: run.DescendantsKilled,
		RuntimeReason: runtimeReason(run), TimedOut: run.TimedOut, Canceled: run.Canceled,
		CleanupFailed: run.CleanupFailed, ResourcesRetained: run.ResourcesRetained}
	switch {
	case run.CleanupFailed || run.ResourcesRetained:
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

func (g *Gateway) record(kind audit.EventType, result ToolResult, resource string) {
	if g == nil || g.audit == nil {
		return
	}
	outcome := string(result.Outcome)
	if kind == audit.EventToolExecution {
		outcome = "runtime_invoked"
	}
	var detail string
	if e := result.Execution; e != nil && result.Outcome == CleanupFailed {
		detail = fmt.Sprintf("cleanup_failed=%t,resources_retained=%t", e.CleanupFailed, e.ResourcesRetained)
	}
	g.audit.Record(audit.Event{Time: time.Now(), Type: kind, Gateway: "tool",
		TaskID: result.TaskID, RequestID: result.RequestID, SubjectID: result.SubjectID,
		WorkloadID: result.WorkloadID, Action: string(CommandExecution), Resource: resource,
		PolicyID: g.policy.ID, PolicyVersion: g.policy.Version, Decision: string(result.Decision),
		Reason: result.Reason, Detail: detail, Outcome: outcome})
}

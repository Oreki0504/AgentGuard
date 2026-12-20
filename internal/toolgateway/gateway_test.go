package toolgateway

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func testRequest() ToolRequest {
	return ToolRequest{Command: Command{Executable: "/bin/sh", Args: []string{"-c", "printf approved"},
		WorkingDir: "/", Env: []string{"B=2", "A=1"}}, Capabilities: []Capability{CommandExecution}}
}

func managedTestPolicy(t *testing.T) StaticPolicy {
	t.Helper()
	p := testPolicy()
	p.WorkspaceRoot = t.TempDir()
	if err := os.Chmod(p.WorkspaceRoot, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func testPolicy() StaticPolicy {
	return StaticPolicy{ID: "local-tools", Version: "1", Rules: []Rule{{SubjectID: "agent-1", TaskID: "task-1",
		Resource: "fixed-sandbox", Command: testRequest().Command,
		Limits: Limits{Timeout: time.Second, Resources: workload.ResourceSpec{MemoryBytes: 128 << 20, MaxTasks: 128, CPUMilliCores: 500}}}}}
}

type collector struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *collector) Record(e audit.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func complete(t *testing.T, w *workload.Workload, failed bool) {
	t.Helper()
	states := []workload.State{workload.StateValidating, workload.StatePreparing, workload.StateStarting,
		workload.StateRunning, workload.StateCleaning, workload.StateFinished}
	if failed {
		states[len(states)-1] = workload.StateFailed
	}
	for _, state := range states {
		if err := w.Transition(state); err != nil {
			t.Fatal(err)
		}
	}
}

func bindTestTask(t *testing.T, g *Gateway, subject, taskID string) Binding {
	t.Helper()
	b, err := g.BindTask(subject, taskID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.CloseTask(b) })
	return b
}

func fixture(t *testing.T) (*Gateway, Binding, *collector, *int) {
	t.Helper()
	calls := new(int)
	c := &collector{}
	g, err := newGateway(func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
		*calls++
		complete(t, w, false)
		return runner.Result{ExitCode: 0, GuestExited: true, Stdout: "approved"}, nil
	}, managedTestPolicy(t), c)
	if err != nil {
		t.Fatal(err)
	}
	binding := bindTestTask(t, g, "agent-1", "task-1")
	return g, binding, c, calls
}

func TestEvaluateIsOfflineAndDenyAllocatesNothing(t *testing.T) {
	g, b, c, calls := fixture(t)
	created := 0
	g.create = func(string, workload.Spec) (*workload.Workload, error) {
		created++
		t.Fatal("denial constructed a Workload")
		return nil, nil
	}
	if got := g.Evaluate(b, testRequest()); got.Decision != Allow {
		t.Fatal(got)
	}
	deny := testRequest()
	deny.Command.Args[1] = "printf different"
	if got := g.Evaluate(b, deny); got.Decision != Deny {
		t.Fatal(got)
	}
	if *calls != 0 || created != 0 || len(c.events) != 0 {
		t.Fatal("offline evaluation had effects")
	}
	got := g.Execute(context.Background(), b, deny)
	if got.Decision != Deny || got.DecisionReason != "no_matching_rule" || got.Reason != got.DecisionReason ||
		got.Outcome != NotStarted || got.WorkloadID != "" || got.Execution != nil || *calls != 0 || created != 0 {
		t.Fatalf("denied result = %+v; calls=%d created=%d", got, *calls, created)
	}
	if len(c.events) != 2 || c.events[0].Type != audit.EventToolDecision || c.events[1].Type != audit.EventToolCompleted {
		t.Fatal(c.events)
	}
	for _, event := range c.events {
		if event.WorkloadID != "" || event.Outcome != string(NotStarted) || event.Decision != string(Deny) || event.Reason != got.DecisionReason {
			t.Fatal(event)
		}
		encoded, _ := json.Marshal(event)
		if strings.Contains(string(encoded), "workload_id") {
			t.Fatal("denied audit must omit workload_id")
		}
	}
}

func TestAllowPreservesSnapshotAndCorrelatesSeparateRequests(t *testing.T) {
	g, b, c, _ := fixture(t)
	req := testRequest()
	var specs []workload.Spec
	g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
		specs = append(specs, w.Spec())
		complete(t, w, false)
		return runner.Result{GuestExited: true}, nil
	}
	// Mutating the Agent's slices during the decision audit cannot alter the
	// exact validated request sent to the builder/Runtime.
	g.audit = audit.SinkFunc(func(e audit.Event) {
		c.Record(e)
		if e.Type == audit.EventToolDecision {
			req.Command.Args[1] = "changed-after-decision"
			req.Command.Env[0] = "SECRET=changed"
			req.Capabilities[0] = "unsafe-direct"
		}
	})
	first := g.Execute(context.Background(), b, req)
	second := g.Execute(context.Background(), b, testRequest())
	if first.Decision != Allow || first.Outcome != Succeeded || second.Outcome != Succeeded ||
		first.RequestID == second.RequestID || first.WorkloadID == second.WorkloadID || first.TaskID != second.TaskID {
		t.Fatalf("first=%+v second=%+v", first, second)
	}
	want := workload.Spec{Command: "/bin/sh", Args: []string{"-c", "printf approved"}, WorkingDir: "/", Env: []string{"A=1", "B=2"},
		Timeout: time.Second, Resources: testPolicy().Rules[0].Limits.Resources,
		Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted, Workspace: workload.WorkspaceNone, WorkspaceID: c.events[0].WorkspaceID}}
	for _, spec := range specs {
		if !reflect.DeepEqual(spec, want) {
			t.Fatalf("spec=%+v want=%+v", spec, want)
		}
	}
	if len(c.events) != 6 {
		t.Fatal(c.events)
	}
	for i, event := range c.events {
		result := first
		if i >= 3 {
			result = second
		}
		if event.Time.IsZero() || event.Gateway != "tool" || event.RequestID != result.RequestID ||
			event.SubjectID != "agent-1" || event.TaskID != "task-1" || event.PolicyID != "local-tools" ||
			event.PolicyVersion != "1" || event.Resource != "fixed-sandbox" || event.Action != string(CommandExecution) {
			t.Fatal(event)
		}
		if event.Type != audit.EventToolDecision && event.WorkloadID != result.WorkloadID {
			t.Fatal("missing workload correlation", event)
		}
	}
}

func TestBindingsCannotBeClaimedOrReassigned(t *testing.T) {
	g, b, c, calls := fixture(t)
	other, _, _, _ := fixture(t)
	if _, err := g.BindTask("agent-2", "task-1"); err == nil {
		t.Fatal("conflicting caller accepted")
	}
	for _, binding := range []Binding{{}, {gateway: other, subjectID: b.subjectID, taskID: b.taskID},
		{gateway: g, subjectID: "agent-2", taskID: b.taskID}, {gateway: g, subjectID: b.subjectID, taskID: "unknown"}} {
		got := g.Execute(context.Background(), binding, testRequest())
		if got.Decision != Deny || got.DecisionReason != "unverified_binding" || got.Reason != got.DecisionReason ||
			got.SubjectID != "" || got.TaskID != "" || got.RequestID == "" || got.WorkloadID != "" {
			t.Fatal(got)
		}
	}
	for _, event := range c.events {
		if event.SubjectID != "" || event.TaskID != "" {
			t.Fatal("invented identity in unresolved audit", event)
		}
	}
	boundOther := bindTestTask(t, g, "agent-2", "task-2")
	if got := g.Execute(context.Background(), boundOther, testRequest()); got.Decision != Deny || got.Reason != "no_matching_rule" || *calls != 0 {
		t.Fatal(got)
	}
}

func TestValidationAndExactStaticRules(t *testing.T) {
	checkDenied := func(wantReason string, cases map[string]func(*ToolRequest)) {
		for name, mutate := range cases {
			t.Run(name, func(t *testing.T) {
				g, b, _, calls := fixture(t)
				r := testRequest()
				mutate(&r)
				got := g.Execute(context.Background(), b, r)
				if got.Decision != Deny || got.DecisionReason != wantReason || got.Reason != wantReason ||
					got.Outcome != NotStarted || got.WorkloadID != "" || got.Execution != nil || *calls != 0 {
					t.Fatalf("want DENY/%s without execution, got %+v, calls=%d", wantReason, got, *calls)
				}
			})
		}
	}
	checkDenied("invalid_request", map[string]func(*ToolRequest){
		"relative executable":   func(r *ToolRequest) { r.Command.Executable = "sh" },
		"unclean executable":    func(r *ToolRequest) { r.Command.Executable = "/bin/../bin/sh" },
		"root executable":       func(r *ToolRequest) { r.Command.Executable = "/" },
		"NUL argument":          func(r *ToolRequest) { r.Command.Args = []string{"a\x00b"} },
		"large arguments":       func(r *ToolRequest) { r.Command.Args = []string{strings.Repeat("x", maxRequestBytes)} },
		"many arguments":        func(r *ToolRequest) { r.Command.Args = make([]string, maxEntries+1) },
		"relative cwd":          func(r *ToolRequest) { r.Command.WorkingDir = "workspace" },
		"unclean cwd":           func(r *ToolRequest) { r.Command.WorkingDir = "/workspace/.." },
		"malformed environment": func(r *ToolRequest) { r.Command.Env = []string{"SECRET"} },
		"duplicate environment": func(r *ToolRequest) { r.Command.Env = []string{"A=1", "A=2"} },
		"NUL environment":       func(r *ToolRequest) { r.Command.Env = []string{"A=b\x00c"} },
		"invalid env key":       func(r *ToolRequest) { r.Command.Env = []string{"1A=b"} },
		"large environment":     func(r *ToolRequest) { r.Command.Env = []string{"A=" + strings.Repeat("x", maxRequestBytes)} },
		"invalid UTF8":          func(r *ToolRequest) { r.Command.Args = []string{string([]byte{0xff})} },
		"missing capability":    func(r *ToolRequest) { r.Capabilities = nil },
		"unknown capability":    func(r *ToolRequest) { r.Capabilities = []Capability{"workspace.write"} },
		"duplicate capability":  func(r *ToolRequest) { r.Capabilities = []Capability{CommandExecution, CommandExecution} },
		"extra capability":      func(r *ToolRequest) { r.Capabilities = []Capability{CommandExecution, "network"} },
	})
	checkDenied("no_matching_rule", map[string]func(*ToolRequest){
		"changed command":  func(r *ToolRequest) { r.Command.Executable = "/bin/true" },
		"changed argument": func(r *ToolRequest) { r.Command.Args[1] = "printf not-approved" },
		"changed cwd":      func(r *ToolRequest) { r.Command.WorkingDir = "/workspace" },
		"changed env":      func(r *ToolRequest) { r.Command.Env[0] = "B=3" },
	})
	g, b, _, calls := fixture(t)
	req := testRequest()
	req.Command.Env = []string{"A=1", "B=2"}
	req.Activity = "admin-approved-full-access" // A label grants nothing.
	if got := g.Execute(context.Background(), b, req); got.Outcome != Succeeded || *calls != 1 {
		t.Fatal(got)
	}
	req.Command.Args[1] = "printf not-approved"
	if got := g.Execute(context.Background(), b, req); got.Decision != Deny || got.DecisionReason != "no_matching_rule" || *calls != 1 {
		t.Fatal(got)
	}
}

func TestPolicyConfigurationIsValidatedAndCopied(t *testing.T) {
	run := func(context.Context, *workload.Workload, *agruntime.Workspace) (runner.Result, error) {
		return runner.Result{}, nil
	}
	for name, mutate := range map[string]func(*StaticPolicy){
		"missing id":            func(p *StaticPolicy) { p.ID = "" },
		"missing version":       func(p *StaticPolicy) { p.Version = "" },
		"unsafe metadata":       func(p *StaticPolicy) { p.Rules[0].Resource = "secret\npath" },
		"invalid command":       func(p *StaticPolicy) { p.Rules[0].Command.Executable = "relative" },
		"timeout above ceiling": func(p *StaticPolicy) { p.Rules[0].Limits.Timeout = agruntime.MaxTimeoutCeiling + 1 },
		"tasks below minimum":   func(p *StaticPolicy) { p.Rules[0].Limits.Resources.MaxTasks = agruntime.MinTasks - 1 },
		"tasks above ceiling":   func(p *StaticPolicy) { p.Rules[0].Limits.Resources.MaxTasks = agruntime.MaxTasksCeiling + 1 },
		"cpu below minimum":     func(p *StaticPolicy) { p.Rules[0].Limits.Resources.CPUMilliCores = agruntime.MinCPUMilliCores - 1 },
		"zero timeout":          func(p *StaticPolicy) { p.Rules[0].Limits.Timeout = 0 },
		"negative timeout":      func(p *StaticPolicy) { p.Rules[0].Limits.Timeout = -1 },
		"zero memory":           func(p *StaticPolicy) { p.Rules[0].Limits.Resources.MemoryBytes = 0 },
		"negative tasks":        func(p *StaticPolicy) { p.Rules[0].Limits.Resources.MaxTasks = -1 },
		"zero cpu":              func(p *StaticPolicy) { p.Rules[0].Limits.Resources.CPUMilliCores = 0 },
		"duplicate tuple":       func(p *StaticPolicy) { p.Rules = append(p.Rules, p.Rules[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			p := testPolicy()
			mutate(&p)
			if _, err := newGateway(run, p, &collector{}); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	if _, err := New(nil, testPolicy(), &collector{}); err == nil {
		t.Fatal("nil runtime accepted")
	}
	if _, err := newGateway(nil, testPolicy(), &collector{}); err == nil {
		t.Fatal("nil run accepted")
	}
	for _, sink := range []audit.Sink{nil, audit.SinkFunc(nil), (*collector)(nil)} {
		if g, err := newGateway(run, testPolicy(), sink); g != nil || err == nil {
			t.Fatalf("accepted nil audit sink of type %T", sink)
		}
	}
	p := managedTestPolicy(t)
	g, err := newGateway(run, p, &collector{})
	if err != nil {
		t.Fatal(err)
	}
	b := bindTestTask(t, g, "agent-1", "task-1")
	p.Rules[0].Command.Args[1] = "changed"
	p.Rules[0].Command.Env[0] = "CHANGED=1"
	p.Rules[0].Limits.Timeout = 0
	if got := g.Evaluate(b, testRequest()); got.Decision != Allow {
		t.Fatal("original policy slices remained mutable", got)
	}
	g, err = newGateway(run, StaticPolicy{ID: "deny-all", Version: "1", WorkspaceRoot: p.WorkspaceRoot}, &collector{})
	if err != nil {
		t.Fatal(err)
	}
	b = bindTestTask(t, g, "agent-1", "task-1")
	if got := g.Execute(context.Background(), b, testRequest()); got.Decision != Deny || got.WorkloadID != "" {
		t.Fatal(got)
	}
}

func TestNoWorkloadAfterPreExecutionCancellation(t *testing.T) {
	g, b, _, calls := fixture(t)
	created := 0
	g.create = func(string, workload.Spec) (*workload.Workload, error) {
		created++
		return nil, errors.New("must not be called")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	for want, ctx := range map[string]context.Context{"invalid_context": nil, "request_canceled": canceled, "request_deadline": expired} {
		got := g.Execute(ctx, b, testRequest())
		if got.Decision != Allow || got.DecisionReason != "static_rule" || got.Reason != want ||
			got.Outcome != NotStarted || got.WorkloadID != "" || got.Execution != nil || created != 0 || *calls != 0 {
			t.Fatal(got)
		}
	}
}

func TestExecutionResultsAndAuditRedaction(t *testing.T) {
	for _, tc := range []struct {
		name       string
		run        runner.Result
		err        error
		failed     bool
		want       Outcome
		wantReason string
		wantDetail string
	}{
		{"success", runner.Result{ExitCode: 0}, nil, false, Succeeded, "", ""},
		{"nonzero", runner.Result{ExitCode: 7}, nil, false, CommandFailed, "", ""},
		{"guest signal exit", runner.Result{ExitCode: 143, Reason: agruntime.ReasonGuestExited}, nil, false, CommandFailed, "guest_exited", ""},
		{"launcher signal", runner.Result{ExitCode: -1, Signal: 15, Reason: agruntime.ReasonLauncherLost}, errors.New("launcher lost"), true, RuntimeFailed, "launcher_lost", ""},
		{"runtime failure", runner.Result{Reason: "SECRET-reason"}, errors.New("SECRET-error-host-path"), true, RuntimeFailed, "", ""},
		{"unexpected state", runner.Result{}, nil, true, RuntimeFailed, "", ""},
		{"OOM", runner.Result{Reason: agruntime.ReasonOOMKilled}, errors.New("SECRET-oom"), true, RuntimeFailed, "oom_killed", ""},
		{"startup", runner.Result{Reason: agruntime.ReasonStartupFailed}, errors.New("SECRET-stage"), true, RuntimeFailed, "startup_failed", ""},
		{"timeout", runner.Result{TimedOut: true, Reason: agruntime.ReasonTimeout}, context.DeadlineExceeded, true, TimedOut, "timeout", ""},
		{"canceled", runner.Result{Canceled: true}, context.Canceled, true, Canceled, "canceled", ""},
		{"cleanup after timeout", runner.Result{CleanupFailed: true, TimedOut: true, Reason: "SECRET-reason"},
			errors.New("SECRET-cleanup"), true, CleanupFailed, "timeout", "cleanup_failed=true,resources_retained=false"},
		{"retained after startup timeout", runner.Result{CleanupFailed: true, ResourcesRetained: true, TimedOut: true, Reason: agruntime.ReasonStartupTimeout},
			context.DeadlineExceeded, true, CleanupFailed, "startup_timeout", "cleanup_failed=true,resources_retained=true"},
		{"retained", runner.Result{ResourcesRetained: true}, nil, true, CleanupFailed, "", "cleanup_failed=false,resources_retained=true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := managedTestPolicy(t)
			p.Rules[0].Command.Args[1] = "SECRET-argument"
			p.Rules[0].Command.Env = []string{"TOKEN=SECRET-env"}
			c := &collector{}
			calls := 0
			g, err := newGateway(func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
				calls++
				complete(t, w, tc.failed)
				run := tc.run
				run.Stdout, run.Stderr, run.Detail = "SECRET-output", "SECRET-stderr", "SECRET-detail"
				return run, tc.err
			}, p, c)
			if err != nil {
				t.Fatal(err)
			}
			b := bindTestTask(t, g, "agent-1", "task-1")
			req := ToolRequest{Command: p.Rules[0].Command, Capabilities: []Capability{CommandExecution}, Activity: "SECRET-activity"}
			got := g.Execute(context.Background(), b, req)
			reason := tc.wantReason
			if reason == "" {
				reason = string(tc.want)
			}
			if got.Decision != Allow || got.DecisionReason != "static_rule" || got.Outcome != tc.want || got.Reason != reason || calls != 1 {
				t.Fatalf("result=%+v calls=%d", got, calls)
			}
			e := got.Execution
			if e == nil || e.ExitCode != tc.run.ExitCode || e.LauncherSignal != tc.run.Signal || e.Stdout != "SECRET-output" ||
				e.RuntimeReason != tc.wantReason || e.TimedOut != tc.run.TimedOut || e.Canceled != tc.run.Canceled ||
				e.CleanupFailed != tc.run.CleanupFailed || e.ResourcesRetained != tc.run.ResourcesRetained {
				t.Fatalf("execution=%+v", e)
			}
			if len(c.events) != 3 || c.events[0].Reason != got.DecisionReason || c.events[1].Reason != got.DecisionReason ||
				c.events[2].Type != audit.EventToolCompleted || c.events[2].Outcome != string(tc.want) ||
				c.events[2].Reason != reason || c.events[2].Detail != tc.wantDetail {
				t.Fatal(c.events)
			}
			encoded, err := json.Marshal(c.events)
			if err != nil || strings.Contains(string(encoded), "SECRET") || strings.Contains(string(encoded), "TOKEN") {
				t.Fatalf("audit leak: %s: %v", encoded, err)
			}
			for i, event := range c.events {
				if event.CleanupFailed != (i == 2 && tc.run.CleanupFailed) || event.ResourcesRetained != (i == 2 && tc.run.ResourcesRetained) {
					t.Fatalf("unexpected cleanup evidence on %s: %+v", event.Type, event)
				}
			}
			completed := c.events[2]
			completed.Detail = ""
			redacted, err := json.Marshal(completed)
			if err != nil || strings.Contains(string(redacted), `"cleanup_failed":true`) != tc.run.CleanupFailed ||
				strings.Contains(string(redacted), `"resources_retained":true`) != tc.run.ResourcesRetained {
				t.Fatalf("redacted cleanup evidence: %s: %v", redacted, err)
			}
		})
	}
}

func TestNewRejectsUnavailableSandboxBeforeServingRequests(t *testing.T) {
	for _, policy := range []StaticPolicy{testPolicy(), {ID: "empty", Version: "1"}} {
		c := &collector{}
		g, err := New(&agruntime.Runtime{}, policy, c)
		var rejected *agruntime.RejectedError
		if g != nil || !errors.As(err, &rejected) || rejected.Reason != agruntime.ReasonRejectedSecurity ||
			rejected.Detail != "sandbox_unavailable" || len(c.events) != 0 {
			t.Fatalf("gateway=%v err=%v events=%v", g, err, c.events)
		}
	}
}

func TestPolicyReservesEachTaskForOneSubject(t *testing.T) {
	p := managedTestPolicy(t)
	second := p.Rules[0]
	second.Command.Args = []string{"-c", "printf second"}
	second.SubjectID = "agent-2"
	p.Rules = append(p.Rules, second)
	for i := 0; i < 2; i++ {
		if _, err := compilePolicy(p); err == nil {
			t.Fatal("same task assigned to two subjects")
		}
		p.Rules[0], p.Rules[1] = p.Rules[1], p.Rules[0]
	}

	p.Rules[1].SubjectID = "agent-1"
	g, err := newGateway(func(context.Context, *workload.Workload, *agruntime.Workspace) (runner.Result, error) {
		t.Fatal("binding or evaluation reached Runtime")
		return runner.Result{}, nil
	}, p, &collector{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.BindTask("agent-2", "task-1"); err == nil {
		t.Fatal("first caller claimed another subject's configured task")
	}
	b := bindTestTask(t, g, "agent-1", "task-1")
	for _, rule := range p.Rules {
		req := ToolRequest{Command: rule.Command, Capabilities: []Capability{CommandExecution}}
		if got := g.Evaluate(b, req); got.Decision != Allow {
			t.Fatal(got)
		}
	}
}

func TestZeroGatewayFailsClosed(t *testing.T) {
	for _, g := range []*Gateway{nil, {}} {
		if got := g.Execute(context.Background(), Binding{}, testRequest()); got.Decision != Deny || got.WorkloadID != "" {
			t.Fatal(got)
		}
		if _, err := g.BindTask("agent-1", "task-1"); err == nil {
			t.Fatal("uninitialized gateway accepted a binding")
		}
	}
}

func TestPreviewCannotAuthorizeChangedRequest(t *testing.T) {
	g, b, _, calls := fixture(t)
	req := testRequest()
	if got := g.Evaluate(b, req); got.Decision != Allow {
		t.Fatal(got)
	}
	req.Command.Args[1] = "printf changed"
	if got := g.Execute(context.Background(), b, req); got.Decision != Deny || got.WorkloadID != "" || *calls != 0 {
		t.Fatal(got)
	}
}

func TestBuilderFailureDoesNotInvokeRuntime(t *testing.T) {
	g, b, c, calls := fixture(t)
	g.create = func(string, workload.Spec) (*workload.Workload, error) { return nil, errors.New("SECRET-builder") }
	got := g.Execute(context.Background(), b, testRequest())
	if got.Decision != Allow || got.DecisionReason != "static_rule" || got.Outcome != NotStarted || got.Reason != "invalid_spec" || got.WorkloadID != "" || *calls != 0 {
		t.Fatal(got)
	}
	data, _ := json.Marshal(c.events)
	if strings.Contains(string(data), "SECRET") {
		t.Fatal("builder error leaked into audit")
	}
}

func TestCancellationAfterDecisionPreventsCreation(t *testing.T) {
	g, b, c, calls := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.audit = audit.SinkFunc(func(e audit.Event) {
		c.Record(e)
		if e.Type == audit.EventToolDecision {
			cancel()
		}
	})
	got := g.Execute(ctx, b, testRequest())
	if got.Decision != Allow || got.Outcome != NotStarted || got.Reason != "request_canceled" || got.WorkloadID != "" || *calls != 0 {
		t.Fatal(got)
	}
}

func TestConcurrentTaskRequestsHaveDistinctIdentities(t *testing.T) {
	g, b, c, _ := fixture(t)
	g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
		complete(t, w, false)
		return runner.Result{GuestExited: true}, nil
	}
	const count = 16
	results := make(chan ToolResult, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Go(func() { results <- g.Execute(context.Background(), b, testRequest()) })
	}
	wg.Wait()
	close(results)
	requests, workloads := map[string]bool{}, map[string]bool{}
	for result := range results {
		if result.Outcome != Succeeded || result.TaskID != "task-1" || result.RequestID == "" || result.WorkloadID == "" ||
			requests[result.RequestID] || workloads[result.WorkloadID] {
			t.Fatal(result)
		}
		requests[result.RequestID], workloads[result.WorkloadID] = true, true
	}
	if len(requests) != count || len(c.events) != 3*count {
		t.Fatal("missing requests or audit events")
	}
}

func TestPathByteBoundary(t *testing.T) {
	for _, length := range []int{4095, 4096} {
		for _, executable := range []bool{true, false} {
			req := testRequest()
			value := "/" + strings.Repeat("a", length-1)
			if executable {
				req.Command.Executable = value
			} else {
				req.Command.WorkingDir = value
			}
			_, err := snapshot(req)
			if (err == nil) != (length < 4096) {
				t.Fatalf("length=%d executable=%v err=%v", length, executable, err)
			}
		}
	}
}

func TestFixedLimitBoundaries(t *testing.T) {
	p := testPolicy()
	p.Rules[0].Limits.Timeout = agruntime.MaxTimeoutCeiling
	p.Rules[0].Limits.Resources.MaxTasks = agruntime.MaxTasksCeiling
	p.Rules[0].Limits.Resources.CPUMilliCores = agruntime.MinCPUMilliCores
	if _, err := compilePolicy(p); err != nil {
		t.Fatal(err)
	}
	p.Rules[0].Limits.Resources.MaxTasks = agruntime.MinTasks
	if _, err := compilePolicy(p); err != nil {
		t.Fatal(err)
	}
}

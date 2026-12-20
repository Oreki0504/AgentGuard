package toolgateway

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func shellTestPolicy(t *testing.T) StaticPolicy {
	t.Helper()
	p := workspaceTestPolicy(t)
	p.ShellRules = []ShellRule{{
		SubjectID: "agent-1", TaskID: "shell-1", Resource: "project-shell",
		Resources: p.Rules[0].Limits.Resources, MaxWorkspaceAccess: workload.WorkspaceReadWrite,
		MaxStorageBytes: 8 << 20, MaxStorageFiles: 1024,
	}}
	return p
}

// Use a fake Runtime and quota probe only in these unit tests.
func fakeShellGateway(t *testing.T, p StaticPolicy) (*Gateway, *collector) {
	t.Helper()
	g, events := testWorkspaceGateway(t, p)
	g.checkQuota = func(*agruntime.Workspace, uint64, uint64) error { return nil }
	g.check = func([]workload.Spec, string, *agruntime.Workspace) error { return nil }
	return g, events
}

func bindTestShell(t *testing.T, g *Gateway, opts ShellTaskOptions) Binding {
	t.Helper()
	if opts.MaxWorkspaceAccess == "" {
		opts.MaxWorkspaceAccess = workload.WorkspaceReadWrite
	}
	b, err := g.BindShellTask("agent-1", "shell-1", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.CancelTask(b) })
	return b
}

func assertShellDenied(t *testing.T, got ToolResult) {
	t.Helper()
	if got.Decision != Deny || got.RequestID == "" || got.Reason == "" || got.Outcome != NotStarted ||
		got.WorkloadID != "" || got.Execution != nil || got.GrantedAccess != "" {
		t.Fatalf("want denial without allocation, got %+v", got)
	}
}

func TestShellPolicyValidation(t *testing.T) {
	for name, change := range map[string]func(*ShellRule){
		"mixed mode":      func(r *ShellRule) { r.TaskID = "task-1" },
		"unsafe resource": func(r *ShellRule) { r.Resource = "/private/path" },
		"access":          func(r *ShellRule) { r.MaxWorkspaceAccess = "unknown" },
		"resources":       func(r *ShellRule) { r.Resources.MemoryBytes = 0 },
		"default":         func(r *ShellRule) { r.DefaultTimeout = time.Hour + 1 },
		"negative":        func(r *ShellRule) { r.DefaultTimeout = -1 },
		"ceiling":         func(r *ShellRule) { r.MaxTimeout = 24*time.Hour + 1 },
		"missing bytes":   func(r *ShellRule) { r.MaxStorageBytes = 0 },
		"missing files":   func(r *ShellRule) { r.MaxStorageFiles = 0 },
	} {
		p := shellTestPolicy(t)
		change(&p.ShellRules[0])
		if _, err := compilePolicy(p); err == nil {
			t.Errorf("accepted invalid %s", name)
		}
	}
	p := shellTestPolicy(t)
	p.ShellRules = append(p.ShellRules, p.ShellRules[0])
	if _, err := compilePolicy(p); err == nil {
		t.Error("accepted duplicate shell task")
	}
}

func TestShellModeIsFixedByHost(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	opts := ShellTaskOptions{MaxWorkspaceAccess: workload.WorkspaceReadWrite}
	for _, ids := range [][2]string{{"other", "shell-1"}, {"agent-1", "unknown"}, {"agent-1", "task-1"}} {
		if _, err := g.BindShellTask(ids[0], ids[1], opts); err == nil {
			t.Fatal("bound shell without a matching rule", ids)
		}
	}
	if _, err := g.AttachTask("agent-1", "shell-1", t.TempDir(), ""); err == nil {
		t.Error("attached a host directory to a shell task")
	}
	if _, err := g.BindTask("agent-1", "shell-1"); err == nil {
		t.Error("implicit shell binding")
	}
	b := bindTestShell(t, g, opts)
	if _, err := g.BindShellTask("agent-1", "shell-1", opts); err == nil {
		t.Error("rebound active shell task")
	}
	exact := bindTestTask(t, g, "agent-1", "task-1")
	g.create = func(string, workload.Spec) (*workload.Workload, error) {
		t.Fatal("wrong mode allocated a Workload")
		return nil, nil
	}
	req := ShellRequest{Script: "printf approved"}
	assertShellDenied(t, g.ExecuteShell(t.Context(), Binding{}, req))
	assertShellDenied(t, g.ExecuteShell(t.Context(), exact, req))
	assertShellDenied(t, g.Execute(t.Context(), b, testRequest()))
	changed := testRequest()
	changed.Command.Args[1] = "printf changed"
	assertShellDenied(t, g.Execute(t.Context(), exact, changed))
	if _, err := g.CloseTask(b); err != nil {
		t.Fatal(err)
	}
	assertShellDenied(t, g.ExecuteShell(t.Context(), b, req))
}

func TestShellValidationAndAccess(t *testing.T) {
	const ro, rw = workload.WorkspaceReadOnly, workload.WorkspaceReadWrite
	for _, cap := range []string{"operator", "rule", "binding"} {
		t.Run(cap, func(t *testing.T) {
			p := shellTestPolicy(t)
			opts := ShellTaskOptions{MaxCalls: 2, MaxWorkspaceAccess: rw}
			switch cap {
			case "operator":
				p.MaxWorkspaceAccess = ro
			case "rule":
				p.ShellRules[0].MaxWorkspaceAccess = ro
			case "binding":
				opts.MaxWorkspaceAccess = ro
			}
			g, events := fakeShellGateway(t, p)
			p.ShellRules[0].MaxWorkspaceAccess = rw
			b := bindTestShell(t, g, opts)
			if got := g.EvaluateShell(b, ShellRequest{Script: ":"}); got.Decision != Allow || got.GrantedAccess != ro || len(events.events) != 0 {
				t.Fatal("preview", got)
			}
			created := 0
			g.create = func(id string, spec workload.Spec) (*workload.Workload, error) {
				created++
				return workload.New(id, spec)
			}
			zero, negative, long := time.Duration(0), -time.Second, time.Hour+1
			invalid := []ShellRequest{
				{}, {Script: "a\x00b"}, {Script: "\xff"}, {Script: strings.Repeat("x", maxRequestBytes+1)},
				{Script: ":", WorkspaceAccess: "invalid"}, {Script: ":", WorkspaceAccess: rw},
				{Script: ":", Timeout: &zero}, {Script: ":", Timeout: &negative}, {Script: ":", Timeout: &long},
			}
			for _, req := range invalid {
				assertShellDenied(t, g.ExecuteShell(t.Context(), b, req))
			}
			if created != 0 {
				t.Fatal("denial reached Workload creation")
			}
			for _, access := range []workload.WorkspaceAccess{ro, workload.WorkspaceNone} {
				got := g.ExecuteShell(t.Context(), b, ShellRequest{Script: ":", WorkspaceAccess: access})
				if got.Outcome != Succeeded || got.GrantedAccess != access {
					t.Fatal(got)
				}
			}
			out, err := g.CloseTask(b)
			if err != nil || out.Attempts != uint64(len(invalid)+2) || out.Admitted != 2 || out.Partial {
				t.Fatalf("accounting = %+v, %v", out, err)
			}
		})
	}
}

func TestShellScriptByteLimit(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	b := bindTestShell(t, g, ShellTaskOptions{})
	script := strings.Repeat("界", 16344/3)
	if len(script) != MaxShellScriptBytes {
		t.Fatalf("unexpected script budget %d", MaxShellScriptBytes)
	}
	if got := g.ExecuteShell(t.Context(), b, ShellRequest{Script: script}); got.Outcome != Succeeded {
		t.Fatalf("maximum script rejected: %+v", got)
	}
	script += "x"
	assertShellDenied(t, g.ExecuteShell(t.Context(), b, ShellRequest{Script: script}))
	if _, err := snapshot(ToolRequest{Command: shellCommand(script), Capabilities: []Capability{CommandExecution}}); err == nil {
		t.Fatal("script limit leaves unused bytes in the request budget")
	}
}

func TestShellSpecSnapshot(t *testing.T) {
	for _, ceiling := range []time.Duration{0, 24 * time.Hour} {
		p := shellTestPolicy(t)
		p.ShellRules[0].MaxTimeout = ceiling
		g, events := fakeShellGateway(t, p)
		b := bindTestShell(t, g, ShellTaskOptions{})
		var specs []workload.Spec
		g.create = func(id string, spec workload.Spec) (*workload.Workload, error) {
			specs = append(specs, spec)
			return workload.New(id, spec)
		}
		first := g.ExecuteShell(t.Context(), b, ShellRequest{Script: "printf SECRET"})
		requested := time.Hour
		if ceiling != 0 {
			requested = ceiling
		}
		want := requested
		g.audit = audit.SinkFunc(func(e audit.Event) {
			events.Record(e)
			if e.Type == audit.EventToolDecision {
				requested = 25 * time.Hour
			}
		})
		second := g.ExecuteShell(t.Context(), b, ShellRequest{Script: "printf SECRET2", Timeout: &requested})
		if first.Outcome != Succeeded || second.Outcome != Succeeded || len(specs) != 2 ||
			first.WorkloadID == second.WorkloadID || first.RequestID == second.RequestID {
			t.Fatalf("first=%+v second=%+v specs=%+v", first, second, specs)
		}
		out, err := g.CloseTask(b)
		if err != nil || specs[0].Timeout != 10*time.Minute || specs[1].Timeout != want {
			t.Fatalf("timeouts=%s, %s, err=%v", specs[0].Timeout, specs[1].Timeout, err)
		}
		for i, script := range []string{"printf SECRET", "printf SECRET2"} {
			s := specs[i]
			if s.Command != "/bin/sh" || !slices.Equal(s.Args, []string{"-c", script}) ||
				s.WorkingDir != "/workspace" || !slices.Equal(s.Env, []string{"LC_ALL=C", "PATH=/bin"}) ||
				s.Resources != p.ShellRules[0].Resources ||
				s.Security.Workspace != workload.WorkspaceReadWrite || s.Security.WorkspaceID != out.WorkspaceID ||
				s.Security.Isolation != workload.IsolationRestricted {
				t.Fatalf("shell spec = %+v", s)
			}
		}
		data, err := json.Marshal(events.events)
		if err != nil || len(events.events) != 6 || strings.Contains(string(data), "SECRET") || strings.Contains(string(data), p.WorkspaceRoot) {
			t.Fatalf("audit missing or leaked script/host path: %s %v", data, err)
		}
	}
}

func TestShellUsesPreviousResult(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	b := bindTestShell(t, g, ShellTaskOptions{})
	const inspect = "read -r choice < selection && printf %s \"$choice\""
	var firstOutput string
	var scripts []string
	var pin *agruntime.Workspace
	g.run = func(_ context.Context, w *workload.Workload, ws *agruntime.Workspace) (runner.Result, error) {
		if pin == nil {
			pin = ws
		}
		if pin != ws || ws.Check() != nil {
			t.Fatal("script lost its original task workspace")
		}
		complete(t, w, false)
		script := w.Spec().Args[1]
		if script == inspect {
			return runner.Result{GuestExited: true, Stdout: firstOutput}, nil
		}
		scripts = append(scripts, script)
		return runner.Result{GuestExited: true}, nil
	}
	for _, firstOutput = range []string{"left", "right"} {
		first := g.ExecuteShell(t.Context(), b, ShellRequest{Script: inspect})
		if first.Outcome != Succeeded {
			t.Fatal(first)
		}
		choice := first.Execution.Stdout
		if choice != "left" && choice != "right" {
			t.Fatalf("unrecognized selection %q", choice)
		}
		second := g.ExecuteShell(t.Context(), b, ShellRequest{Script: "printf %s " + choice + " > answer"})
		if second.Outcome != Succeeded || first.WorkloadID == second.WorkloadID {
			t.Fatalf("first=%+v second=%+v", first, second)
		}
	}
	if !slices.Equal(scripts, []string{"printf %s left > answer", "printf %s right > answer"}) {
		t.Fatal("follow-up scripts", scripts)
	}
}

func TestShellStagingAndQuota(t *testing.T) {
	p := shellTestPolicy(t)
	g, _ := fakeShellGateway(t, p)
	for _, name := range []string{".", "../outside", "/absolute", "a/../../outside", "a//b", "a/b\x00"} {
		opts := ShellTaskOptions{MaxWorkspaceAccess: workload.WorkspaceReadWrite, Inputs: map[string][]byte{
			"sub/input": []byte("data"), name: []byte("bad"),
		}}
		if _, err := g.BindShellTask("agent-1", "shell-1", opts); err == nil {
			t.Fatalf("accepted unsafe staged file %q", name)
		}
		if entries, err := os.ReadDir(p.WorkspaceRoot); err != nil || len(entries) != 0 {
			t.Fatalf("incomplete rollback: %v %v", entries, err)
		}
	}
	quotaErr := errors.New("quota unavailable")
	g.checkQuota = func(ws *agruntime.Workspace, size, files uint64) error {
		if ws.Check() != nil || size != 8<<20 || files != 1024 {
			t.Fatal("quota check missing pinned storage or configured bounds")
		}
		return quotaErr
	}
	data := []byte("data")
	opts := ShellTaskOptions{MaxWorkspaceAccess: workload.WorkspaceReadWrite, Inputs: map[string][]byte{
		"sub/input": data, "sub/nested/file": []byte("more"),
	}}
	if _, err := g.BindShellTask("agent-1", "shell-1", opts); !errors.Is(err, quotaErr) {
		t.Fatal("unbounded storage accepted", err)
	}
	quotaErr = nil
	b := bindTestShell(t, g, opts)
	data[0] = 'X'
	path := onlyManagedDirectory(t, p.WorkspaceRoot)
	if got, err := os.ReadFile(filepath.Join(path, "sub/input")); err != nil || string(got) != "data" {
		t.Fatalf("staged input = %q, %v", got, err)
	}
	quotaErr = errors.New("quota lost")
	assertShellDenied(t, g.ExecuteShell(t.Context(), b, ShellRequest{Script: ":"}))
	if out, err := g.CloseTask(b); !errors.Is(err, quotaErr) || out.Path != "" || !out.Partial || out.Admitted != 0 {
		t.Fatalf("returned unbounded output: %+v, %v", out, err)
	}
}

func TestShellPreflightBeforeChargingBudget(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	var modes []workload.WorkspaceAccess
	g.check = func(specs []workload.Spec, id string, ws *agruntime.Workspace) error {
		if id == "" || ws.Check() != nil {
			t.Fatal("missing workspace or launch ID")
		}
		for _, s := range specs {
			if s.Timeout != time.Hour {
				t.Fatal("binding preflight skipped worst-case timeout", s)
			}
			modes = append(modes, s.Security.Workspace)
		}
		return nil
	}
	b := bindTestShell(t, g, ShellTaskOptions{MaxCalls: 1, MaxWorkspaceAccess: workload.WorkspaceReadOnly})
	if !slices.Equal(modes, []workload.WorkspaceAccess{workload.WorkspaceNone, workload.WorkspaceReadOnly}) {
		t.Fatal("binding preflight modes", modes)
	}
	script := strings.Repeat("&", 12<<10) // JSON escaping expands past the launch frame.
	checks := 0
	g.check = func(specs []workload.Spec, _ string, _ *agruntime.Workspace) error {
		checks++
		if len(specs) != 1 || !slices.Equal(specs[0].Args, []string{"-c", script}) {
			t.Fatal("preflight did not receive actual script")
		}
		return errors.New("frame too large")
	}
	if got := g.EvaluateShell(b, ShellRequest{Script: script}); got.Decision != Allow || checks != 0 {
		t.Fatal("preview touched runtime or denied valid script text", got)
	}
	assertShellDenied(t, g.ExecuteShell(t.Context(), b, ShellRequest{Script: script}))
	if checks != 1 {
		t.Fatal("expected one launch preflight")
	}
	g.check = func([]workload.Spec, string, *agruntime.Workspace) error { return nil }
	if got := g.ExecuteShell(t.Context(), b, ShellRequest{Script: ":"}); got.Outcome != Succeeded {
		t.Fatal("failed preflight spent budget", got)
	}
	g.check = nil
	got := g.ExecuteShell(t.Context(), b, ShellRequest{Script: ":"})
	assertShellDenied(t, got)
	if got.Reason != "call_limit" {
		t.Fatal("exhausted task reached preflight", got)
	}
}

func TestShellCancellationDuringPreflight(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	b := bindTestShell(t, g, ShellTaskOptions{MaxCalls: 1})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := ShellRequest{Script: ":"}
	g.check = func([]workload.Spec, string, *agruntime.Workspace) error {
		cancel()
		return nil
	}
	got := g.ExecuteShell(ctx, b, req)
	assertShellDenied(t, got)
	if got.Reason != "request_canceled" {
		t.Fatal(got)
	}
	g.check = nil
	assertShellDenied(t, g.ExecuteShell(t.Context(), b, req))
	g.check = func([]workload.Spec, string, *agruntime.Workspace) error { return nil }
	if got := g.ExecuteShell(t.Context(), b, req); got.Outcome != Succeeded {
		t.Fatal("preflight denial consumed the allowance", got)
	}
}

func TestShellLastAllowance(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	b := bindTestShell(t, g, ShellTaskOptions{Deadline: time.Now().Add(time.Minute), MaxCalls: 1})
	var results [16]ToolResult
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range results {
		wg.Go(func() {
			<-start
			results[i] = g.ExecuteShell(t.Context(), b, ShellRequest{Script: ":"})
		})
	}
	close(start)
	wg.Wait()
	starts := 0
	for _, got := range results {
		if got.Outcome == Succeeded {
			starts++
		} else {
			assertShellDenied(t, got)
		}
	}
	assertShellDenied(t, g.ExecuteShell(t.Context(), b, ShellRequest{Script: ":"}))
	out, err := g.CloseTask(b)
	if err != nil || starts != 1 || out.Attempts != uint64(len(results)+1) || out.Admitted != 1 || out.Partial {
		t.Fatalf("starts=%d output=%+v err=%v", starts, out, err)
	}
}

func TestShellBusyThroughCleanupAndClose(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			g, _ := fakeShellGateway(t, shellTestPolicy(t))
			b := bindTestShell(t, g, ShellTaskOptions{})
			cleaned := make(chan struct{})
			g.run = func(ctx context.Context, w *workload.Workload, ws *agruntime.Workspace) (runner.Result, error) {
				<-cleaned
				if ws.Check() != nil || (ctx.Err() != nil) != cancel {
					t.Errorf("workspace released or wrong cancellation, cancel=%t context=%v", cancel, ctx.Err())
				}
				complete(t, w, cancel)
				return runner.Result{Canceled: cancel}, ctx.Err()
			}
			req := ShellRequest{Script: ":"}
			var result ToolResult
			go func() { result = g.ExecuteShell(t.Context(), b, req) }()
			synctest.Wait()
			for range 2 {
				got := g.ExecuteShell(t.Context(), b, req)
				assertShellDenied(t, got)
				if got.Reason != "task_busy" {
					t.Fatal(got)
				}
			}
			finish := g.CloseTask
			if cancel {
				finish = g.CancelTask
			}
			var out TaskOutput
			var err error
			go func() { out, err = finish(b) }()
			synctest.Wait()
			assertShellDenied(t, g.ExecuteShell(t.Context(), b, req))
			if out.Path != "" || err != nil {
				t.Errorf("early close: %+v, %v", out, err)
			}
			close(cleaned)
			synctest.Wait()
			want := Succeeded
			if cancel {
				want = Canceled
			}
			if result.Outcome != want || err != nil || out.Partial != cancel || out.Path == "" || out.Admitted != 1 || out.Attempts != 3 {
				t.Fatalf("cancel=%t result=%+v output=%+v err=%v", cancel, result, out, err)
			}
		})
	}
}

func TestShellAbsoluteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _ := fakeShellGateway(t, shellTestPolicy(t))
		deadline := time.Now().Add(time.Minute)
		b := bindTestShell(t, g, ShellTaskOptions{Deadline: deadline})
		req := ShellRequest{Script: ":"}
		time.Sleep(30 * time.Second)
		if got := g.ExecuteShell(t.Context(), b, req); got.Outcome != Succeeded {
			t.Fatal(got)
		}
		g.run = func(ctx context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
			<-ctx.Done()
			complete(t, w, true)
			return runner.Result{Canceled: true}, ctx.Err()
		}
		got := g.ExecuteShell(t.Context(), b, req)
		if got.Outcome != Canceled || !time.Now().Equal(deadline) {
			t.Fatalf("deadline reset: now=%v want=%v result=%+v", time.Now(), deadline, got)
		}
		g.check = nil
		expired := g.ExecuteShell(t.Context(), b, req)
		assertShellDenied(t, expired)
		if expired.Reason != "task_deadline" {
			t.Fatal("expired task reached preflight", expired)
		}
		out, err := g.CloseTask(b)
		if err != nil || !out.Partial || out.Attempts != 3 || out.Admitted != 2 {
			t.Fatalf("expired: %+v, %v", out, err)
		}
	})
}

func TestShellTimeoutWithoutTaskBudgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _ := fakeShellGateway(t, shellTestPolicy(t))
		b := bindTestShell(t, g, ShellTaskOptions{})
		succeed := g.run
		g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
			time.Sleep(w.Spec().Timeout)
			complete(t, w, true)
			return runner.Result{TimedOut: true}, context.DeadlineExceeded
		}
		req := ShellRequest{Script: ":"}
		if got := g.ExecuteShell(t.Context(), b, req); got.Outcome != TimedOut {
			t.Fatal(got)
		}
		time.Sleep(25 * time.Hour)
		g.run = succeed
		if got := g.ExecuteShell(t.Context(), b, req); got.Outcome != Succeeded {
			t.Fatal("command timeout or idle time revoked the task", got)
		}
		g.run = func(ctx context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
			<-ctx.Done()
			complete(t, w, true)
			return runner.Result{Canceled: true}, ctx.Err()
		}
		var result ToolResult
		go func() { result = g.ExecuteShell(t.Context(), b, req) }()
		synctest.Wait()
		out, err := g.CancelTask(b)
		synctest.Wait()
		if err != nil || result.Outcome != Canceled || !out.Partial || out.Attempts != 3 || out.Admitted != 3 {
			t.Fatalf("cancel result=%+v output=%+v err=%v", result, out, err)
		}
		assertShellDenied(t, g.ExecuteShell(t.Context(), b, req))
	})
}

func TestShellFailureRecoveryAndAccounting(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	b := bindTestShell(t, g, ShellTaskOptions{MaxCalls: 4})
	req := ShellRequest{Script: ":"}
	for _, tc := range []struct {
		run  runner.Result
		want Outcome
	}{
		{runner.Result{Reason: agruntime.ReasonStartupFailed}, RuntimeFailed},
		{runner.Result{TimedOut: true}, TimedOut},
		{runner.Result{GuestExited: true, ExitCode: 1}, CommandFailed},
		{runner.Result{GuestExited: true}, Succeeded},
	} {
		g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
			complete(t, w, !tc.run.GuestExited)
			return tc.run, nil
		}
		if got := g.ExecuteShell(t.Context(), b, req); got.Outcome != tc.want {
			t.Fatalf("got %+v, want %s", got, tc.want)
		}
	}
	assertShellDenied(t, g.ExecuteShell(t.Context(), b, req))
	out, err := g.CloseTask(b)
	if err != nil || out.Attempts != 5 || out.Admitted != 4 || !out.Partial || out.Path == "" {
		t.Fatalf("failed calls did not count: %+v, %v", out, err)
	}
}

func TestShellCleanupFailureAndOutputBounds(t *testing.T) {
	g, _ := fakeShellGateway(t, shellTestPolicy(t))
	b := bindTestShell(t, g, ShellTaskOptions{})
	req := ShellRequest{Script: ":"}
	large := strings.Repeat("a", 1<<20)
	g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
		complete(t, w, true)
		return runner.Result{CleanupFailed: true, Stdout: large, Stderr: large}, nil
	}
	got := g.ExecuteShell(t.Context(), b, req)
	e := got.Execution
	if got.Outcome != CleanupFailed || e == nil || !e.StdoutTruncated || !e.StderrTruncated || len(e.Stdout) != 64<<10 || len(e.Stderr) != 64<<10 {
		t.Fatalf("cleanup failure or output bounds lost: %+v", got)
	}
	if unsafe.StringData(e.Stdout) == unsafe.StringData(large) || unsafe.StringData(e.Stderr) == unsafe.StringData(large) {
		t.Fatal("truncated shell output retains the full runtime buffer")
	}
	g.checkQuota = nil
	retry := g.ExecuteShell(t.Context(), b, req)
	assertShellDenied(t, retry)
	if retry.TaskID != b.taskID || retry.Reason != "task_unavailable" {
		t.Fatal("lost identity or checked storage after cleanup failure", retry)
	}
	if out, err := g.CloseTask(b); err == nil || !out.Partial || out.Path != "" || out.Attempts != 2 || out.Admitted != 1 {
		t.Fatalf("incomplete cleanup: %+v, %v", out, err)
	}
}

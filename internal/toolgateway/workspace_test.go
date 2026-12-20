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

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func workspaceTestPolicy(t *testing.T) StaticPolicy {
	t.Helper()
	p := managedTestPolicy(t)
	p.MaxWorkspaceAccess = workload.WorkspaceReadWrite
	p.Rules[0].MaxWorkspaceAccess = workload.WorkspaceReadWrite
	return p
}

func testWorkspaceGateway(t *testing.T, p StaticPolicy) (*Gateway, *collector) {
	t.Helper()
	c := &collector{}
	g, err := newGateway(func(_ context.Context, w *workload.Workload, ws *agruntime.Workspace) (runner.Result, error) {
		if ws == nil || ws.Check() != nil {
			t.Error("execution missing its live task directory")
		}
		complete(t, w, false)
		return runner.Result{GuestExited: true}, nil
	}, p, c)
	if err != nil {
		t.Fatal(err)
	}
	return g, c
}

func TestWorkspaceAuthorization(t *testing.T) {
	const none, ro, rw = workload.WorkspaceNone, workload.WorkspaceReadOnly, workload.WorkspaceReadWrite
	for _, tc := range []struct {
		name                                    string
		attached                                bool
		operator, rule, binding, request, grant workload.WorkspaceAccess // empty grant means DENY
	}{
		{"managed default", false, rw, rw, "", "", rw},
		{"command only", false, rw, "", "", "", none},
		{"no operator grant", false, "", rw, "", "", none},
		{"operator caps default", false, ro, rw, "", "", ro},
		{"rule caps default", false, rw, ro, "", "", ro},
		{"explicit lower mode", false, rw, rw, "", ro, ro},
		{"opt out", false, rw, rw, "", none, none},
		{"operator denies", false, ro, rw, "", rw, ""},
		{"rule denies", false, rw, ro, "", rw, ""},
		{"command only denies", false, rw, "", "", ro, ""},
		{"invalid mode", false, rw, rw, "", "/SECRET", ""},
		{"attached default", true, rw, rw, "", "", ro},
		{"attached cap", true, rw, rw, "", rw, ""},
		{"explicit attached cap", true, rw, rw, ro, rw, ""},
		{"attached disabled", true, rw, rw, none, "", none},
		{"writable project default", true, rw, rw, rw, "", ro},
		{"writable project opt in", true, rw, rw, rw, rw, rw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := workspaceTestPolicy(t)
			p.MaxWorkspaceAccess, p.Rules[0].MaxWorkspaceAccess = tc.operator, tc.rule
			g, c := testWorkspaceGateway(t, p)
			var b Binding
			var err error
			source, path := "managed", p.WorkspaceRoot
			if tc.attached {
				source, path = "attached", t.TempDir()
				b, err = g.AttachTask("agent-1", "task-1", path, tc.binding)
			} else {
				b, err = g.BindTask("agent-1", "task-1")
			}
			if err != nil {
				t.Fatal(err)
			}
			req := testRequest()
			req.WorkspaceAccess = tc.request
			var specs []workload.Spec
			g.create = func(id string, spec workload.Spec) (*workload.Workload, error) {
				specs = append(specs, spec)
				return workload.New(id, spec)
			}
			preview := g.Evaluate(b, req)
			got := g.Execute(t.Context(), b, req)
			output, err := g.CloseTask(b)
			if err != nil || output.WorkspaceID == "" {
				t.Fatalf("close = %+v, %v", output, err)
			}
			if preview.Decision != got.Decision || preview.GrantedAccess != tc.grant || got.GrantedAccess != tc.grant {
				t.Fatalf("preview=%+v result=%+v want grant %q", preview, got, tc.grant)
			}
			if tc.grant == "" {
				if got.Decision != Deny || len(specs) != 0 || got.WorkloadID != "" || got.Execution != nil {
					t.Fatalf("expected denial without allocation, got %+v, specs=%v", got, specs)
				}
			} else {
				want := workload.SecuritySpec{Isolation: workload.IsolationRestricted, WorkspaceID: output.WorkspaceID, Workspace: tc.grant}
				if got.Decision != Allow || got.Outcome != Succeeded || len(specs) != 1 || specs[0].Security != want {
					t.Fatalf("result=%+v specs=%v want security %+v", got, specs, want)
				}
			}
			requested := string(tc.request)
			switch requested {
			case "":
				requested = "default"
			case "/SECRET":
				requested = "invalid"
			}
			for _, event := range c.events {
				if event.RequestID != got.RequestID || event.WorkspaceID != output.WorkspaceID ||
					event.WorkspaceSource != source || event.GrantedAccess != string(tc.grant) ||
					event.RequestedAccess != requested {
					t.Fatalf("workspace audit = %+v", event)
				}
			}
			if len(c.events) < 2 || c.events[len(c.events)-1].Outcome != string(got.Outcome) {
				t.Fatalf("missing audit outcome: %+v", c.events)
			}
			data, err := json.Marshal([]any{got, preview, c.events, output})
			if err != nil || strings.Contains(string(data), path) || strings.Contains(string(data), "SECRET") {
				t.Fatalf("untrusted mode or host path in response or audit: %s %v", data, err)
			}
		})
	}
}

func TestWorkspacePreflightRollback(t *testing.T) {
	p := workspaceTestPolicy(t)
	g, _ := testWorkspaceGateway(t, p)
	rejection := errors.New("incompatible launch mapping")
	var modes []workload.WorkspaceAccess
	var pin *agruntime.Workspace
	g.check = func(specs []workload.Spec, sampleID string, ws *agruntime.Workspace) error {
		if sampleID == "" || ws == nil || ws.Check() != nil {
			t.Fatal("preflight lacks launch ID or live directory")
		}
		pin = ws
		for _, spec := range specs {
			if spec.Security.WorkspaceID == "" || spec.Security.Isolation != workload.IsolationRestricted {
				t.Fatalf("incomplete preflight: %+v", spec)
			}
			modes = append(modes, spec.Security.Workspace)
		}
		return rejection
	}
	if _, err := g.BindTask("agent-1", "task-1"); !errors.Is(err, rejection) {
		t.Fatalf("expected failed preflight, got %v", err)
	}
	want := []workload.WorkspaceAccess{workload.WorkspaceNone, workload.WorkspaceReadOnly, workload.WorkspaceReadWrite}
	if !slices.Equal(modes, want) {
		t.Fatalf("preflight modes %v want %v", modes, want)
	}
	if entries, err := os.ReadDir(p.WorkspaceRoot); err != nil || len(entries) != 0 {
		t.Fatalf("left managed allocation after failed preflight: %v %v", entries, err)
	}
	modes = nil
	project := t.TempDir()
	if _, err := g.AttachTask("agent-1", "task-1", project, ""); !errors.Is(err, rejection) {
		t.Fatalf("expected failed preflight, got %v", err)
	}
	if !slices.Equal(modes, want[:2]) || pin.Check() == nil {
		t.Fatalf("attachment preflight modes %v or directory pin retained", modes)
	}
	if _, err := os.Stat(project); err != nil {
		t.Fatalf("preflight removed project: %v", err)
	}
}

func TestWorkspaceStorageRoot(t *testing.T) {
	p := workspaceTestPolicy(t)
	g, _ := testWorkspaceGateway(t, p)
	if err := os.Chmod(p.WorkspaceRoot, 0720); err != nil {
		t.Fatal(err)
	}
	if _, err := newGateway(g.run, p, g.audit); err == nil {
		t.Fatal("accepted a shared writable storage root")
	}
	if _, err := g.BindTask("agent-1", "task-1"); err == nil {
		t.Fatal("provisioned after storage permissions changed")
	}
	p.WorkspaceRoot = ""
	g, _ = testWorkspaceGateway(t, p)
	if _, err := g.BindTask("agent-1", "task-1"); err == nil {
		t.Fatal("managed storage without an operator root")
	}
}

func TestWorkspaceRejectsInvalidPolicyAndAttachment(t *testing.T) {
	p := workspaceTestPolicy(t)
	g, _ := testWorkspaceGateway(t, p)
	for _, invalid := range []func(*StaticPolicy){
		func(p *StaticPolicy) { p.MaxWorkspaceAccess = "invalid" },
		func(p *StaticPolicy) { p.Rules[0].MaxWorkspaceAccess = "invalid" },
	} {
		bad := workspaceTestPolicy(t)
		invalid(&bad)
		if _, err := newGateway(g.run, bad, g.audit); err == nil {
			t.Fatal("accepted invalid access limit")
		}
	}
	project := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(project, link); err != nil {
		t.Fatal(err)
	}
	if _, err := g.AttachTask("agent-1", "task-1", project, "invalid"); err == nil {
		t.Fatal("accepted invalid attachment limit")
	}
	for _, path := range []string{"", "/", "relative", filepath.Join(project, "missing"), link, p.WorkspaceRoot, filepath.Dir(p.WorkspaceRoot)} {
		if _, err := g.AttachTask("agent-1", "task-1", path, ""); err == nil {
			t.Fatalf("accepted invalid project %q", path)
		}
	}
	if entries, err := os.ReadDir(p.WorkspaceRoot); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected managed fallback: %v %v", entries, err)
	}
	b, err := g.AttachTask("agent-1", "task-1", project, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.AttachTask("agent-1", "task-1", project, workload.WorkspaceReadWrite); err == nil {
		t.Fatal("raised the ceiling of an active binding")
	}
	if _, err := g.AttachTask("agent-1", "task-1", t.TempDir(), ""); err == nil {
		t.Fatal("changed the project of an active binding")
	}
	if _, err := g.BindTask("agent-1", "task-1"); err == nil {
		t.Fatal("changed attached task to managed")
	}
	if err := os.Rename(project, project+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := g.AttachTask("agent-1", "task-1", project, ""); err == nil {
		t.Fatal("reused binding after source replacement")
	}
	if output, err := g.CloseTask(b); err != nil || output.Path != "" {
		t.Fatalf("attached close = %+v, %v", output, err)
	}
	for _, dir := range []string{project, project + ".old"} {
		if _, err := os.Stat(dir); err != nil {
			t.Fatal(err)
		}
	}
}

func onlyManagedDirectory(t *testing.T, root string) string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("expected exactly one managed directory, got %v, %v", entries, err)
	}
	info, err := entries[0].Info()
	if err != nil || info.Mode().Perm() != 0700 || strings.Contains(info.Name(), "task-1") {
		t.Fatalf("expected a private directory with a generated name, got %v, %v", info, err)
	}
	return filepath.Join(root, info.Name())
}

func TestWorkspaceConcurrentOpenAndClosedBinding(t *testing.T) {
	p := workspaceTestPolicy(t)
	g, _ := testWorkspaceGateway(t, p)
	var wg sync.WaitGroup
	var bindings [16]Binding
	for i := range bindings {
		wg.Go(func() {
			b, err := g.BindTask("agent-1", "task-1")
			if err != nil {
				t.Error(err)
			}
			bindings[i] = b
		})
	}
	wg.Wait()
	path := onlyManagedDirectory(t, p.WorkspaceRoot)
	for _, b := range bindings {
		if got := g.Evaluate(b, testRequest()); got.Decision != Allow {
			t.Fatal(got)
		}
	}
	if _, err := g.AttachTask("agent-2", "task-2", path, ""); err == nil {
		t.Fatal("attached another task's managed directory")
	}
	if _, err := g.CloseTask(Binding{}); err == nil {
		t.Fatal("invalid binding closed a task")
	}
	if err := os.WriteFile(filepath.Join(path, "marker"), []byte("output"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := g.CloseTask(bindings[0])
	if err != nil || output.Partial || output.Path != path {
		t.Fatalf("output=%+v err=%v", output, err)
	}
	if data, err := os.ReadFile(filepath.Join(output.Path, "marker")); err != nil || string(data) != "output" {
		t.Fatalf("retrieval=%q err=%v", data, err)
	}
	if _, err := g.BindTask("agent-1", "task-1"); err == nil {
		t.Fatal("reopened a closed task ID")
	}
	if _, err := g.CloseTask(bindings[1]); err == nil {
		t.Fatal("closed twice")
	}
	for _, b := range bindings {
		if got := g.Execute(t.Context(), b, testRequest()); got.Decision != Deny || got.WorkloadID != "" {
			t.Fatalf("stale binding: %+v", got)
		}
	}
}

func TestWorkspaceRefusesReplacedOutput(t *testing.T) {
	p := workspaceTestPolicy(t)
	g, _ := testWorkspaceGateway(t, p)
	b, err := g.BindTask("agent-1", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	path := onlyManagedDirectory(t, p.WorkspaceRoot)
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if output, err := g.CloseTask(b); err == nil || output.Path != "" {
		t.Fatalf("handed out a different directory: %+v %v", output, err)
	}
}

func TestWorkspaceCloseDrainsApprovedRequestBeforeCreation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _ := testWorkspaceGateway(t, workspaceTestPolicy(t))
		b, err := g.BindTask("agent-1", "task-1")
		if err != nil {
			t.Fatal(err)
		}
		// Pause precisely between authorization and Workload creation.
		approved, resume := make(chan struct{}), make(chan struct{})
		g.audit = audit.SinkFunc(func(event audit.Event) {
			if event.Type == audit.EventToolDecision && event.Decision == string(Allow) {
				close(approved)
				<-resume
			}
		})
		var result ToolResult
		go func() { result = g.Execute(t.Context(), b, testRequest()) }()
		<-approved
		var output TaskOutput
		go func() { output, err = g.CloseTask(b) }()
		synctest.Wait()
		if output.Path != "" || err != nil || g.Evaluate(b, testRequest()).Decision != Deny {
			t.Errorf("early close or admission remained open: %+v %v", output, err)
		}
		if _, err := g.BindTask("agent-1", "task-1"); err == nil {
			t.Error("bound a closing task")
		}
		close(resume)
		synctest.Wait()
		if result.Outcome != Succeeded || output.Partial || output.Path == "" || err != nil {
			t.Fatalf("drain result=%+v output=%+v err=%v", result, output, err)
		}
	})
}

func TestWorkspaceCancellationWaitsForRuntime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _ := testWorkspaceGateway(t, workspaceTestPolicy(t))
		b, err := g.BindTask("agent-1", "task-1")
		if err != nil {
			t.Fatal(err)
		}
		started, cleaned := make(chan struct{}), make(chan struct{})
		var canceled bool
		g.run = func(ctx context.Context, w *workload.Workload, ws *agruntime.Workspace) (runner.Result, error) {
			close(started)
			<-ctx.Done()
			canceled = ctx.Err() == context.Canceled
			<-cleaned
			if err := ws.Check(); err != nil {
				t.Errorf("released workspace during execution: %v", err)
			}
			complete(t, w, true)
			return runner.Result{Canceled: true}, ctx.Err()
		}
		var result ToolResult
		go func() { result = g.Execute(t.Context(), b, testRequest()) }()
		<-started
		var output TaskOutput
		go func() { output, err = g.CancelTask(b) }()
		synctest.Wait()
		if !canceled || output.Path != "" || err != nil || g.Evaluate(b, testRequest()).Decision != Deny {
			t.Errorf("cancel did not stop admission and wait: canceled=%t output=%+v err=%v", canceled, output, err)
		}
		close(cleaned)
		synctest.Wait()
		if result.Outcome != Canceled || !output.Partial || output.Path == "" || err != nil {
			t.Fatalf("cancel result=%+v output=%+v err=%v", result, output, err)
		}
	})
}

func TestWorkspaceCommandFailureMarksPartialOutput(t *testing.T) {
	g, c := testWorkspaceGateway(t, workspaceTestPolicy(t))
	b, err := g.BindTask("agent-1", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
		complete(t, w, false)
		return runner.Result{ExitCode: 1, GuestExited: true}, nil
	}
	req := testRequest()
	req.WorkspaceAccess = workload.WorkspaceReadOnly
	got := g.Execute(t.Context(), b, req)
	if got.Decision != Allow || got.Outcome != CommandFailed || got.WorkloadID == "" ||
		len(c.events) != 3 || c.events[2].Outcome != string(CommandFailed) || c.events[2].Decision != string(Allow) {
		t.Fatalf("expected a failed allowed command: %+v events=%v", got, c.events)
	}
	if output, err := g.CloseTask(b); err != nil || !output.Partial || output.Path == "" {
		t.Fatalf("partial output = %+v, %v", output, err)
	}
}

func TestWorkspaceCleanupFailureWithholdsOutput(t *testing.T) {
	g, _ := testWorkspaceGateway(t, workspaceTestPolicy(t))
	b, err := g.BindTask("agent-1", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
		complete(t, w, true)
		return runner.Result{ResourcesRetained: true}, nil
	}
	if got := g.Execute(t.Context(), b, testRequest()); got.Outcome != CleanupFailed {
		t.Fatal(got)
	}
	if _, err := g.BindTask("agent-1", "task-1"); err == nil {
		t.Fatal("rebound after failed cleanup")
	}
	if got := g.Execute(t.Context(), b, testRequest()); got.Decision != Deny || got.WorkloadID != "" {
		t.Fatalf("accepted more work after failed cleanup: %+v", got)
	}
	if output, err := g.CloseTask(b); err == nil || !output.Partial || output.Path != "" {
		t.Fatalf("unconfirmed cleanup: output=%+v err=%v", output, err)
	}
}

func TestCleanupFailureStopsConcurrentWorkBeforeCompletionAudit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _ := testWorkspaceGateway(t, workspaceTestPolicy(t))
		b := bindTestTask(t, g, "agent-1", "task-1")
		started, reporting, resume := make(chan struct{}), make(chan struct{}), make(chan struct{})
		g.audit = audit.SinkFunc(func(e audit.Event) {
			if e.Type == audit.EventToolCompleted && e.Outcome == string(CleanupFailed) {
				close(reporting)
				<-resume
			}
		})
		calls := 0
		g.run = func(ctx context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
			calls++
			switch calls {
			case 1:
				close(started)
				<-ctx.Done()
				complete(t, w, true)
				return runner.Result{Canceled: true}, ctx.Err()
			case 2:
				complete(t, w, true)
				return runner.Result{ResourcesRetained: true}, nil
			default:
				complete(t, w, false)
				return runner.Result{}, nil
			}
		}
		var running, failed ToolResult
		go func() { running = g.Execute(t.Context(), b, testRequest()) }()
		<-started
		go func() { failed = g.Execute(t.Context(), b, testRequest()) }()
		<-reporting
		synctest.Wait()
		if running.Outcome != Canceled {
			t.Errorf("concurrent command still running: %+v", running)
		}
		if _, err := g.BindTask("agent-1", "task-1"); err == nil {
			t.Error("rebound while reporting failed cleanup")
		}
		if got := g.Execute(t.Context(), b, testRequest()); got.Decision != Deny || got.WorkloadID != "" || calls != 2 {
			t.Errorf("admitted while reporting failed cleanup: %+v", got)
		}
		close(resume)
		output, err := g.CancelTask(b)
		synctest.Wait()
		if failed.Outcome != CleanupFailed || err == nil || !output.Partial || output.Path != "" {
			t.Fatalf("failed=%+v output=%+v err=%v", failed, output, err)
		}
	})
}

func TestWorkspaceRollbackRetainsReplacement(t *testing.T) {
	p := workspaceTestPolicy(t)
	g, _ := testWorkspaceGateway(t, p)
	var path string
	rejected := errors.New("rejected preflight")
	g.check = func([]workload.Spec, string, *agruntime.Workspace) error {
		path = onlyManagedDirectory(t, p.WorkspaceRoot)
		if err := os.Rename(path, path+".original"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		return rejected
	}
	if _, err := g.BindTask("agent-1", "task-1"); !errors.Is(err, rejected) || !strings.Contains(err.Error(), "retained") {
		t.Fatalf("expected preflight and rollback errors, got %v", err)
	}
	for _, dir := range []string{path, path + ".original"} {
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("unexpected removal of %q: %v", dir, err)
		}
	}
}

func TestWorkspaceOutputUsesGuestPath(t *testing.T) {
	p := workspaceTestPolicy(t)
	g, c := testWorkspaceGateway(t, p)
	project := filepath.Join(t.TempDir(), "private project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	b, err := g.AttachTask("agent-1", "task-1", project, "")
	if err != nil {
		t.Fatal(err)
	}
	defer g.CloseTask(b)
	g.run = func(_ context.Context, w *workload.Workload, _ *agruntime.Workspace) (runner.Result, error) {
		complete(t, w, false)
		return runner.Result{Stdout: project + "/example", Stderr: strings.ReplaceAll(project, " ", `\040`)}, nil
	}
	got := g.Execute(t.Context(), b, testRequest())
	if got.Execution == nil || got.Execution.Stdout != "/workspace/example" || got.Execution.Stderr != "/workspace" {
		t.Fatalf("unexpected execution output: %+v", got.Execution)
	}
	data, err := json.Marshal(c.events)
	if err != nil || strings.Contains(string(data), "private project") {
		t.Fatal("project location leaked to audit", err)
	}
}

func TestWorkspaceCancelBeforeCreation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _ := testWorkspaceGateway(t, workspaceTestPolicy(t))
		b, err := g.BindTask("agent-1", "task-1")
		if err != nil {
			t.Fatal(err)
		}
		approved, resume := make(chan struct{}), make(chan struct{})
		g.audit = audit.SinkFunc(func(e audit.Event) {
			if e.Type == audit.EventToolDecision {
				close(approved)
				<-resume
			}
		})
		var got ToolResult
		go func() { got = g.Execute(t.Context(), b, testRequest()) }()
		<-approved
		var out TaskOutput
		go func() { out, err = g.CancelTask(b) }()
		synctest.Wait()
		close(resume)
		synctest.Wait()
		if err != nil || !out.Partial || got.Outcome != NotStarted || got.Reason != "request_canceled" || got.WorkloadID != "" {
			t.Fatalf("cancel before creation: result=%+v output=%+v err=%v", got, out, err)
		}
	})
}

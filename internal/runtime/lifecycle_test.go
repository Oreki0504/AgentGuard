package runtime

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/cgroupv2"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func waitForState(t *testing.T, w *workload.Workload, want workload.State) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for w.State() != want {
		if time.Now().After(deadline) {
			t.Fatalf("state = %s, want %s", w.State(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func hasEvent(events []audit.Event, typ audit.EventType, reason string) bool {
	for _, e := range events {
		if e.Type == typ && (reason == "" || e.Reason == reason) {
			return true
		}
	}
	return false
}

// sandboxDrainRuntime drives the sandbox path with a fake launcher that
// writes the given status messages, then runs act after READY.
func sandboxDrainRuntime(t *testing.T, messages []linux.Message, act func(req runner.Request, w *workload.Workload) runner.Result) (*Runtime, *[]audit.Event) {
	t.Helper()
	var events []audit.Event
	var current *workload.Workload
	rt, _, _ := newTestRuntime(func(ctx context.Context, req runner.Request) (runner.Result, error) {
		fd, err := syscall.Dup(int(req.ExtraFiles[1].Fd()))
		if err != nil {
			return runner.Result{}, err
		}
		status := os.NewFile(uintptr(fd), "fake-launcher-status")
		defer status.Close()
		all := append([]linux.Message{{Version: linux.Version, Type: linux.MessageReady}}, messages...)
		for _, m := range all {
			if err := linux.WriteMessage(status, m); err != nil {
				return runner.Result{}, err
			}
		}
		if err := req.Hooks.OnStarted(123); err != nil {
			return runner.Result{}, err
		}
		if err := req.Startup.Wait(ctx); err != nil {
			return runner.Result{ExitCode: -1}, err
		}
		if err := req.Hooks.OnReady(123); err != nil {
			return runner.Result{}, err
		}
		return act(req, current), nil
	})
	files, err := linux.ShellFiles()
	if err != nil {
		t.Skip(err)
	}
	rt.sandbox = &SandboxConfig{Launcher: "/trusted/launcher", RootfsBase: t.TempDir(), StartupTimeout: time.Second, Files: files}
	rt.lifecycle = Lifecycle{OnGuestExit: workload.OnGuestExitWait, TerminationGrace: 100 * time.Millisecond}
	rt.audit = audit.SinkFunc(func(e audit.Event) { events = append(events, e) })
	setCurrent = func(w *workload.Workload) { current = w }
	return rt, &events
}

var setCurrent func(*workload.Workload)

func exitCode(code int) *int { return &code }

func TestSandboxDrainWaitsForDescendants(t *testing.T) {
	rt, events := sandboxDrainRuntime(t, []linux.Message{
		{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(3)},
		{Version: linux.Version, Type: linux.MessageExit, ExitCode: exitCode(3)},
	}, func(runner.Request, *workload.Workload) runner.Result { return runner.Result{ExitCode: 0} })
	w, _ := workload.New("drain-finish", testSpec(workload.Spec{Command: "/bin/sh"}))
	setCurrent(w)
	result, err := rt.Run(context.Background(), w)
	if err != nil || w.State() != workload.StateFinished || result.ExitCode != 3 || !result.GuestExited || result.DescendantsKilled {
		t.Fatalf("result=%+v state=%s err=%v", result, w.State(), err)
	}
	if !hasEvent(*events, audit.EventWorkloadDraining, "") || hasEvent(*events, audit.EventWorkloadStopping, "") {
		t.Fatalf("events = %+v", *events)
	}
}

func TestSandboxDrainTimeoutKeepsGuestExitCode(t *testing.T) {
	rt, events := sandboxDrainRuntime(t, []linux.Message{
		{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(3)},
	}, func(req runner.Request, w *workload.Workload) runner.Result {
		waitForState(t, w, workload.StateDraining)
		if err := req.Hooks.OnTerminating(runner.TerminationTimeout); err != nil {
			t.Fatal(err)
		}
		return runner.Result{ExitCode: -1, TimedOut: true}
	})
	w, _ := workload.New("drain-timeout", testSpec(workload.Spec{Command: "/bin/sh"}))
	setCurrent(w)
	result, err := rt.Run(context.Background(), w)
	if err != nil || w.State() != workload.StateFailed || w.Reason() != ReasonDrainTimeout {
		t.Fatalf("state=%s reason=%s err=%v", w.State(), w.Reason(), err)
	}
	if !result.TimedOut || !result.GuestExited || result.ExitCode != 3 || result.DescendantsKilled || result.Reason != ReasonDrainTimeout {
		t.Fatalf("result = %+v", result)
	}
	if !hasEvent(*events, audit.EventWorkloadStopping, ReasonDrainTimeout) || hasEvent(*events, audit.EventDescendantsKilled, "") {
		t.Fatalf("events = %+v", *events)
	}
}

func TestSandboxTerminatePolicyFinishes(t *testing.T) {
	rt, events := sandboxDrainRuntime(t, []linux.Message{
		{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(0)},
		{Version: linux.Version, Type: linux.MessageExit, ExitCode: exitCode(0), DescendantsKilled: true},
	}, func(runner.Request, *workload.Workload) runner.Result { return runner.Result{ExitCode: 0} })
	rt.lifecycle.OnGuestExit = workload.OnGuestExitTerminate
	w, _ := workload.New("terminate-policy", testSpec(workload.Spec{Command: "/bin/sh"}))
	setCurrent(w)
	result, err := rt.Run(context.Background(), w)
	if err != nil || w.State() != workload.StateFinished || w.Reason() != ReasonGuestExited || !result.DescendantsKilled {
		t.Fatalf("result=%+v state=%s reason=%s err=%v", result, w.State(), w.Reason(), err)
	}
	if hasEvent(*events, audit.EventWorkloadDraining, "") || !hasEvent(*events, audit.EventDescendantsKilled, "") {
		t.Fatalf("events = %+v", *events)
	}
}

func TestSpecOverridesGuestExitPolicy(t *testing.T) {
	rt, events := sandboxDrainRuntime(t, []linux.Message{
		{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(0)},
		{Version: linux.Version, Type: linux.MessageExit, ExitCode: exitCode(0), DescendantsKilled: true},
	}, func(req runner.Request, _ *workload.Workload) runner.Result {
		return runner.Result{ExitCode: 0}
	})
	w, _ := workload.New("override", testSpec(workload.Spec{Command: "/bin/sh", OnGuestExit: workload.OnGuestExitTerminate}))
	setCurrent(w)
	if _, err := rt.Run(context.Background(), w); err != nil || w.Reason() != ReasonGuestExited {
		t.Fatalf("reason=%s err=%v events=%+v", w.Reason(), err, *events)
	}
}

func TestRunDeadlineIsMeasuredFromCreated(t *testing.T) {
	var deadline time.Time
	rt, _, _ := newTestRuntime(func(ctx context.Context, req runner.Request) (runner.Result, error) {
		var ok bool
		if deadline, ok = ctx.Deadline(); !ok || req.Timeout != 0 {
			t.Fatalf("deadline=%v ok=%v timeout=%v", deadline, ok, req.Timeout)
		}
		return runner.Result{}, nil
	})
	spec := testSpec(workload.Spec{Command: "/bin/true"})
	spec.Timeout = 3 * time.Second
	w, _ := workload.New("deadline", spec)
	rt.Run(context.Background(), w)
	if want := w.CreatedAt().Add(spec.Timeout); !deadline.Equal(want) {
		t.Fatalf("deadline %v, want CREATED + timeout %v", deadline, want)
	}
}

// drainGroup reports a populated cgroup after the direct child exits.
type drainGroup struct {
	fakeCgroupGroup
	populated bool
	waitEmpty func(context.Context) error
}

func (g *drainGroup) Populated() (bool, error) { return g.populated, nil }

func (g *drainGroup) WaitEmpty(ctx context.Context) error {
	g.waitEmptyCalled = true
	if g.waitEmpty != nil {
		return g.waitEmpty(ctx)
	}
	return nil
}

func directDrainRuntime(t *testing.T, g *drainGroup, events *[]audit.Event) *Runtime {
	rt := &Runtime{guard: testGuard(), cgroups: faultBackend{g}, cleanupTimeout: time.Second,
		lifecycle: Lifecycle{OnGuestExit: workload.OnGuestExitWait, TerminationGrace: 100 * time.Millisecond},
		audit:     audit.SinkFunc(func(e audit.Event) { *events = append(*events, e) }),
		execute: func(ctx context.Context, req runner.Request) (runner.Result, error) {
			if err := req.Hooks.OnStarted(1); err != nil {
				return runner.Result{}, err
			}
			return runner.Result{ExitCode: 5}, nil
		}}
	return rt
}

func TestDirectDrainWaitsThenFinishes(t *testing.T) {
	var events []audit.Event
	g := &drainGroup{populated: true}
	rt := directDrainRuntime(t, g, &events)
	w, _ := workload.New("direct-drain", testSpec(workload.Spec{Command: "/bin/true"}))
	result, err := rt.Run(context.Background(), w)
	if err != nil || w.State() != workload.StateFinished || result.ExitCode != 5 || !hasEvent(events, audit.EventWorkloadDraining, "") {
		t.Fatalf("result=%+v state=%s err=%v events=%+v", result, w.State(), err, events)
	}
}

func TestDirectDrainTimeout(t *testing.T) {
	var events []audit.Event
	g := &drainGroup{populated: true}
	g.waitEmpty = func(ctx context.Context) error {
		if g.killCalled {
			return nil // cgroup.kill emptied the group
		}
		<-ctx.Done() // descendants never exit on their own or on SIGTERM
		return ctx.Err()
	}
	rt := directDrainRuntime(t, g, &events)
	spec := testSpec(workload.Spec{Command: "/bin/true"})
	spec.Timeout = 200 * time.Millisecond
	w, _ := workload.New("direct-drain-timeout", spec)
	start := time.Now()
	result, _ := rt.Run(context.Background(), w)
	if w.State() != workload.StateFailed || w.Reason() != ReasonDrainTimeout || !result.TimedOut || result.ExitCode != 5 {
		t.Fatalf("result=%+v state=%s reason=%s", result, w.State(), w.Reason())
	}
	if !g.killCalled {
		t.Fatal("descendants were not killed after the grace period")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("drain exceeded deadline + grace: %v", elapsed)
	}
}

// eventsGroup lets classification tests control memory.events.
type eventsGroup struct {
	fakeCgroupGroup
	baseline cgroupv2.MemoryEvents
}

func (g *eventsGroup) MemoryBaseline() (cgroupv2.MemoryEvents, bool) { return g.baseline, true }

func TestClassifyUsesOOMEvidence(t *testing.T) {
	newLC := func() *lifecycle {
		w, _ := workload.New("classify", testSpec(workload.Spec{Command: "/bin/true"}))
		return &lifecycle{r: &Runtime{}, w: w, group: &eventsGroup{}, sandboxed: true, ready: true}
	}
	killed := cgroupv2.MemoryEvents{OOM: 1, OOMKill: 3, OOMGroupKill: 1}

	// OOM before our stop decision is the root cause.
	lc := newLC()
	lc.stopReason, lc.stopEvents = ReasonTimeout, &killed
	lc.stopHadDeathEvidence = true
	if o := lc.classify(nil, -1, &killed); o.reason != ReasonOOMKilled || o.detail != "oom_scope=workload" {
		t.Fatalf("oom before stop: %+v", o)
	}

	// OOM only after we decided to stop keeps the stop reason.
	lc = newLC()
	lc.stopReason, lc.stopEvents = ReasonTimeout, &cgroupv2.MemoryEvents{}
	if o := lc.classify(nil, -1, &killed); o.reason != ReasonTimeout || !strings.Contains(o.detail, "oom_during_stop") {
		t.Fatalf("oom during stop: %+v", o)
	}

	// Unexpected end with OOM evidence: not launcher_lost.
	lc = newLC()
	if o := lc.classify(nil, -1, &killed); o.reason != ReasonOOMKilled {
		t.Fatalf("unexpected end with oom: %+v", o)
	}
	external := cgroupv2.MemoryEvents{OOMKill: 2, OOMGroupKill: 1}
	if o := newLC().classify(nil, -1, &external); o.detail != "oom_scope=unknown" {
		t.Fatalf("unavailable ancestor snapshot: %+v", o)
	}

	// Without evidence a vanished launcher is launcher_lost.
	if o := newLC().classify(nil, -1, &cgroupv2.MemoryEvents{}); o.reason != ReasonLauncherLost {
		t.Fatalf("no evidence: %+v", o)
	}

	// Hitting the limit without a kill is not OOM evidence.
	limitOnly := cgroupv2.MemoryEvents{OOM: 5, Max: 9}
	if o := newLC().classify(nil, -1, &limitOnly); o.reason != ReasonLauncherLost {
		t.Fatalf("limit-only counters: %+v", o)
	}

	// Counters from before the workload (baseline) are not evidence.
	lc = newLC()
	lc.group = &eventsGroup{baseline: killed}
	if o := lc.classify(nil, -1, &killed); o.reason != ReasonLauncherLost {
		t.Fatalf("historical oom misattributed: %+v", o)
	}

	// Completion processed before any stop decision is a normal finish.
	lc = newLC()
	lc.completed = true
	if o := lc.classify(nil, 0, &cgroupv2.MemoryEvents{}); o.state != workload.StateFinished {
		t.Fatalf("completed: %+v", o)
	}
}

func TestRejectionGoesStraightToFailed(t *testing.T) {
	rt, backend, events, _ := rejectionRuntime(passingHost())
	spec := testSpec(workload.Spec{Command: "/bin/true"})
	spec.Timeout = 0
	w, _ := workload.New("reject-states", spec)
	_, err := rt.Run(context.Background(), w)
	var rejected *RejectedError
	if !errors.As(err, &rejected) || w.State() != workload.StateFailed || w.Reason() != ReasonRejectedBaseline || backend.created {
		t.Fatalf("state=%s reason=%s err=%v", w.State(), w.Reason(), err)
	}
	if hasEvent(*events, audit.EventCleanupStarted, "") || hasEvent(*events, audit.EventWorkloadPreparing, "") {
		t.Fatalf("rejection must not enter PREPARING or CLEANING: %+v", *events)
	}
}

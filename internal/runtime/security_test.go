package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestMapSecurity(t *testing.T) {
	sandbox := &SandboxConfig{Launcher: "/trusted/launcher"}
	for _, tc := range []struct {
		name      string
		isolation workload.Isolation
		sandbox   *SandboxConfig
		detail    string
	}{
		{"sandbox default", "", sandbox, ""},
		{"restricted", workload.IsolationRestricted, sandbox, ""},
		{"legacy direct", "", nil, ""},
		{"restricted cannot run directly", workload.IsolationRestricted, nil, "sandbox_unavailable"},
		{"unknown sandbox intent", "unknown", sandbox, "isolation"},
		{"unknown direct intent", "unknown", nil, "isolation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &Runtime{sandbox: tc.sandbox}
			got, err := rt.mapSecurity(workload.SecuritySpec{Isolation: tc.isolation})
			if tc.detail != "" {
				var rejected *RejectedError
				if got != nil || !errors.As(err, &rejected) || rejected.Reason != ReasonRejectedSecurity || rejected.Detail != tc.detail {
					t.Fatalf("mapping=%v err=%v", got, err)
				}
			} else if err != nil || got != tc.sandbox {
				t.Fatalf("trusted backend changed: got=%v err=%v", got, err)
			}
		})
	}
}

func TestCheckSandboxSpecsValidatesAllRulesWithoutAdmission(t *testing.T) {
	rt, backend, _ := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		t.Fatal("unexpected execution")
		return runner.Result{}, nil
	})
	host := passingHost()
	host.availability.MemoryBytes.Value = 0
	rt.guard = testGuardWith(host)
	rt.sandbox = &SandboxConfig{
		Launcher: "/trusted/launcher", RootfsBase: "/tmp", StartupTimeout: time.Second,
		Files: []linux.File{{Source: "/trusted/tool", Target: "/bin/tool"}},
	}
	rt.openBootstrap = func() (*os.File, error) {
		t.Fatal("preflight opened the Bootstrap")
		return nil, os.ErrNotExist
	}
	spec := testSpec(workload.Spec{
		Command: "/bin/tool", Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted},
	})
	rt.guard.baseline = Baseline{MaxTimeout: spec.Timeout, MaxMemoryBytes: spec.Resources.MemoryBytes,
		MaxTasks: spec.Resources.MaxTasks, MaxCPUMilliCores: spec.Resources.CPUMilliCores}
	if err := rt.CheckSandboxSpecs([]workload.Spec{spec}); err != nil {
		t.Fatalf("valid rule at the configured limits: %v", err)
	}
	for detail, change := range map[string]func(*workload.Spec){
		"timeout": func(s *workload.Spec) { s.Timeout++ },
		"memory":  func(s *workload.Spec) { s.Resources.MemoryBytes++ },
		"tasks":   func(s *workload.Spec) { s.Resources.MaxTasks++ },
		"cpu":     func(s *workload.Spec) { s.Resources.CPUMilliCores++ },
	} {
		over := spec
		change(&over)
		err := rt.CheckSandboxSpecs([]workload.Spec{spec, over})
		var rejected *RejectedError
		if !errors.As(err, &rejected) || rejected.Reason != ReasonRejectedBaseline || rejected.Detail != detail {
			t.Fatalf("expected %s rejection of second rule, got %v", detail, err)
		}
	}
	unsupported := spec
	unsupported.Command = "/bin/unmapped"
	if err := rt.CheckSandboxSpecs([]workload.Spec{unsupported}); err == nil {
		t.Fatal("accepted a command outside the trusted file mappings")
	}
	legacy := spec
	legacy.Security.Isolation = ""
	if err := rt.CheckSandboxSpecs([]workload.Spec{legacy}); err == nil {
		t.Fatal("accepted missing isolation requirement")
	}
	if host.availCalls != 0 || backend.created {
		t.Fatal("preflight probed availability or allocated resources")
	}

	// Execution still has to check current availability, even after a
	// successful static check of the exact same spec.
	w, err := workload.New("preflight", spec)
	if err != nil {
		t.Fatal(err)
	}
	result, err := rt.Run(context.Background(), w)
	if err == nil || result.Reason != ReasonRejectedAdmission || host.availCalls != 1 || backend.created {
		t.Fatalf("result=%+v err=%v probes=%d created=%v", result, err, host.availCalls, backend.created)
	}
}

func TestCheckSandboxSpecsReservesLaunchMetadata(t *testing.T) {
	host := passingHost()
	rt := &Runtime{guard: testGuardWith(host), sandbox: &SandboxConfig{
		RootfsBase: "/tmp/root&fs", StartupTimeout: time.Second,
		Files: []linux.File{{Source: "/trusted/tool", Target: "/bin/tool"}},
	}}
	spec := testSpec(workload.Spec{
		Command: "/bin/tool", Args: []string{""},
		Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted},
	})
	lifecycle, err := rt.lifecycleFor(spec)
	if err != nil {
		t.Fatal(err)
	}
	// Use the longest temporary directory name and account for JSON escaping
	// in both the configured base and the command, within the 16 KiB request cap.
	id := "tool-" + strings.Repeat("A", 26)
	cfg := rt.sandbox.launchConfig(id, spec, lifecycle, "/tmp/root&fs/agentguard-rootfs-4294967295")
	frame, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := linux.MaxConfigSize - len(frame)
	spec.Args[0] = strings.Repeat("&", n/6) + strings.Repeat("x", n%6)
	cfg.Argv[1] = spec.Args[0]
	if frame, err := json.Marshal(cfg); err != nil || len(frame) != linux.MaxConfigSize {
		t.Fatalf("expected a full launch frame, got %d bytes: %v", len(frame), err)
	}
	if err := rt.CheckSandboxSpecsForID([]workload.Spec{spec}, id); err != nil {
		t.Fatalf("frame at the limit: %v", err)
	}
	if err := rt.CheckSandboxSpecs([]workload.Spec{spec}); err == nil {
		t.Fatal("preflight without an ID left no room for a longer ID")
	}
	spec.Args[0] += "x"
	if err := rt.CheckSandboxSpecsForID([]workload.Spec{spec}, id); err == nil {
		t.Fatal("preflight accepted a frame one byte over the limit")
	}
	if host.availCalls != 0 {
		t.Fatal("preflight probed host availability")
	}
}

func TestRestrictedIntentRejectedBeforePreparation(t *testing.T) {
	w, err := workload.New("restricted-no-sandbox", testSpec(workload.Spec{
		Command: "/bin/sh", Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted},
	}))
	if err != nil {
		t.Fatal(err)
	}
	executed, opened := false, false
	rt, backend, group := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		executed = true
		return runner.Result{}, nil
	})
	rt.openBootstrap = func() (*os.File, error) {
		opened = true
		return nil, os.ErrNotExist
	}
	host := passingHost()
	rt.guard = testGuardWith(host)
	var events []audit.Event
	rt.audit = audit.SinkFunc(func(e audit.Event) { events = append(events, e) })
	result, err := rt.Run(context.Background(), w)
	var rejected *RejectedError
	if !errors.As(err, &rejected) || rejected.Reason != ReasonRejectedSecurity || rejected.Detail != "sandbox_unavailable" ||
		result.Reason != ReasonRejectedSecurity || result.Detail != "sandbox_unavailable" || result.ExitCode != -1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if w.State() != workload.StateFailed || w.Reason() != ReasonRejectedSecurity || !w.StartedAt().IsZero() || w.FinishedAt().IsZero() {
		t.Fatalf("state=%s reason=%s started=%v finished=%v", w.State(), w.Reason(), w.StartedAt(), w.FinishedAt())
	}
	if executed || opened || backend.created || group.killCalled || group.waitEmptyCalled || group.removeCalled || host.availCalls != 0 {
		t.Fatal("unrealizable security intent reached admission, preparation or execution")
	}
	want := []audit.EventType{audit.EventWorkloadValidating, audit.EventWorkloadRejected, audit.EventWorkloadFailed}
	if !reflect.DeepEqual(eventTypes(events), want) {
		t.Fatalf("unexpected lifecycle: %v", eventTypes(events))
	}
	for _, e := range events[1:] {
		if e.Reason != result.Reason || e.Detail != result.Detail {
			t.Fatalf("rejection audit lost security reason: %+v", e)
		}
	}
}

func TestRestrictedIntentNeverFallsBackAfterPreparationFailure(t *testing.T) {
	files, err := linux.ShellFiles()
	if err != nil {
		t.Skip(err)
	}
	w, err := workload.New("restricted-missing-bootstrap", testSpec(workload.Spec{
		Command: "/bin/sh", Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted},
	}))
	if err != nil {
		t.Fatal(err)
	}
	executed := false
	rt, backend, group := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		executed = true
		return runner.Result{}, nil
	})
	root := t.TempDir()
	rt.sandbox = &SandboxConfig{Launcher: "/trusted/launcher", RootfsBase: root, StartupTimeout: time.Second, Files: files}
	rt.openBootstrap = func() (*os.File, error) { return nil, os.ErrNotExist }
	result, err := rt.Run(context.Background(), w)
	if !errors.Is(err, os.ErrNotExist) || result.Reason != ReasonPrepareFailed || executed ||
		w.State() != workload.StateFailed || !w.StartedAt().IsZero() {
		t.Fatalf("result=%+v state=%s executed=%t err=%v", result, w.State(), executed, err)
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil || len(entries) != 0 || !backend.created || !group.waitEmptyCalled || !group.removeCalled {
		t.Fatalf("preparation was not cleaned: entries=%v err=%v backend=%+v group=%+v", entries, readErr, backend, group)
	}
}

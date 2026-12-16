package runtime

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestStopBeforeRunnerStarts(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		cause        error
		sandbox      bool
	}{
		{"direct timeout", ReasonTimeout, context.DeadlineExceeded, false},
		{"direct canceled", ReasonCanceled, context.Canceled, false},
		{"sandbox timeout", ReasonTimeout, context.DeadlineExceeded, true},
		{"sandbox canceled", ReasonCanceled, context.Canceled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				// Interrupt after the last preparation check, before Runner's
				// first context check. The task clock advances without sleeping.
				rt, _, group := newTestRuntime(func(ctx context.Context, req runner.Request) (runner.Result, error) {
					if tc.cause == context.Canceled {
						cancel()
					}
					<-ctx.Done()
					return runner.Run(ctx, req)
				})
				if tc.sandbox {
					files, err := linux.ShellFiles()
					if err != nil {
						t.Skip(err)
					}
					rt.sandbox = &SandboxConfig{Launcher: "/trusted/launcher", RootfsBase: t.TempDir(), StartupTimeout: time.Second, Files: files}
				}
				var events []audit.Event
				rt.audit = audit.SinkFunc(func(e audit.Event) { events = append(events, e) })
				w, _ := workload.New("before-start", testSpec(workload.Spec{Command: "/bin/sh"}))
				result, err := rt.Run(ctx, w)
				if !errors.Is(err, tc.cause) || w.State() != workload.StateFailed || w.Reason() != tc.reason ||
					result.Reason != tc.reason || result.ExitCode != -1 || result.GuestExited ||
					result.TimedOut != (tc.reason == ReasonTimeout) || result.Canceled != (tc.reason == ReasonCanceled) {
					t.Fatalf("state=%s reason=%s result=%+v err=%v", w.State(), w.Reason(), result, err)
				}
				if !group.removeCalled || hasEvent(events, audit.EventWorkloadStarting, "") ||
					hasEvent(events, audit.EventWorkloadStopping, "") || !hasEvent(events, audit.EventCleanupStarted, "") ||
					!hasEvent(events, audit.EventWorkloadFailed, tc.reason) {
					t.Fatalf("removed=%t events=%+v", group.removeCalled, events)
				}
				if tc.sandbox {
					if files, err := os.ReadDir(rt.sandbox.RootfsBase); err != nil || len(files) != 0 {
						t.Fatalf("rootfs cleanup: files=%v err=%v", files, err)
					}
				}
			})
		})
	}
}

func TestSandboxGuestExitDuringTermination(t *testing.T) {
	guest := linux.Message{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(3)}
	exit := linux.Message{Version: linux.Version, Type: linux.MessageExit, ExitCode: exitCode(3)}
	forced := exit
	forced.DescendantsKilled = true
	for _, tc := range []struct {
		name       string
		why        runner.TerminationReason
		messages   []linux.Message
		wantKilled bool
	}{
		{"timeout", runner.TerminationTimeout, []linux.Message{guest}, true},
		{"canceled", runner.TerminationCanceled, []linux.Message{guest}, true},
		{"no descendants", runner.TerminationTimeout, []linux.Message{exit}, false},
		{"descendants drained", runner.TerminationTimeout, []linux.Message{guest, exit}, false},
		{"PID1 killed descendants", runner.TerminationTimeout, []linux.Message{guest, forced}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, events := sandboxDrainRuntime(t, nil, func(req runner.Request, _ *workload.Workload) runner.Result {
				if err := req.Hooks.OnTerminating(tc.why); err != nil {
					t.Error(err)
				}
				return runner.Result{ExitCode: -1, TimedOut: tc.why == runner.TerminationTimeout, Canceled: tc.why == runner.TerminationCanceled}
			})
			// Keep a launcher-side writer for status frames sent in response to
			// TERM. OnStarted closes the Runtime's copies of the descriptors.
			var status *os.File
			execute := rt.execute
			rt.execute = func(ctx context.Context, req runner.Request) (runner.Result, error) {
				fd, err := syscall.Dup(int(req.ExtraFiles[1].Fd()))
				if err != nil {
					return runner.Result{}, err
				}
				status = os.NewFile(uintptr(fd), "launcher-status")
				defer status.Close()
				return execute(ctx, req)
			}
			rt.signal = func(_ int, sig syscall.Signal) error {
				if sig != syscall.SIGTERM {
					t.Errorf("unexpected signal %s", sig)
				}
				for _, m := range tc.messages {
					if err := linux.WriteMessage(status, m); err != nil {
						t.Error(err)
						return err
					}
				}
				return nil
			}
			// The launcher keeps the cgroup populated even if PID1 sent EXIT.
			group := &drainGroup{}
			group.waitEmpty = func(context.Context) error {
				if group.killCalled {
					return nil
				}
				return context.DeadlineExceeded
			}
			rt.cgroups = faultBackend{group}
			w, _ := workload.New("guest-during-stop", testSpec(workload.Spec{Command: "/bin/sh"}))
			setCurrent(w)
			result, err := rt.Run(t.Context(), w)
			if err != nil || !group.killCalled || w.State() != workload.StateFailed || result.Reason != string(tc.why) ||
				!result.GuestExited || result.ExitCode != 3 || result.DescendantsKilled != tc.wantKilled {
				t.Fatalf("killed=%t state=%s result=%+v err=%v", group.killCalled, w.State(), result, err)
			}
			if !hasEvent(*events, audit.EventWorkloadStopping, string(tc.why)) ||
				hasEvent(*events, audit.EventDescendantsKilled, "") != tc.wantKilled {
				t.Fatalf("events=%+v", *events)
			}
		})
	}
}

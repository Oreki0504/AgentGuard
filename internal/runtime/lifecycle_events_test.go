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
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestSupervisorFailureStopsLiveLauncher(t *testing.T) {
	for _, tc := range []struct {
		name, reason, detail string
		messages             []linux.Message
	}{
		{name: "eof", reason: ReasonLauncherLost},
		{name: "unexpected ready", reason: ReasonProtocolError, detail: "unexpected status", messages: []linux.Message{
			{Version: linux.Version, Type: linux.MessageReady},
		}},
		{name: "duplicate guest exit", reason: ReasonProtocolError, detail: "duplicate GUEST_EXITED", messages: []linux.Message{
			{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(0)},
			{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(0)},
		}},
		{name: "inconsistent exit", reason: ReasonProtocolError, detail: "EXIT disagrees", messages: []linux.Message{
			{Version: linux.Version, Type: linux.MessageGuestExited, ExitCode: exitCode(0)},
			{Version: linux.Version, Type: linux.MessageExit, ExitCode: exitCode(1)},
		}},
		{name: "supervisor error", reason: ReasonSupervisorError, messages: []linux.Message{
			{Version: linux.Version, Type: linux.MessageError, Stage: "init", Reason: "child reaping failed"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []audit.Event
			terminated := false
			rt, _, group := newTestRuntime(func(ctx context.Context, req runner.Request) (runner.Result, error) {
				fd, err := syscall.Dup(int(req.ExtraFiles[1].Fd()))
				if err != nil {
					return runner.Result{}, err
				}
				status := os.NewFile(uintptr(fd), "live-launcher-status")
				defer status.Close()
				if err := linux.WriteMessage(status, linux.Message{Version: linux.Version, Type: linux.MessageReady}); err != nil {
					return runner.Result{}, err
				}
				if err := req.Hooks.OnStarted(123); err != nil {
					return runner.Result{}, err
				}
				if err := req.Startup.Wait(ctx); err != nil {
					return runner.Result{}, err
				}
				if err := req.Hooks.OnReady(123); err != nil {
					return runner.Result{}, err
				}
				for _, message := range tc.messages {
					if err := linux.WriteMessage(status, message); err != nil {
						return runner.Result{}, err
					}
				}
				if tc.name == "eof" {
					status.Close()
				}
				select {
				case <-ctx.Done():
					terminated = true
					return runner.Result{ExitCode: -1, Canceled: true}, req.Hooks.OnTerminating(runner.TerminationCanceled)
				case <-time.After(time.Second):
					return runner.Result{}, errors.New("supervisor failure did not stop live launcher")
				}
			})
			files, err := linux.ShellFiles()
			if err != nil {
				t.Fatal(err)
			}
			rt.sandbox = &SandboxConfig{Launcher: "/trusted/launcher", RootfsBase: t.TempDir(), StartupTimeout: time.Second, Files: files}
			rt.audit = audit.SinkFunc(func(e audit.Event) { events = append(events, e) })
			w, err := workload.New("supervisor-"+tc.name, testSpec(workload.Spec{Command: "/bin/sh"}))
			if err != nil {
				t.Fatal(err)
			}
			result, err := rt.Run(context.Background(), w)
			if !terminated || err == nil || w.State() != workload.StateFailed || result.Reason != tc.reason || result.Canceled || result.TimedOut {
				t.Fatalf("terminated=%v state=%s result=%+v err=%v", terminated, w.State(), result, err)
			}
			if tc.detail != "" && !strings.Contains(result.Detail, tc.detail) && !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("specific failure lost: result=%+v err=%v", result, err)
			}
			if !hasEvent(events, audit.EventWorkloadStopping, tc.reason) || !group.waitEmptyCalled || !group.removeCalled {
				t.Fatalf("failure did not stop and clean: events=%+v", events)
			}
		})
	}
}

func TestCanceledPreparationDoesNotAllocateOrExecute(t *testing.T) {
	rt, backend, _ := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		t.Error("canceled task executed")
		return runner.Result{}, nil
	})
	w, _ := workload.New("canceled-preparing", testSpec(workload.Spec{Command: "/bin/true"}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := rt.Run(ctx, w)
	if !errors.Is(err, context.Canceled) || backend.created || result.Reason != ReasonCanceled || !result.Canceled || w.State() != workload.StateFailed {
		t.Fatalf("created=%v state=%s result=%+v err=%v", backend.created, w.State(), result, err)
	}
}

func TestExpiredCreatedTaskDoesNotAllocateOrExecute(t *testing.T) {
	rt, backend, _ := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		t.Error("expired task executed")
		return runner.Result{}, nil
	})
	spec := testSpec(workload.Spec{Command: "/bin/true"})
	spec.Timeout = time.Nanosecond
	w, _ := workload.New("expired-created", spec)
	result, err := rt.Run(context.Background(), w)
	if !errors.Is(err, context.DeadlineExceeded) || backend.created || result.Reason != ReasonTimeout || !result.TimedOut || w.State() != workload.StateFailed {
		t.Fatalf("created=%v state=%s result=%+v err=%v", backend.created, w.State(), result, err)
	}
}

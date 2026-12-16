package runtime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestCleanupFailurePreservesStopReason(t *testing.T) {
	for _, reason := range []runner.TerminationReason{runner.TerminationTimeout, runner.TerminationCanceled} {
		t.Run(string(reason), func(t *testing.T) {
			g := &cleanupFaultGroup{removeErr: errors.New("cannot remove cgroup")}
			rt := &Runtime{guard: testGuard(), cgroups: faultBackend{g}, cleanupTimeout: time.Second,
				execute: func(_ context.Context, req runner.Request) (runner.Result, error) {
					if err := req.Hooks.OnStarted(1); err != nil {
						return runner.Result{}, err
					}
					if err := req.Hooks.OnTerminating(reason); err != nil {
						return runner.Result{}, err
					}
					return runner.Result{ExitCode: -1}, nil
				}}
			w, _ := workload.New("cleanup-root-cause", testSpec(workload.Spec{Command: "/bin/true"}))
			result, err := rt.Run(context.Background(), w)
			if err == nil || result.Reason != string(reason) || w.Reason() != string(reason) ||
				!result.CleanupFailed || !result.ResourcesRetained || !strings.Contains(result.Detail, "cleanup_failed=true") {
				t.Fatalf("result=%+v reason=%s err=%v", result, w.Reason(), err)
			}
		})
	}
}

func TestPreparationCleanupPreservesCancellation(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, errors.New("prepare failure")} {
		w, _ := workload.New("prepare-cleanup", testSpec(workload.Spec{Command: "/bin/true"}))
		w.Transition(workload.StateValidating)
		w.Transition(workload.StatePreparing)
		rt := &Runtime{cleanupTimeout: time.Second}
		g := &cleanupFaultGroup{waitErr: errors.New("still populated")}
		result, err := rt.abortPreparing(w, g, nil, cause)
		want := ReasonPrepareFailed
		if cause == context.Canceled {
			want = ReasonCanceled
		}
		if cause == context.DeadlineExceeded {
			want = ReasonTimeout
		}
		if err == nil || result.Reason != want || !result.CleanupFailed || !result.ResourcesRetained {
			t.Fatalf("result=%+v want=%s err=%v", result, want, err)
		}
	}
}

func TestKillFailureDoesNotClaimResourcesRetainedAfterCleanup(t *testing.T) {
	g := &cleanupFaultGroup{killErr: errors.New("kill unavailable")}
	rt := &Runtime{cleanupTimeout: time.Second}
	err := rt.cleanupGroup(g, true, nil)
	if err == nil || retainedResources(err) || !g.removeCalled {
		t.Fatalf("err=%v retained=%v removed=%v", err, retainedResources(err), g.removeCalled)
	}
}

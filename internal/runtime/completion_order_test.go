package runtime

import (
	"testing"

	"github.com/Oreki0504/AgentGuard/internal/cgroupv2"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestCompletionBeforeStopKeepsFinishedOutcome(t *testing.T) {
	for _, why := range []runner.TerminationReason{runner.TerminationTimeout, runner.TerminationCanceled} {
		t.Run(string(why), func(t *testing.T) {
			group := &eventsGroup{}
			lc := &lifecycle{group: group, sandboxed: true, ready: true}
			lc.exited(3, false)
			if lc.beginTermination(why) {
				t.Fatal("stop requested after completion")
			}
			// Runner may kill its direct child after a late ctx.Done even
			// though Runtime had already accepted the complete EXIT result.
			out := lc.classify(nil, -1, &cgroupv2.MemoryEvents{})
			if out.state != workload.StateFinished || out.reason != "" || out.err != nil || group.killCalled {
				t.Fatalf("outcome=%+v killed=%v", out, group.killCalled)
			}
		})
	}
}

func TestAbnormalLauncherAfterExitStillFailsWithoutLateStop(t *testing.T) {
	lc := &lifecycle{group: &eventsGroup{}, sandboxed: true, ready: true}
	lc.exited(0, false)
	out := lc.classify(nil, -1, &cgroupv2.MemoryEvents{})
	if out.state != workload.StateFailed || out.reason != ReasonProtocolError || out.err == nil {
		t.Fatalf("outcome=%+v", out)
	}
}

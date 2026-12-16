package runtime

import (
	"testing"

	"github.com/Oreki0504/AgentGuard/internal/cgroupv2"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

type ancestorEventsGroup struct {
	eventsGroup
	before, current map[string]cgroupv2.MemoryEvents
}

func (g *ancestorEventsGroup) AncestorMemoryBaseline() map[string]cgroupv2.MemoryEvents {
	return g.before
}
func (g *ancestorEventsGroup) AncestorMemoryEvents() (map[string]cgroupv2.MemoryEvents, error) {
	return g.current, nil
}

func TestOOMScopeRequiresCompleteAncestorEvidence(t *testing.T) {
	baseline := map[string]cgroupv2.MemoryEvents{"parent": {OOM: 2}, "root": {}}
	cases := []struct {
		name    string
		current map[string]cgroupv2.MemoryEvents
		want    string
	}{
		{"ancestor", map[string]cgroupv2.MemoryEvents{"parent": {OOM: 3}, "root": {}}, "oom_scope=ancestor"},
		{"system", map[string]cgroupv2.MemoryEvents{"parent": {OOM: 2}, "root": {}}, "oom_scope=system"},
		{"unavailable", nil, "oom_scope=unknown"},
		{"missing level", map[string]cgroupv2.MemoryEvents{"parent": {OOM: 2}}, "oom_scope=unknown"},
		{"replaced level", map[string]cgroupv2.MemoryEvents{"other": {OOM: 2}, "root": {}}, "oom_scope=unknown"},
		{"counter reset", map[string]cgroupv2.MemoryEvents{"parent": {OOM: 1}, "root": {}}, "oom_scope=unknown"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			lc := &lifecycle{group: &ancestorEventsGroup{before: baseline}}
			got := lc.oomScope(cgroupv2.MemoryEvents{}, cgroupv2.MemoryEvents{OOMKill: 1}, tt.current)
			if got != tt.want {
				t.Fatalf("scope=%s, want %s", got, tt.want)
			}
		})
	}
}

func TestUnrelatedOOMDoesNotReplaceStopDecision(t *testing.T) {
	killed := cgroupv2.MemoryEvents{OOM: 1, OOMKill: 1}
	for _, reason := range []string{ReasonTimeout, ReasonCanceled, ReasonProtocolError} {
		lc := &lifecycle{group: &eventsGroup{}, stopReason: reason, stopEvents: &killed}
		out := lc.classify(nil, -1, &killed)
		if out.reason != reason || out.detail != "oom_before_stop=true" {
			t.Fatalf("reason=%s outcome=%+v", reason, out)
		}
	}
	lc := &lifecycle{group: &eventsGroup{}, protocolErr: true, ready: true}
	if out := lc.classify(nil, -1, &killed); out.reason != ReasonProtocolError {
		t.Fatalf("unrelated OOM replaced protocol violation: %+v", out)
	}
}

func TestOOMKilledGuestIsNotSuccessfulCompletion(t *testing.T) {
	lc := &lifecycle{group: &eventsGroup{}, sandboxed: true, ready: true,
		guestExited: true, exitCode: 137, completed: true}
	killed := cgroupv2.MemoryEvents{OOM: 1, OOMKill: 1}
	out := lc.classify(nil, 0, &killed)
	if out.reason != ReasonOOMKilled || out.state != workload.StateFailed {
		t.Fatalf("outcome=%+v", out)
	}
	// SIGKILL convention alone is not enough without a kernel kill counter.
	if out := lc.classify(nil, 0, &cgroupv2.MemoryEvents{}); out.state != workload.StateFinished {
		t.Fatalf("exit status alone misclassified as OOM: %+v", out)
	}
}

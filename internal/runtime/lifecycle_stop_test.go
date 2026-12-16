package runtime

import (
	"context"
	"errors"
	"testing"
	"time"
)

type stopGroup struct {
	fakeCgroupGroup
	exitsOnTERM bool
	killErr     error
	waits       int
	kills       int
}

func (g *stopGroup) WaitEmpty(ctx context.Context) error {
	g.waits++
	if g.exitsOnTERM {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (g *stopGroup) Kill() error {
	g.kills++
	return g.killErr
}

func TestStopProcessesRecordsOnlySuccessfulForcedDescendantTermination(t *testing.T) {
	killErr := errors.New("cgroup.kill denied")
	for _, tc := range []struct {
		name          string
		exitsOnTERM   bool
		guestExited   bool
		killErr       error
		wantKilled    bool
		wantKillCalls int
	}{
		{"graceful descendants", true, true, nil, false, 0},
		{"forced descendants", false, true, nil, true, 1},
		{"failed force", false, true, killErr, false, 1},
		{"main still alive", false, false, nil, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group := &stopGroup{exitsOnTERM: tc.exitsOnTERM, killErr: tc.killErr}
			lc := &lifecycle{group: group, grace: 10 * time.Millisecond, guestExited: tc.guestExited}
			terms := 0
			for i := 0; i < 2; i++ {
				err := lc.stopProcesses(func() { terms++ })
				if !errors.Is(err, tc.killErr) {
					t.Fatalf("stop error = %v, want %v", err, tc.killErr)
				}
			}
			if terms != 1 || group.waits != 1 || group.kills != tc.wantKillCalls {
				t.Fatalf("repeated stop restarted termination: terms=%d waits=%d kills=%d", terms, group.waits, group.kills)
			}
			if lc.descendantsKilled() != tc.wantKilled || lc.emptied != (tc.killErr == nil) {
				t.Fatalf("descendantsKilled=%t emptied=%t", lc.descendantsKilled(), lc.emptied)
			}
		})
	}
}

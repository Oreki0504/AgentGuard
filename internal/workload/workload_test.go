package workload

import "testing"

func TestNew(t *testing.T) {
	spec := Spec{
		Command: "echo",
		Args:    []string{"hello"},
	}

	w, err := New("test-workload", spec)

	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	if w.ID() != "test-workload" {
		t.Fatalf(
			"unexpected ID: got %q, want %q",
			w.ID(),
			"test-workload",
		)
	}

	if w.State() != StateCreated || w.Kind() != KindTask {
		t.Fatalf(
			"unexpected initial state: got %q (%s), want %q (task)",
			w.State(),
			w.Kind(),
			StateCreated,
		)
	}

	if w.CreatedAt().IsZero() {
		t.Fatal("expected CreatedAt to be set")
	}

	if !w.StartedAt().IsZero() {
		t.Fatal("expected StartedAt to be zero before running")
	}

	if !w.FinishedAt().IsZero() {
		t.Fatal("expected FinishedAt to be zero before completion")
	}
}
func TestTransition(t *testing.T) {
	valid := [][2]State{
		{StateCreated, StateValidating},
		{StateValidating, StatePreparing},
		{StateValidating, StateFailed},
		{StatePreparing, StateStarting},
		{StatePreparing, StateCleaning},
		{StateStarting, StateRunning},
		{StateStarting, StateStopping},
		{StateRunning, StateDraining},
		{StateRunning, StateStopping},
		{StateRunning, StateCleaning},
		{StateDraining, StateCleaning},
		{StateDraining, StateStopping},
		{StateStopping, StateCleaning},
		{StateCleaning, StateFinished},
		{StateCleaning, StateFailed},
	}
	invalid := [][2]State{
		{StateCreated, StatePreparing},
		{StateCreated, StateRunning},
		{StatePreparing, StateFailed}, // must clean partial resources first
		{StatePreparing, StateRunning},
		{StateStarting, StateCleaning}, // a started process must pass through STOPPING
		{StateRunning, StateFinished},
		{StateDraining, StateRunning},
		{StateStopping, StateRunning}, // termination is irreversible
		{StateStopping, StateDraining},
		{StateFinished, StateRunning},
		{StateFailed, StateRunning},
		{StateRunning, StateActive}, // Service states are reserved
		{StateCleaning, StateStopped},
		{StateCleaning, StateExpired},
	}
	check := func(from, to State, wantErr bool) {
		t.Helper()
		w := &Workload{id: "test-workload", kind: KindTask, state: from}
		err := w.Transition(to)
		if wantErr {
			if err == nil {
				t.Fatalf("expected transition %s -> %s to fail", from, to)
			}
			if w.State() != from {
				t.Fatalf("state changed after invalid transition: got %q, want %q", w.State(), from)
			}
			return
		}
		if err != nil || w.State() != to {
			t.Fatalf("transition %s -> %s: state=%s err=%v", from, to, w.State(), err)
		}
	}
	for _, pair := range valid {
		check(pair[0], pair[1], false)
	}
	for _, pair := range invalid {
		check(pair[0], pair[1], true)
	}
	service := &Workload{id: "svc", kind: KindService, state: StateCreated}
	if err := service.Transition(StateValidating); err == nil {
		t.Fatal("service workloads are not implemented and must not transition")
	}
}

func TestTerminalReason(t *testing.T) {
	w := &Workload{id: "w", kind: KindTask, state: StateCleaning}
	if err := w.TransitionWithReason(StateFailed, "drain_timeout"); err != nil {
		t.Fatal(err)
	}
	if w.Reason() != "drain_timeout" || w.FinishedAt().IsZero() {
		t.Fatalf("reason=%q finished=%v", w.Reason(), w.FinishedAt())
	}
}

func TestZeroValueCannotTransition(t *testing.T) {
	var w Workload

	err := w.Transition(StateRunning)

	if err == nil {
		t.Fatal("expected zero-value workload transition to fail")
	}

	if w.State() != State("") {
		t.Fatalf(
			"zero-value workload state changed: got %q",
			w.State(),
		)
	}
}

func TestNewRejectsEmptyID(t *testing.T) {
	w, err := New("", Spec{
		Command: "echo",
	})

	if err == nil {
		t.Fatal("expected empty workload ID to return an error")
	}

	if w != nil {
		t.Fatal("expected nil workload for invalid ID")
	}
}

func TestTransitionUpdatesTimestamps(t *testing.T) {
	w, err := New("test-workload", Spec{
		Command: "echo",
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	for _, next := range []State{StateValidating, StatePreparing, StateStarting, StateRunning} {
		if err := w.Transition(next); err != nil {
			t.Fatalf("transition to %s failed: %v", next, err)
		}
	}

	if w.StartedAt().IsZero() {
		t.Fatal("expected StartedAt to be set")
	}

	if !w.FinishedAt().IsZero() {
		t.Fatal("expected FinishedAt to remain zero while running")
	}

	err = w.Transition(StateCleaning)
	if err != nil {
		t.Fatalf("transition to cleaning failed: %v", err)
	}

	err = w.Transition(StateFinished)
	if err != nil {
		t.Fatalf("transition to finished failed: %v", err)
	}

	if w.FinishedAt().IsZero() {
		t.Fatal("expected FinishedAt to be set")
	}

	if w.FinishedAt().Before(w.StartedAt()) {
		t.Fatal("FinishedAt must not be before StartedAt")
	}
}

func TestNewRejectsInvalidSpec(t *testing.T) {
	w, err := New("test-workload", Spec{})

	if err == nil {
		t.Fatal("expected invalid spec to return an error")
	}

	if w != nil {
		t.Fatal("expected nil workload for invalid spec")
	}
}
func TestNewCopiesSpec(t *testing.T) {
	spec := Spec{
		Command: "echo",
		Args:    []string{"original"},
		Env:     []string{"KEY=value"},
	}

	w, err := New("test-workload", spec)
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	spec.Args[0] = "changed"
	spec.Env[0] = "KEY=changed"

	got := w.Spec()

	if len(got.Args) != 1 {
		t.Fatalf(
			"unexpected args length: got %d, want 1",
			len(got.Args),
		)
	}

	if len(got.Env) != 1 {
		t.Fatalf(
			"unexpected env length: got %d, want 1",
			len(got.Env),
		)
	}

	if got.Args[0] != "original" {
		t.Fatalf(
			"unexpected arg: got %q, want %q",
			got.Args[0],
			"original",
		)
	}

	if got.Env[0] != "KEY=value" {
		t.Fatalf(
			"unexpected env: got %q, want %q",
			got.Env[0],
			"KEY=value",
		)
	}
}

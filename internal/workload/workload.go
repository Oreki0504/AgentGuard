package workload

import (
	"fmt"
	"sync"
	"time"
)

type State string

// Shared lifecycle states. See the Workload lifecycle design for the full
// transition table and exceptional paths.
const (
	StateCreated    State = "created"
	StateValidating State = "validating"
	StatePreparing  State = "preparing"
	StateStarting   State = "starting"
	StateStopping   State = "stopping"
	StateCleaning   State = "cleaning"
	StateFailed     State = "failed"

	// Task states.
	StateRunning  State = "running"
	StateDraining State = "draining"
	StateFinished State = "finished"

	// Service states. Reserved; Service workloads are not implemented yet.
	StateActive  State = "active"
	StateStopped State = "stopped"
	StateExpired State = "expired"
)

// Kind is immutable for the lifetime of a Workload.
type Kind string

const (
	KindTask    Kind = "task"
	KindService Kind = "service" // reserved
)

// taskTransitions is the Task state machine. Failures that occur before any
// resource exists go straight from VALIDATING to FAILED; everything later must
// pass through CLEANING so that resources are released only after the cgroup
// is confirmed empty.
var taskTransitions = map[State][]State{
	StateCreated:    {StateValidating},
	StateValidating: {StatePreparing, StateFailed},
	StatePreparing:  {StateStarting, StateCleaning},
	StateStarting:   {StateRunning, StateStopping, StateCleaning},
	StateRunning:    {StateDraining, StateStopping, StateCleaning},
	StateDraining:   {StateCleaning, StateStopping},
	StateStopping:   {StateCleaning},
	StateCleaning:   {StateFinished, StateFailed},
}

// Workload is safe for concurrent use: the Runtime mutates it from its run
// loop while other goroutines may observe State.
type Workload struct {
	id   string
	kind Kind
	spec Spec

	mu         sync.Mutex
	state      State
	reason     string
	createdAt  time.Time
	startedAt  time.Time
	finishedAt time.Time
}

func New(id string, spec Spec) (*Workload, error) {
	if id == "" {
		return nil, fmt.Errorf("workload ID must not be empty")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid workload spec: %w", err)
	}

	return &Workload{
		id:        id,
		kind:      KindTask,
		spec:      cloneSpec(spec),
		state:     StateCreated,
		createdAt: time.Now(),
	}, nil
}

func (w *Workload) ID() string { return w.id }

func (w *Workload) Kind() Kind { return w.kind }

func (w *Workload) Spec() Spec { return cloneSpec(w.spec) }

func (w *Workload) State() State {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state
}

// Reason explains a terminal state. It is empty for a normal FINISHED.
func (w *Workload) Reason() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.reason
}

func (w *Workload) CreatedAt() time.Time { return w.createdAt }

func (w *Workload) StartedAt() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.startedAt
}

func (w *Workload) FinishedAt() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.finishedAt
}

// Terminal reports whether s is a final state.
func Terminal(s State) bool {
	switch s {
	case StateFinished, StateFailed, StateStopped, StateExpired:
		return true
	}
	return false
}

func (w *Workload) Transition(next State) error {
	return w.TransitionWithReason(next, "")
}

// TransitionWithReason moves to next and records reason when next is terminal.
func (w *Workload) TransitionWithReason(next State, reason string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	allowed := false
	if w.kind == KindTask {
		for _, candidate := range taskTransitions[w.state] {
			if candidate == next {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return fmt.Errorf(
			"invalid workload state transition: %s -> %s",
			w.state,
			next,
		)
	}

	now := time.Now()
	w.state = next
	switch {
	case next == StateRunning:
		w.startedAt = now
	case Terminal(next):
		w.finishedAt = now
		w.reason = reason
	}
	return nil
}

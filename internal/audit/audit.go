package audit

import "time"

type EventType string

const (
	EventWorkloadValidating EventType = "workload_validating"
	EventWorkloadPreparing  EventType = "workload_preparing"
	EventWorkloadStarting   EventType = "workload_starting"
	EventWorkloadStarted    EventType = "workload_started"
	EventWorkloadStopping   EventType = "workload_stopping"
	EventCleanupStarted     EventType = "workload_cleanup_started"
	EventWorkloadFinished   EventType = "workload_finished"
	EventWorkloadFailed     EventType = "workload_failed"
	EventSandboxFailed      EventType = "sandbox_failed"
	EventCleanupFailed      EventType = "workload_cleanup_failed"
	EventWorkloadRejected   EventType = "workload_rejected"
	EventWorkloadDraining   EventType = "workload_draining"
	EventDescendantsKilled  EventType = "descendants_killed"
)

type Event struct {
	Time       time.Time `json:"time"`
	Type       EventType `json:"type"`
	WorkloadID string    `json:"workload_id"`

	PID    int    `json:"pid,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type Sink interface {
	Record(Event)
}

type SinkFunc func(Event)

func (f SinkFunc) Record(event Event) {
	f(event)
}

type DiscardSink struct{}

func (DiscardSink) Record(Event) {}

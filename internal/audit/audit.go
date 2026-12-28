package audit

import (
	"reflect"
	"time"
)

type EventType string

const (
	EventToolDecision  EventType = "tool_decision"
	EventToolExecution EventType = "tool_execution"
	EventToolCompleted EventType = "tool_completed"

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
	WorkloadID string    `json:"workload_id,omitempty"`

	WorkspaceID     string `json:"workspace_id,omitempty"`
	WorkspaceSource string `json:"workspace_source,omitempty"`
	RequestedAccess string `json:"requested_access,omitempty"`
	GrantedAccess   string `json:"granted_access,omitempty"`

	Gateway       string        `json:"gateway,omitempty"`
	TaskID        string        `json:"task_id,omitempty"`
	RequestID     string        `json:"request_id,omitempty"`
	SubjectID     string        `json:"subject_id,omitempty"`
	Action        string        `json:"action,omitempty"`
	Resource      string        `json:"resource,omitempty"`
	PolicyID      string        `json:"policy_id,omitempty"`
	PolicyVersion string        `json:"policy_version,omitempty"`
	Decision      string        `json:"decision,omitempty"`
	Outcome       string        `json:"outcome,omitempty"`
	Duration      time.Duration `json:"duration_ns,omitempty"`

	Model         string `json:"model,omitempty"`
	ToolRequestID string `json:"tool_request_id,omitempty"`
	Turns         uint64 `json:"turns,omitempty"`
	InputTokens   *int64 `json:"input_tokens,omitempty"`
	OutputTokens  *int64 `json:"output_tokens,omitempty"`

	CleanupFailed     bool          `json:"cleanup_failed,omitempty"`
	ResourcesRetained bool          `json:"resources_retained,omitempty"`
	MemoryPeakBytes   *uint64       `json:"memory_peak_bytes,omitempty"`
	CleanupDuration   time.Duration `json:"cleanup_ns,omitempty"`

	PID    int    `json:"pid,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`

	ConnectionID string `json:"connection_id,omitempty"`
	Destination  string `json:"destination,omitempty"`
	Port         uint16 `json:"port,omitempty"`
	Address      string `json:"address,omitempty"`
	BytesIn      int64  `json:"bytes_in,omitempty"`
	BytesOut     int64  `json:"bytes_out,omitempty"`
}

// Sink receives events synchronously, including from runtime cleanup hooks.
// Record must be safe for concurrent calls and must not block those hooks.
// Use NewStream for bounded, asynchronous JSON output.
type Sink interface {
	Record(Event)
}

// IsNilSink also catches typed nils, such as a nil SinkFunc wrapped in a Sink.
// Check once at construction, before any call to Record.
func IsNilSink(s Sink) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

type SinkFunc func(Event)

func (f SinkFunc) Record(event Event) {
	f(event)
}

type DiscardSink struct{}

func (DiscardSink) Record(Event) {}

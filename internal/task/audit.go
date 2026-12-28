package task

import (
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
)

type taskAudit struct {
	stream      *audit.Stream
	id, subject string
}

func (a taskAudit) Record(e audit.Event) {
	e.TaskID, e.SubjectID = a.id, a.subject
	if e.Gateway == "" {
		e.Gateway = "runtime"
	}
	if e.PolicyVersion == "" {
		e.PolicyVersion = "1"
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	a.stream.Record(e)
}

func (a taskAudit) model(e modelgateway.Event) error {
	event := audit.Event{
		Time: e.Time, Type: audit.EventType(e.Type), Gateway: e.Gateway,
		Model: e.Model, PolicyVersion: e.PolicyVersion, RequestID: e.RequestID, ToolRequestID: e.ToolRequestID,
		Decision: e.Decision, Reason: e.Reason, Outcome: e.Outcome, Duration: e.Duration, Turns: e.Turns,
	}
	if e.Usage != nil {
		event.InputTokens, event.OutputTokens = &e.Usage.InputTokens, &e.Usage.OutputTokens
	}
	a.Record(event)
	return a.stream.Flush()
}

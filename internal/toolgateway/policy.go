package toolgateway

import (
	"fmt"

	"github.com/Oreki0504/AgentGuard/internal/workload"
)

type Decision string

const (
	Allow Decision = "ALLOW"
	Deny  Decision = "DENY"
)

// Rule grants only this exact command tuple to this caller and task. There are
// no wildcards, shell parsing, executable-only grants, or agent-selected profiles.
// Resource is a safe logical name for the operator's fixed Runtime exposure.
type Rule struct {
	SubjectID string
	TaskID    string
	Resource  string
	Command   Command
	Limits    Limits
}

// StaticPolicy is operator-owned host configuration. Load it outside any
// agent-writable workspace. New snapshots it; editing the original has no effect.
// Empty Rules is a valid deny-all configuration. Missing metadata is invalid.
type StaticPolicy struct {
	ID      string
	Version string
	Rules   []Rule
}

type Evaluation struct {
	Decision Decision `json:"decision"`
	Reason   string   `json:"reason"`
}

type authorized struct {
	request ToolRequest
	rule    Rule
}

func compilePolicy(p StaticPolicy) (StaticPolicy, error) {
	if !validID(p.ID) || !validID(p.Version) {
		return StaticPolicy{}, fmt.Errorf("policy ID and version are required safe identifiers")
	}
	out := StaticPolicy{ID: p.ID, Version: p.Version}
	for i, rule := range p.Rules {
		if !validID(rule.SubjectID) || !validID(rule.TaskID) || !validID(rule.Resource) || !rule.Limits.valid() {
			return StaticPolicy{}, fmt.Errorf("invalid static rule %d", i)
		}
		req, err := snapshot(ToolRequest{Command: rule.Command, Capabilities: []Capability{CommandExecution}})
		if err != nil {
			return StaticPolicy{}, fmt.Errorf("invalid command in static rule %d", i)
		}
		rule.Command = req.Command
		for _, existing := range out.Rules {
			if existing.TaskID != rule.TaskID {
				continue
			}
			if existing.SubjectID != rule.SubjectID {
				return StaticPolicy{}, fmt.Errorf("conflicting task owner in static rule %d", i)
			}
			if sameCommand(existing.Command, rule.Command) {
				return StaticPolicy{}, fmt.Errorf("duplicate static rule %d", i)
			}
		}
		out.Rules = append(out.Rules, rule)
	}
	return out, nil
}

// decide is pure: it cannot allocate Workloads, invoke the Runtime, or issue
// grants. With no review flow, anything not covered by a static grant is denied.
func decide(p StaticPolicy, subjectID, taskID string, req ToolRequest) (Evaluation, authorized) {
	copy, err := snapshot(req)
	if err != nil {
		return Evaluation{Deny, "invalid_request"}, authorized{}
	}
	for _, rule := range p.Rules {
		if rule.SubjectID == subjectID && rule.TaskID == taskID && sameCommand(rule.Command, copy.Command) {
			return Evaluation{Allow, "static_rule"}, authorized{request: copy, rule: rule}
		}
	}
	return Evaluation{Deny, "no_matching_rule"}, authorized{}
}

// buildSpec is reachable only with an internal authorization produced from the
// same snapshotted request. No exported API accepts a caller-supplied decision.
func buildSpec(a authorized) workload.Spec {
	return a.request.Command.spec(a.rule.Limits)
}

// Static rules and validated requests use the same execution constraints.
func (c Command) spec(limits Limits) workload.Spec {
	return workload.Spec{
		Command: c.Executable, Args: c.Args, WorkingDir: c.WorkingDir, Env: c.Env,
		Timeout: limits.Timeout, Resources: limits.Resources,
		Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted},
	}
}

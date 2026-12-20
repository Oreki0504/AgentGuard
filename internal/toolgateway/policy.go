package toolgateway

import (
	"fmt"

	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// The zero value of a policy maximum grants command execution only.
func ceiling(a, b workload.WorkspaceAccess) workload.WorkspaceAccess {
	switch {
	case !a.Valid() || !b.Valid() || a == workload.WorkspaceNone || b == workload.WorkspaceNone:
		return workload.WorkspaceNone
	case a == workload.WorkspaceReadOnly || b == workload.WorkspaceReadOnly:
		return workload.WorkspaceReadOnly
	default:
		return workload.WorkspaceReadWrite
	}
}

type Decision string

const (
	Allow Decision = "ALLOW"
	Deny  Decision = "DENY"
)

// Rule grants only this exact command tuple to this caller and task. There are
// no wildcards, shell parsing, executable-only grants, or agent-selected profiles.
// Resource is a logical label safe for audit.
type Rule struct {
	SubjectID          string
	TaskID             string
	Resource           string
	Command            Command
	Limits             Limits
	MaxWorkspaceAccess workload.WorkspaceAccess
}

// StaticPolicy is operator-owned host configuration. Load it outside any
// agent-writable workspace. New snapshots it. Empty rule sets deny everything.
// WorkspaceRoot is the private storage parent for managed tasks.
type StaticPolicy struct {
	ID                 string
	Version            string
	Rules              []Rule
	ShellRules         []ShellRule
	WorkspaceRoot      string
	MaxWorkspaceAccess workload.WorkspaceAccess
}

type Evaluation struct {
	Decision      Decision                 `json:"decision"`
	Reason        string                   `json:"reason"`
	GrantedAccess workload.WorkspaceAccess `json:"granted_access,omitempty"`
}

type authorized struct {
	request     ToolRequest
	rule        Rule
	workspaceID string
	access      workload.WorkspaceAccess
}

func compilePolicy(p StaticPolicy) (StaticPolicy, error) {
	if !validID(p.ID) || !validID(p.Version) {
		return StaticPolicy{}, fmt.Errorf("policy ID and version are required safe identifiers")
	}
	if p.MaxWorkspaceAccess != "" && !p.MaxWorkspaceAccess.Valid() {
		return StaticPolicy{}, fmt.Errorf("invalid operator workspace limit")
	}
	out := p
	out.Rules = nil
	for i, rule := range p.Rules {
		if !validID(rule.SubjectID) || !validID(rule.TaskID) || !validID(rule.Resource) || !rule.Limits.valid() ||
			(rule.MaxWorkspaceAccess != "" && !rule.MaxWorkspaceAccess.Valid()) {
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
	out.ShellRules = nil
	for i, rule := range p.ShellRules {
		if err := rule.normalize(); err != nil {
			return StaticPolicy{}, fmt.Errorf("shell rule %d: %w", i, err)
		}
		for _, exact := range out.Rules {
			if exact.TaskID == rule.TaskID {
				return StaticPolicy{}, fmt.Errorf("task cannot mix exact and shell rules")
			}
		}
		for _, existing := range out.ShellRules {
			if existing.TaskID == rule.TaskID {
				return StaticPolicy{}, fmt.Errorf("duplicate shell task")
			}
		}
		out.ShellRules = append(out.ShellRules, rule)
	}
	return out, nil
}

func (p StaticPolicy) limit(r Rule, t *task) workload.WorkspaceAccess {
	return ceiling(ceiling(p.MaxWorkspaceAccess, r.MaxWorkspaceAccess), t.maxAccess)
}

// Binding supplies the actual mount path and frame size. Validate all possible
// grants for this task before publishing its first binding.
func (p StaticPolicy) taskSpecs(t *task) []workload.Spec {
	var specs []workload.Spec
	rules := p.Rules
	if t.shell != nil {
		rules = []Rule{t.shell.rule.preflight()}
	}
	for _, r := range rules {
		if r.TaskID != t.taskID {
			continue
		}
		maximum := p.limit(r, t)
		for _, mode := range []workload.WorkspaceAccess{workload.WorkspaceNone, workload.WorkspaceReadOnly, workload.WorkspaceReadWrite} {
			if ceiling(mode, maximum) == mode {
				specs = append(specs, r.Command.spec(r.Limits, t.workspaceID, mode))
			}
		}
	}
	return specs
}

// decide is pure. In particular, previewing an access mode cannot provision a
// workspace, open a host file, allocate a Workload or issue a grant.
func decide(p StaticPolicy, t *task, req ToolRequest) (Evaluation, authorized) {
	if t.shell != nil {
		return Evaluation{Decision: Deny, Reason: "wrong_execution_mode"}, authorized{}
	}
	snap, err := snapshot(req)
	if err != nil {
		return Evaluation{Decision: Deny, Reason: "invalid_request"}, authorized{}
	}
	for _, rule := range p.Rules {
		if rule.SubjectID != t.subjectID || rule.TaskID != t.taskID || !sameCommand(rule.Command, snap.Command) {
			continue
		}
		maximum := p.limit(rule, t)
		mode := snap.WorkspaceAccess
		if mode == "" {
			mode = maximum
			if t.source == attached {
				mode = ceiling(mode, workload.WorkspaceReadOnly)
			}
		} else if ceiling(mode, maximum) != mode {
			return Evaluation{Decision: Deny, Reason: "workspace_access_exceeded"}, authorized{}
		}
		return Evaluation{Decision: Allow, Reason: "static_rule", GrantedAccess: mode},
			authorized{request: snap, rule: rule, workspaceID: t.workspaceID, access: mode}
	}
	return Evaluation{Decision: Deny, Reason: "no_matching_rule"}, authorized{}
}

// Only the internal authorization from the same request snapshot reaches here.
func buildSpec(a authorized) workload.Spec {
	return a.request.Command.spec(a.rule.Limits, a.workspaceID, a.access)
}

func (c Command) spec(limits Limits, id string, access workload.WorkspaceAccess) workload.Spec {
	return workload.Spec{
		Command: c.Executable, Args: c.Args, WorkingDir: c.WorkingDir, Env: c.Env,
		Timeout: limits.Timeout, Resources: limits.Resources,
		Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted, WorkspaceID: id, Workspace: access},
	}
}

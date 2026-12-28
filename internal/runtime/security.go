package runtime

import (
	"fmt"
	"strings"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// mapSecurity resolves the isolation backend before admission or resource
// allocation. Task workspaces are mapped on a private copy of this profile.
func (r *Runtime) mapSecurity(intent workload.SecuritySpec) (*SandboxConfig, error) {
	if err := intent.Validate(); err != nil {
		return nil, &RejectedError{Reason: ReasonRejectedSecurity, Detail: "isolation", Err: err}
	}
	if intent.Isolation == workload.IsolationRestricted && r.sandbox == nil {
		return nil, &RejectedError{Reason: ReasonRejectedSecurity, Detail: "sandbox_unavailable",
			Err: fmt.Errorf("restricted isolation requires a sandbox backend")}
	}
	// Empty intent retains the operator-selected legacy mode. It is not a
	// request-level permission to disable an existing sandbox.
	return r.sandbox, nil
}

// CheckTaskIdentity keeps every rule that can use a controlled sandbox
// under the same host identity as its destination policy and network audit.
func (r *Runtime) CheckTaskIdentity(subject, task string) error {
	if r.sandbox != nil && r.sandbox.Network != nil && !r.sandbox.Network.BoundTo(subject, task) {
		return fmt.Errorf("network policy belongs to a different subject or task")
	}
	return nil
}

// CheckSandboxSpecs validates static configuration without creating Workloads,
// opening files or probing host availability. Run rechecks each request and
// performs admission against current host conditions.
func (r *Runtime) CheckSandboxSpecs(specs []workload.Spec) error {
	// For an unspecified ID, reserve the protocol maximum with worst-case
	// JSON escaping. Each '&' expands to six bytes.
	return r.CheckSandboxSpecsForID(specs, strings.Repeat("&", linux.MaxWorkloadIDBytes))
}

// CheckSandboxSpecsForID checks a caller's known ID format. The sample must
// encode to at least as many JSON bytes as any ID the caller will generate.
func (r *Runtime) CheckSandboxSpecsForID(specs []workload.Spec, sampleID string) error {
	return r.checkSpecsForID(specs, sampleID, false, nil)
}

// CheckWorkspaceSpecsForID checks the exact task launch mapping, including
// the encoded mount path. With nil ws only pre-binding none specs are valid.
func (r *Runtime) CheckWorkspaceSpecsForID(specs []workload.Spec, sampleID string, ws *Workspace) error {
	return r.checkSpecsForID(specs, sampleID, true, ws)
}

func (r *Runtime) checkSpecsForID(specs []workload.Spec, sampleID string, task bool, ws *Workspace) error {
	sandbox, err := r.mapSecurity(workload.SecuritySpec{Isolation: workload.IsolationRestricted})
	if err != nil {
		return err
	}
	if r.guard == nil || r.guard.host == nil {
		return fmt.Errorf("runtime has no security baseline")
	}
	for i, spec := range specs {
		if spec.Security.Isolation != workload.IsolationRestricted {
			return fmt.Errorf("spec %d requires explicit restricted isolation", i)
		}
		if err := spec.Validate(); err != nil {
			return fmt.Errorf("spec %d: %w", i, err)
		}
		if err := r.guard.baseline.check(spec); err != nil {
			return fmt.Errorf("spec %d: %w", i, err)
		}
		lifecycle, err := r.lifecycleFor(spec)
		if err != nil {
			return fmt.Errorf("spec %d: %w", i, err)
		}
		profile := sandbox
		if task {
			profile, err = sandbox.forWorkspace(spec.Security, ws)
			if err != nil {
				return fmt.Errorf("spec %d: %w", i, err)
			}
		} else if spec.Security.Workspace != "" {
			return rejectWorkspace(fmt.Errorf("spec %d requires task workspace preflight", i))
		}
		cfg := profile.launchConfig(sampleID, spec, lifecycle, validationRootfs(profile.RootfsBase))
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("spec %d: %w", i, err)
		}
	}
	return nil
}

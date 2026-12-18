package runtime

import (
	"fmt"

	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// mapSecurity resolves intent before admission or resource allocation. The
// Linux backend has one fixed restricted implementation: the trusted launcher
// and Bootstrap chain, with namespaces, private rootfs, AppArmor, capability
// removal, no_new_privs and seccomp. No request can turn individual protections
// off, and mapping never changes trusted file/mount exposures.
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

// CheckSandboxSpecs validates static configuration without creating Workloads,
// opening files or probing host availability. Run rechecks each request and
// performs admission against current host conditions.
func (r *Runtime) CheckSandboxSpecs(specs []workload.Spec) error {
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
		// Validate the same launch contract with placeholders for the two
		// values assigned at execution. Prepare validates the final frame.
		cfg := sandbox.launchConfig("preflight", spec, lifecycle, "/validation-rootfs")
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("spec %d: %w", i, err)
		}
	}
	return nil
}

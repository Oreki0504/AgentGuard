package workload

import (
	"fmt"
	"time"
)

type Spec struct {
	Command    string
	Args       []string
	WorkingDir string
	Env        []string
	Timeout    time.Duration
	// OnGuestExit overrides the Runtime's default lifecycle policy for this
	// run: "wait" or "terminate". Empty uses the Runtime default.
	OnGuestExit string

	Resources ResourceSpec
	Security  SecuritySpec
}

// Lifecycle policies for what happens when the guest exits while its
// descendants are still running.
const (
	// OnGuestExitWait drains: wait for descendants until the run's deadline.
	OnGuestExitWait = "wait"
	// OnGuestExitTerminate stops leftover descendants right away.
	OnGuestExitTerminate = "terminate"
)

type ResourceSpec struct {
	MemoryBytes int64
	// A positive floor lets admission reduce a built-in memory cap to fit
	// current headroom. Zero keeps an explicit request exact. This field
	// never sets memory.min or reserves physical memory.
	MinMemoryBytes int64
	// MaxTasks bounds processes plus threads (cgroup pids.max).
	MaxTasks      int
	CPUMilliCores int
}

func (s Spec) Validate() error {
	if s.Command == "" {
		return fmt.Errorf("workload command must not be empty")
	}
	if s.Timeout < 0 {
		return fmt.Errorf("workload timeout must not be negative")
	}
	if s.Resources.MemoryBytes < 0 {
		return fmt.Errorf("memory limit must not be negative")
	}
	if s.Resources.MinMemoryBytes < 0 || s.Resources.MinMemoryBytes > s.Resources.MemoryBytes {
		return fmt.Errorf("memory floor must be within the memory limit")
	}
	if s.Resources.MaxTasks < 0 {
		return fmt.Errorf("task limit must not be negative")
	}
	if s.Resources.CPUMilliCores < 0 {
		return fmt.Errorf("CPU limit must not be negative")
	}
	switch s.OnGuestExit {
	case "", OnGuestExitWait, OnGuestExitTerminate:
	default:
		return fmt.Errorf("on_guest_exit must be %q or %q", OnGuestExitWait, OnGuestExitTerminate)
	}
	return s.Security.Validate()
}

func cloneSpec(spec Spec) Spec {
	cloned := spec

	cloned.Args = append([]string(nil), spec.Args...)
	cloned.Env = append([]string(nil), spec.Env...)

	return cloned
}

package runtime

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// Per-Workload defaults and fixed bounds.
const (
	// MinTasks is the smallest task budget (processes plus threads, cgroup
	// pids.max) a workload may have. The launcher and init Go runtimes count
	// against it.
	MinTasks = 16
	// MaxTasksCeiling is the absolute upper bound for MaxTasks.
	MaxTasksCeiling = 1024
	// DefaultTimeout is the per-command duration used by trusted callers
	// when no timeout is requested. A Workload Spec still requires a timeout.
	DefaultTimeout = 10 * time.Minute
	// DefaultMaxTimeout applies unless the host configures a different limit.
	DefaultMaxTimeout = time.Hour
	// MaxTimeoutCeiling caps the host-configured limit for a single Workload.
	MaxTimeoutCeiling = 24 * time.Hour

	defaultMaxMemoryCap  int64 = 4 << 30
	defaultHostReserve   int64 = 1 << 30
	minHostReserve       int64 = 512 << 20
	minWorkloadMemory    int64 = 64 << 20
	defaultMinFreeMemory int64 = 512 << 20
	minMinFreeMemory     int64 = 64 << 20
	// MinCPUMilliCores is the fixed CPU floor shared with request admission.
	MinCPUMilliCores = 10
)

// Baseline holds per-workload ceilings. Zero fields use defaults derived from
// the host's effective capacity. Checks cannot be disabled.
type Baseline struct {
	MaxTimeout       time.Duration
	MaxMemoryBytes   int64
	HostReserveBytes int64
	MaxTasks         int
	MaxCPUMilliCores int
}

// Admission controls when new workloads are turned away because of current
// host pressure. It never affects workloads that are already running.
type Admission struct {
	MinFreeMemoryBytes int64
}

// HostProbe measures host resources. Tests substitute a fake.
type HostProbe interface {
	Capacity(cgroupRoot string) (hostcheck.Capacity, error)
	Availability(cgroupRoot string) (hostcheck.Availability, error)
}

type realHost struct{ env hostcheck.Env }

func (h realHost) Capacity(root string) (hostcheck.Capacity, error) {
	return hostcheck.ProbeCapacity(h.env, root)
}

func (h realHost) Availability(root string) (hostcheck.Availability, error) {
	return hostcheck.ProbeAvailability(h.env, root)
}

// Rejection reasons recorded in audit events and returned in RejectedError.
const (
	ReasonRejectedBaseline  = "rejected_baseline"
	ReasonRejectedAdmission = "rejected_admission"
	ReasonRejectedSecurity  = "rejected_security"
)

// RejectedError reports a workload refused before any resource was created.
type RejectedError struct {
	Reason string // ReasonRejectedBaseline, ReasonRejectedAdmission or ReasonRejectedSecurity
	Detail string // e.g. "timeout", "memory", "available_memory"
	Err    error
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("workload rejected (%s: %s): %v", e.Reason, e.Detail, e.Err)
}

func (e *RejectedError) Unwrap() error { return e.Err }

// ResolveMaxTimeout applies the same command timeout ceiling to sandboxed
// workloads and direct CLI runs.
func ResolveMaxTimeout(limit time.Duration) (time.Duration, error) {
	if limit == 0 {
		return DefaultMaxTimeout, nil
	}
	if limit < 0 || limit > MaxTimeoutCeiling {
		return 0, fmt.Errorf("max_timeout %s must be positive and at most %s", limit, MaxTimeoutCeiling)
	}
	return limit, nil
}

// resolveBaseline fills defaults from capacity and rejects configured values
// the host cannot honor. It never silently lowers a configured value.
func resolveBaseline(cfg Baseline, c hostcheck.Capacity) (Baseline, error) {
	b := cfg
	if b.MaxMemoryBytes < 0 || b.HostReserveBytes < 0 || b.MaxTasks < 0 || b.MaxCPUMilliCores < 0 {
		return Baseline{}, errors.New("baseline limits must not be negative")
	}

	var err error
	b.MaxTimeout, err = ResolveMaxTimeout(b.MaxTimeout)
	if err != nil {
		return Baseline{}, err
	}

	if b.HostReserveBytes == 0 {
		b.HostReserveBytes = defaultHostReserve
	}
	if b.HostReserveBytes < minHostReserve {
		return Baseline{}, fmt.Errorf("host_reserve %s is below the %s minimum",
			hostcheck.FormatBytes(float64(b.HostReserveBytes)), hostcheck.FormatBytes(float64(minHostReserve)))
	}
	usable := int64(c.MemoryBytes.Value) - b.HostReserveBytes
	if usable < minWorkloadMemory {
		return Baseline{}, fmt.Errorf("effective memory %s minus host_reserve %s leaves less than %s for workloads",
			hostcheck.FormatBytes(c.MemoryBytes.Value), hostcheck.FormatBytes(float64(b.HostReserveBytes)),
			hostcheck.FormatBytes(float64(minWorkloadMemory)))
	}
	if b.MaxMemoryBytes == 0 {
		b.MaxMemoryBytes = min(defaultMaxMemoryCap, usable)
	}
	if b.MaxMemoryBytes < minWorkloadMemory {
		return Baseline{}, fmt.Errorf("max_memory %s is below the %s minimum",
			hostcheck.FormatBytes(float64(b.MaxMemoryBytes)), hostcheck.FormatBytes(float64(minWorkloadMemory)))
	}
	if b.MaxMemoryBytes > usable {
		return Baseline{}, fmt.Errorf("max_memory %s exceeds effective memory minus host_reserve (%s, limited by %s)",
			hostcheck.FormatBytes(float64(b.MaxMemoryBytes)), hostcheck.FormatBytes(float64(usable)), c.MemoryBytes.Source)
	}

	hostTasks := int(math.Min(c.PIDs.Value, MaxTasksCeiling))
	if b.MaxTasks == 0 {
		b.MaxTasks = hostTasks
	}
	if b.MaxTasks < MinTasks || b.MaxTasks > MaxTasksCeiling {
		return Baseline{}, fmt.Errorf("max_tasks %d must be between %d and %d", b.MaxTasks, MinTasks, MaxTasksCeiling)
	}
	if float64(b.MaxTasks) > c.PIDs.Value {
		return Baseline{}, fmt.Errorf("max_tasks %d exceeds the host's effective PIDs limit %.0f (limited by %s)",
			b.MaxTasks, c.PIDs.Value, c.PIDs.Source)
	}

	hostCPU := int(math.Floor(c.CPUs.Value * 1000))
	if b.MaxCPUMilliCores == 0 {
		b.MaxCPUMilliCores = hostCPU
	}
	if b.MaxCPUMilliCores < MinCPUMilliCores {
		return Baseline{}, fmt.Errorf("max_cpu %d millicores is below the %d minimum", b.MaxCPUMilliCores, MinCPUMilliCores)
	}
	if b.MaxCPUMilliCores > hostCPU {
		return Baseline{}, fmt.Errorf("max_cpu %d millicores exceeds the host's effective %d (limited by %s)",
			b.MaxCPUMilliCores, hostCPU, c.CPUs.Source)
	}
	return b, nil
}

func resolveAdmission(cfg Admission) (Admission, error) {
	a := cfg
	if a.MinFreeMemoryBytes < 0 {
		return Admission{}, errors.New("min_free_memory must not be negative")
	}
	if a.MinFreeMemoryBytes == 0 {
		a.MinFreeMemoryBytes = defaultMinFreeMemory
	}
	if a.MinFreeMemoryBytes < minMinFreeMemory {
		return Admission{}, fmt.Errorf("min_free_memory %s is below the %s minimum",
			hostcheck.FormatBytes(float64(a.MinFreeMemoryBytes)), hostcheck.FormatBytes(float64(minMinFreeMemory)))
	}
	return a, nil
}

func rejectBaseline(detail, format string, args ...any) error {
	return &RejectedError{Reason: ReasonRejectedBaseline, Detail: detail, Err: fmt.Errorf(format, args...)}
}

// check rejects a Spec that exceeds the baseline. It applies to sandboxed
// and direct workloads alike.
func (b Baseline) check(spec workload.Spec) error {
	r := spec.Resources
	switch {
	case spec.Timeout <= 0:
		return rejectBaseline("timeout", "timeout is required")
	case spec.Timeout > b.MaxTimeout:
		return rejectBaseline("timeout", "timeout %s exceeds max_timeout %s", spec.Timeout, b.MaxTimeout)
	case r.MemoryBytes <= 0:
		return rejectBaseline("memory", "memory limit is required")
	case r.MemoryBytes > b.MaxMemoryBytes:
		return rejectBaseline("memory", "memory %s exceeds max_memory %s",
			hostcheck.FormatBytes(float64(r.MemoryBytes)), hostcheck.FormatBytes(float64(b.MaxMemoryBytes)))
	case r.MaxTasks < MinTasks:
		return rejectBaseline("tasks", "tasks %d is below the minimum %d", r.MaxTasks, MinTasks)
	case r.MaxTasks > b.MaxTasks:
		return rejectBaseline("tasks", "tasks %d exceeds max_tasks %d", r.MaxTasks, b.MaxTasks)
	case r.CPUMilliCores < MinCPUMilliCores:
		return rejectBaseline("cpu", "cpu %d millicores is below the minimum %d", r.CPUMilliCores, MinCPUMilliCores)
	case r.CPUMilliCores > b.MaxCPUMilliCores:
		return rejectBaseline("cpu", "cpu %d millicores exceeds max_cpu %d", r.CPUMilliCores, b.MaxCPUMilliCores)
	}
	return nil
}

// check turns away a new workload when current headroom is too low. The
// requested memory is deliberately not compared: memory.max is a cap, not a
// reservation, and each workload is bounded by its own memory.max.
func (a Admission) check(av hostcheck.Availability) error {
	if av.MemoryBytes.Value < float64(a.MinFreeMemoryBytes) {
		return &RejectedError{Reason: ReasonRejectedAdmission, Detail: "available_memory", Err: fmt.Errorf(
			"available memory %s is below min_free_memory %s (limited by %s)",
			hostcheck.FormatBytes(av.MemoryBytes.Value), hostcheck.FormatBytes(float64(a.MinFreeMemoryBytes)), av.MemoryBytes.Source)}
	}
	if av.PIDs.Value < MinTasks {
		return &RejectedError{Reason: ReasonRejectedAdmission, Detail: "available_pids", Err: fmt.Errorf(
			"available PIDs %.0f are below the %d a workload needs (limited by %s)", av.PIDs.Value, MinTasks, av.PIDs.Source)}
	}
	return nil
}

// guard holds everything Run needs to validate and admit a workload. A
// Runtime without a guard was not built by New and refuses to run.
type guard struct {
	cgroupRoot string
	host       HostProbe
	baseline   Baseline
	admission  Admission
}

func (g *guard) admit(spec workload.Spec) error {
	if g == nil || g.host == nil {
		return errors.New("runtime has no security baseline; construct it with runtime.New")
	}
	if err := g.baseline.check(spec); err != nil {
		return err
	}
	av, err := g.host.Availability(g.cgroupRoot)
	if err != nil {
		// Headroom that cannot be measured cannot be confirmed.
		return &RejectedError{Reason: ReasonRejectedAdmission, Detail: "availability_unknown", Err: err}
	}
	return g.admission.check(av)
}

package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/cgroupv2"
	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

type cgroupGroup interface {
	Open() (*os.File, error)
	Kill() error
	WaitEmpty(context.Context) error
	Remove() error
	Populated() (bool, error)
	Procs() ([]int, error)
	MemoryEvents() (cgroupv2.MemoryEvents, error)
	MemoryBaseline() (cgroupv2.MemoryEvents, bool)
}

type cgroupBackend interface {
	Create(
		name string,
		resources workload.ResourceSpec,
	) (cgroupGroup, error)
}

type linuxCgroupBackend struct {
	root string
}

func (b linuxCgroupBackend) Create(
	name string,
	resources workload.ResourceSpec,
) (cgroupGroup, error) {
	return cgroupv2.Create(
		b.root,
		name,
		resources,
	)
}

const defaultCleanupTimeout = 2 * time.Second

type Config struct {
	Sandbox        *SandboxConfig
	CgroupRoot     string
	CleanupTimeout time.Duration
	Audit          audit.Sink

	// Baseline and Admission are trusted operator configuration. Zero
	// fields use defaults derived from the host's effective capacity.
	Baseline  Baseline
	Admission Admission
	// Host measures host resources; nil probes the real host.
	Host HostProbe
	// Lifecycle sets the default guest-exit policy and termination grace.
	Lifecycle Lifecycle
}

// Lifecycle controls what happens after the guest exits and how workloads
// are stopped. Zero fields use the defaults.
type Lifecycle struct {
	// OnGuestExit is workload.OnGuestExitWait (default) or
	// workload.OnGuestExitTerminate. A Spec may override it per run.
	OnGuestExit string
	// TerminationGrace is the SIGTERM-to-SIGKILL delay (default 1s).
	TerminationGrace time.Duration
}

const defaultTerminationGrace = time.Second

func resolveLifecycle(l Lifecycle) (Lifecycle, error) {
	if l.OnGuestExit == "" {
		l.OnGuestExit = workload.OnGuestExitWait
	}
	if l.OnGuestExit != workload.OnGuestExitWait && l.OnGuestExit != workload.OnGuestExitTerminate {
		return Lifecycle{}, fmt.Errorf("on_guest_exit must be %q or %q", workload.OnGuestExitWait, workload.OnGuestExitTerminate)
	}
	if l.TerminationGrace == 0 {
		l.TerminationGrace = defaultTerminationGrace
	}
	if l.TerminationGrace < linux.MinTerminationGrace || l.TerminationGrace > linux.MaxTerminationGrace {
		return Lifecycle{}, fmt.Errorf("termination_grace must be between %s and %s", linux.MinTerminationGrace, linux.MaxTerminationGrace)
	}
	return l, nil
}

type Runtime struct {
	guard     *guard
	lifecycle Lifecycle
	// signal delivers SIGTERM during graceful termination. nil disables
	// signaling (unit tests use fake PIDs).
	signal func(pid int, sig syscall.Signal) error
	// parentDeath is the signal the launcher receives if this process dies.
	parentDeath    syscall.Signal
	openBootstrap  func() (*os.File, error)
	sandbox        *SandboxConfig
	cgroups        cgroupBackend
	execute        func(context.Context, runner.Request) (runner.Result, error)
	cleanupTimeout time.Duration
	audit          audit.Sink
}

func requestFromSpec(spec workload.Spec) runner.Request {
	return runner.Request{
		Command:    spec.Command,
		Args:       append([]string(nil), spec.Args...),
		WorkingDir: spec.WorkingDir,
		Env:        append([]string(nil), spec.Env...),
	}
}

// Run executes w as a Task: CREATED → VALIDATING → PREPARING → STARTING →
// RUNNING → (DRAINING) → (STOPPING) → CLEANING → FINISHED or FAILED. The
// deadline (spec.Timeout) is measured from the start of Run and is never
// extended by DRAINING.
func (r *Runtime) Run(
	ctx context.Context,
	w *workload.Workload,
) (runner.Result, error) {
	if w == nil {
		return runner.Result{}, fmt.Errorf("workload must not be nil")
	}
	if state := w.State(); state != workload.StateCreated {
		return runner.Result{}, fmt.Errorf("workload must be created before run: current state %s", state)
	}
	spec := w.Spec()
	deadline := time.Now().Add(spec.Timeout)

	// VALIDATING: security baseline and admission, before any resource exists.
	if err := w.Transition(workload.StateValidating); err != nil {
		return runner.Result{}, err
	}
	if err := r.guard.admit(spec); err != nil {
		reason, detail := ReasonRejectedBaseline, "uninitialized_runtime"
		var rejected *RejectedError
		if errors.As(err, &rejected) {
			reason, detail = rejected.Reason, rejected.Detail
		}
		r.recordEvent(audit.Event{Type: audit.EventWorkloadRejected, WorkloadID: w.ID(), Reason: reason, Detail: detail})
		var errs []error
		errs = append(errs, err)
		if terr := w.TransitionWithReason(workload.StateFailed, reason); terr != nil {
			errs = append(errs, terr)
		} else {
			r.recordEvent(audit.Event{Type: audit.EventWorkloadFailed, WorkloadID: w.ID(), Reason: reason, Detail: detail})
		}
		return runner.Result{ExitCode: -1, Reason: reason, Detail: detail}, errors.Join(errs...)
	}

	// PREPARING.
	if err := w.Transition(workload.StatePreparing); err != nil {
		return runner.Result{}, err
	}
	r.record(audit.EventWorkloadPreparing, w.ID(), 0, "")

	group, err := r.cgroups.Create(cgroupName(w.ID()), spec.Resources)
	if err != nil {
		return r.abortPreparing(w, nil, nil, fmt.Errorf("create workload cgroup: %w", err))
	}
	cgroupFile, err := group.Open()
	if err != nil {
		return r.abortPreparing(w, group, nil, fmt.Errorf("open workload cgroup: %w", err))
	}

	lifecycleConfig, err := resolveLifecycle(r.lifecycle)
	if err != nil {
		_ = cgroupFile.Close()
		return r.abortPreparing(w, group, nil, err)
	}
	policy := lifecycleConfig.OnGuestExit
	if spec.OnGuestExit != "" {
		policy = spec.OnGuestExit
	}
	lc := &lifecycle{r: r, w: w, group: group, sandboxed: r.sandbox != nil,
		terminate: policy == workload.OnGuestExitTerminate, grace: lifecycleConfig.TerminationGrace}

	var rootfs *rootfsAllocation
	var session *linux.Session
	req := requestFromSpec(spec)
	if r.sandbox != nil {
		launch := func(root string) linux.Config {
			c := r.sandbox.launchConfig(w, root)
			c.OnGuestExit, c.TerminationGrace = policy, lifecycleConfig.TerminationGrace
			return c
		}
		// Validate request paths before allocating host filesystem resources.
		err := launch("/validation-rootfs").Validate()
		if err == nil {
			var bootstrap *os.File
			if bootstrap, err = r.openBootstrap(); err == nil {
				if rootfs, err = allocateRootfs(r.sandbox.RootfsBase); err == nil {
					// Prepare owns the pinned handle, including on failure.
					session, err = linux.Prepare(launch(rootfs.path), bootstrap)
				} else {
					bootstrap.Close()
				}
			}
		}
		if err != nil {
			_ = cgroupFile.Close()
			r.record(audit.EventSandboxFailed, w.ID(), 0, "config")
			return r.abortPreparing(w, group, rootfs, err)
		}
		defer session.Close()
		req = runner.Request{Command: r.sandbox.Launcher, ExtraFiles: session.ExtraFiles(),
			Startup: &runner.Startup{Timeout: r.sandbox.StartupTimeout, Wait: session.WaitReady}}
		req.Linux.ParentDeathSignal = r.parentDeath
	}
	req.Linux.UseCgroupFD = true
	req.Linux.CgroupFD = int(cgroupFile.Fd())

	readerCtx, stopReader := context.WithCancel(context.Background())
	defer stopReader()
	var readerDone chan struct{}
	req.Hooks.OnStarted = func(pid int) error {
		if session != nil {
			session.Started(pid) // Release host copies of child endpoints.
		}
		return lc.started(pid)
	}
	if session != nil {
		req.Hooks.OnReady = func(pid int) error {
			if err := lc.readyConfirmed(pid); err != nil {
				return err
			}
			readerDone = make(chan struct{})
			go lc.readStatus(readerCtx, session, readerDone)
			return nil
		}
	}
	req.Hooks.OnTerminating = lc.terminating

	runCtx, cancelRun := context.WithDeadline(ctx, deadline)
	defer cancelRun()
	result, runErr := r.execute(runCtx, req)

	if session != nil {
		session.Started(0)
		if readerDone != nil {
			// The launcher has exited, so the status pipe reaches EOF promptly.
			select {
			case <-readerDone:
			case <-time.After(r.sandbox.StartupTimeout):
				stopReader()
				<-readerDone
			}
		}
	} else if runErr == nil || isWaitDelay(runErr) {
		lc.mu.Lock()
		stopped := lc.stopReason != ""
		lc.mu.Unlock()
		if !stopped && !result.TimedOut && !result.Canceled && lc.ready {
			runErr = nil // Pipes held by descendants are expected while draining.
			code := result.ExitCode
			if result.Signal > 0 {
				code = 128 + result.Signal // Same convention as sandbox PID1.
			}
			lc.drainDirect(runCtx, code)
		}
	}
	// A Runner that reports timeout or cancellation without the hook (fakes,
	// races) still stops the workload.
	if result.TimedOut || result.Canceled {
		reason := ReasonCanceled
		if result.TimedOut {
			reason = ReasonTimeout
		}
		lc.mu.Lock()
		if lc.w.State() == workload.StateDraining && reason == ReasonTimeout {
			reason = ReasonDrainTimeout
		}
		if lc.stopReason == ReasonStartupFailed && result.TimedOut {
			lc.stopReason = ReasonStartupTimeout
		}
		lc.beginStopLocked(reason)
		lc.mu.Unlock()
	}

	var errs []error
	if err := cgroupFile.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close workload cgroup: %w", err))
	}

	if lc.descendantsKilled && lc.guestExited {
		r.record(audit.EventDescendantsKilled, w.ID(), 0, "")
	}

	// CLEANING: confirm the cgroup is empty, read final evidence, release.
	cleaningErr := w.Transition(workload.StateCleaning)
	if cleaningErr != nil {
		errs = append(errs, fmt.Errorf("transition workload to cleaning: %w", cleaningErr))
	} else {
		r.record(audit.EventCleanupStarted, w.ID(), 0, "")
	}
	var final *cgroupv2.MemoryEvents
	cleanupErr := r.cleanupGroup(group, !lc.emptied, func() {
		if events, err := group.MemoryEvents(); err == nil {
			final = &events
		}
	}, rootfs)

	o := lc.classify(runErr, result.ExitCode, final)
	if o.err != nil {
		errs = append(errs, fmt.Errorf("runner execution failed: %w", o.err))
	}
	if closeErr := errors.Join(errs...); closeErr != nil && o.state == workload.StateFinished {
		o.state, o.reason = workload.StateFailed, ReasonCleanupFailed
	}
	if cleanupErr != nil {
		errs = append(errs, cleanupErr)
		r.record(audit.EventCleanupFailed, w.ID(), 0, "resource_cleanup")
		o.detail = joinDetail(o.reason, o.detail)
		o.state, o.reason = workload.StateFailed, ReasonCleanupFailed
	}
	if session != nil && o.state == workload.StateFailed && o.reason != ReasonCleanupFailed {
		r.record(audit.EventSandboxFailed, w.ID(), 0, sandboxFailureStage(o.err, o.reason))
	}

	lc.mu.Lock()
	result.GuestExited = lc.guestExited
	result.DescendantsKilled = lc.descendantsKilled && lc.guestExited
	if lc.guestExited {
		result.ExitCode = lc.exitCode
	} else {
		result.ExitCode = -1
	}
	lc.mu.Unlock()
	result.Reason, result.Detail = o.reason, o.detail
	result.TimedOut = o.reason == ReasonTimeout || o.reason == ReasonDrainTimeout || o.reason == ReasonStartupTimeout
	result.Canceled = o.reason == ReasonCanceled

	if cleaningErr == nil {
		if err := w.TransitionWithReason(o.state, o.reason); err != nil {
			errs = append(errs, fmt.Errorf("transition workload to %s: %w", o.state, err))
		} else {
			event := audit.EventWorkloadFinished
			if o.state == workload.StateFailed {
				event = audit.EventWorkloadFailed
			}
			r.recordEvent(audit.Event{Type: event, WorkloadID: w.ID(), Reason: o.reason, Detail: o.detail})
		}
	}
	return result, errors.Join(errs...)
}

// abortPreparing handles failures before any process started: release
// whatever was created, then fail with prepare_failed.
func (r *Runtime) abortPreparing(w *workload.Workload, group cgroupGroup, rootfs *rootfsAllocation, cause error) (runner.Result, error) {
	errs := []error{cause}
	reason := ReasonPrepareFailed
	detail := ""
	if err := w.Transition(workload.StateCleaning); err != nil {
		errs = append(errs, fmt.Errorf("transition workload to cleaning: %w", err))
		return runner.Result{ExitCode: -1, Reason: reason}, errors.Join(errs...)
	}
	r.record(audit.EventCleanupStarted, w.ID(), 0, "")
	if group != nil {
		if err := r.cleanupGroup(group, true, nil, rootfs); err != nil {
			errs = append(errs, err)
			r.record(audit.EventCleanupFailed, w.ID(), 0, "resource_cleanup")
			detail, reason = reason, ReasonCleanupFailed
		}
	}
	if err := w.TransitionWithReason(workload.StateFailed, reason); err != nil {
		errs = append(errs, fmt.Errorf("transition workload to failed: %w", err))
	} else {
		r.recordEvent(audit.Event{Type: audit.EventWorkloadFailed, WorkloadID: w.ID(), Reason: reason, Detail: detail})
	}
	return runner.Result{ExitCode: -1, Reason: reason, Detail: detail}, errors.Join(errs...)
}

func New(config Config) (*Runtime, error) {
	if config.CgroupRoot == "" {
		return nil, fmt.Errorf("cgroup root must not be empty")
	}
	// The host minimum is checked before anything else is initialized.
	host := config.Host
	if host == nil {
		host = realHost{env: hostcheck.DefaultEnv()}
	}
	cgroupRoot, err := hostcheck.ResolveCgroupRoot(hostcheck.Env{}, config.CgroupRoot)
	if err != nil {
		return nil, err
	}
	capacity, err := host.Capacity(cgroupRoot)
	if err != nil {
		return nil, fmt.Errorf("measure host capacity: %w", err)
	}
	if err := capacity.Check(hostcheck.DefaultMinimum); err != nil {
		return nil, err
	}
	baseline, err := resolveBaseline(config.Baseline, capacity)
	if err != nil {
		return nil, fmt.Errorf("invalid baseline: %w", err)
	}
	admission, err := resolveAdmission(config.Admission)
	if err != nil {
		return nil, fmt.Errorf("invalid admission: %w", err)
	}
	lifecycle, err := resolveLifecycle(config.Lifecycle)
	if err != nil {
		return nil, fmt.Errorf("invalid lifecycle: %w", err)
	}

	auditSink := config.Audit
	if auditSink == nil {
		auditSink = audit.DiscardSink{}
	}

	if config.CleanupTimeout < 0 {
		return nil, fmt.Errorf("cleanup timeout must not be negative")
	}

	cleanupTimeout := config.CleanupTimeout
	if cleanupTimeout == 0 {
		cleanupTimeout = defaultCleanupTimeout
	}
	var sandbox *SandboxConfig
	if config.Sandbox != nil {
		copy := *config.Sandbox
		if err := validateLauncher(copy.Launcher); err != nil {
			return nil, err
		}
		if copy.RootfsBase == "" {
			copy.RootfsBase = "/tmp"
		}
		if !filepath.IsAbs(copy.RootfsBase) || filepath.Clean(copy.RootfsBase) != copy.RootfsBase {
			return nil, fmt.Errorf("rootfs base must be a clean absolute path")
		}
		if copy.StartupTimeout == 0 {
			copy.StartupTimeout = linux.DefaultStartupTimeout
		}
		if copy.StartupTimeout < 0 || copy.StartupTimeout > linux.MaxStartupTimeout {
			return nil, fmt.Errorf("invalid startup timeout")
		}
		copy.Files = append([]linux.File(nil), copy.Files...)
		copy.Mounts = append([]linux.BindMount(nil), copy.Mounts...)
		sandbox = &copy
	}

	return &Runtime{
		guard: &guard{cgroupRoot: cgroupRoot, host: host,
			baseline: baseline, admission: admission},
		lifecycle:     lifecycle,
		signal:        syscall.Kill,
		parentDeath:   syscall.SIGKILL,
		openBootstrap: func() (*os.File, error) { return linux.OpenTrustedExecutable(linux.BootstrapPath) },
		sandbox:       sandbox,
		cgroups: linuxCgroupBackend{
			root: cgroupRoot,
		},
		execute:        runner.Run,
		cleanupTimeout: cleanupTimeout,
		audit:          auditSink,
	}, nil
}

func cgroupName(workloadID string) string {
	sum := sha256.Sum256([]byte(workloadID))

	return fmt.Sprintf(
		"agentguard-%x",
		sum[:16],
	)
}

func (r *Runtime) cleanupGroup(
	group cgroupGroup,
	killFirst bool,
	onEmpty func(),
	allocations ...*rootfsAllocation,
) error {
	cleanupCtx, cancel := context.WithTimeout(
		context.Background(),
		r.cleanupTimeout,
	)
	defer cancel()

	var errs []error

	if killFirst {
		if err := group.Kill(); err != nil {
			errs = append(errs, fmt.Errorf("kill workload cgroup: %w", err))
		}
	}

	if err := group.WaitEmpty(cleanupCtx); err != nil {
		errs = append(errs, fmt.Errorf("wait for workload cgroup to become empty: %w", err))
		// Retain allocations and cgroup when live processes cannot be ruled out.
		return errors.Join(errs...)
	}
	if onEmpty != nil {
		onEmpty() // Counters are final once the cgroup is empty.
	}
	for _, allocation := range allocations {
		if allocation != nil {
			if err := allocation.remove(cleanupCtx); err != nil {
				errs = append(errs, fmt.Errorf("remove rootfs %s: %w", allocation.path, err))
			}
		}
	}

	if err := group.Remove(); err != nil {
		errs = append(errs, fmt.Errorf("remove workload cgroup: %w", err))
	}

	return errors.Join(errs...)
}

// signalGroup sends sig to every process in group without racing PID reuse:
// each PID is pinned with a pidfd and re-checked for membership first.
func (r *Runtime) signalGroup(group cgroupGroup, sig syscall.Signal) {
	if r.signal == nil {
		return
	}
	pids, err := group.Procs()
	if err != nil {
		return
	}
	for _, pid := range pids {
		fd, _, errno := syscall.Syscall(434 /* pidfd_open */, uintptr(pid), 0, 0)
		if errno != 0 {
			continue
		}
		current, err := group.Procs()
		member := false
		for _, p := range current {
			member = member || p == pid
		}
		if err == nil && member {
			_, _, _ = syscall.Syscall6(424 /* pidfd_send_signal */, fd, uintptr(sig), 0, 0, 0, 0)
		}
		syscall.Close(int(fd))
	}
}

// Baseline returns the effective per-workload ceilings.
func (r *Runtime) Baseline() Baseline {
	if r.guard == nil {
		return Baseline{}
	}
	return r.guard.baseline
}

func (r *Runtime) recordEvent(event audit.Event) {
	if r.audit == nil {
		return
	}
	event.Time = time.Now()
	r.audit.Record(event)
}

func (r *Runtime) record(
	eventType audit.EventType,
	workloadID string,
	pid int,
	reason string,
) {
	if r.audit == nil {
		return
	}

	r.audit.Record(audit.Event{
		Time:       time.Now(),
		Type:       eventType,
		WorkloadID: workloadID,
		PID:        pid,
		Reason:     reason,
	})
}

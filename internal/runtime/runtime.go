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
	"github.com/Oreki0504/AgentGuard/internal/networkgateway"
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

func (r *Runtime) lifecycleFor(spec workload.Spec) (Lifecycle, error) {
	cfg := r.lifecycle
	if spec.OnGuestExit != "" {
		cfg.OnGuestExit = spec.OnGuestExit
	}
	return resolveLifecycle(cfg)
}

// Run executes w as a Task: CREATED → VALIDATING → PREPARING → STARTING →
// RUNNING → (DRAINING) → (STOPPING) → CLEANING → FINISHED or FAILED. The
// deadline (spec.Timeout) is measured from CREATED and is never
// extended by DRAINING.
func (r *Runtime) Run(
	ctx context.Context,
	w *workload.Workload,
) (runner.Result, error) {
	return r.run(ctx, w, false, nil)
}

// RunWithWorkspace binds a Gateway request to its trusted workspace. The
// caller retains the pin until the request and all its cleanup have finished.
func (r *Runtime) RunWithWorkspace(ctx context.Context, w *workload.Workload, ws *Workspace) (runner.Result, error) {
	return r.run(ctx, w, true, ws)
}

func (r *Runtime) run(ctx context.Context, w *workload.Workload, task bool, ws *Workspace) (runner.Result, error) {
	if w == nil {
		return runner.Result{}, fmt.Errorf("workload must not be nil")
	}
	if state := w.State(); state != workload.StateCreated {
		return runner.Result{}, fmt.Errorf("workload must be created before run: current state %s", state)
	}
	spec := w.Spec()
	deadline := w.CreatedAt().Add(spec.Timeout)
	runCtx, cancelRun := context.WithDeadline(ctx, deadline)
	defer cancelRun()

	// VALIDATING: security intent, baseline and admission, before any resource exists.
	if err := w.Transition(workload.StateValidating); err != nil {
		return runner.Result{}, err
	}
	r.record(audit.EventWorkloadValidating, w.ID(), 0, "")
	sandbox, err := r.mapSecurity(spec.Security)
	if err == nil {
		switch {
		case task && ws != nil:
			sandbox, err = sandbox.forWorkspace(spec.Security, ws)
		case task || spec.Security.Workspace != "":
			err = rejectWorkspace(fmt.Errorf("task execution requires a bound workspace"))
		}
	}
	if err == nil {
		err = r.guard.admit(spec)
	}
	if err != nil {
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

	if err := runCtx.Err(); err != nil {
		return r.abortPreparing(w, nil, nil, err)
	}
	group, err := r.cgroups.Create(cgroupName(w.ID()), spec.Resources)
	if err != nil {
		return r.abortPreparing(w, nil, nil, fmt.Errorf("create workload cgroup: %w", err))
	}
	if err := runCtx.Err(); err != nil {
		return r.abortPreparing(w, group, nil, err)
	}
	cgroupFile, err := group.Open()
	if err != nil {
		return r.abortPreparing(w, group, nil, fmt.Errorf("open workload cgroup: %w", err))
	}

	lifecycleConfig, err := r.lifecycleFor(spec)
	if err != nil {
		_ = cgroupFile.Close()
		return r.abortPreparing(w, group, nil, err)
	}
	lc := &lifecycle{r: r, w: w, group: group, sandboxed: sandbox != nil,
		terminate: lifecycleConfig.OnGuestExit == workload.OnGuestExitTerminate, grace: lifecycleConfig.TerminationGrace}

	var rootfs *rootfsAllocation
	var session *linux.Session
	var proxy *networkgateway.Endpoint
	abort := func(cause error) (runner.Result, error) {
		_ = cgroupFile.Close()
		closeErr := proxy.Close()
		result, err := r.abortPreparing(w, group, rootfs, cause)
		if closeErr != nil {
			result.CleanupFailed = true
			r.record(audit.EventCleanupFailed, w.ID(), 0, "network_cleanup")
		}
		return result, errors.Join(err, closeErr)
	}
	req := requestFromSpec(spec)
	if sandbox != nil {
		// Validate request paths before allocating host filesystem resources.
		launch := sandbox.launchConfig(w.ID(), spec, lifecycleConfig, validationRootfs(sandbox.RootfsBase))
		err := launch.Validate()
		if err == nil && launch.Controlled {
			if !task || ws == nil {
				return abort(errors.New("controlled networking requires a task binding"))
			}
			proxy, err = sandbox.Network.Open(runCtx, w.ID())
			if err == nil {
				launch.ProxyPin = proxy.Pin()
			}
		}
		if err == nil {
			var bootstrap *os.File
			if bootstrap, err = r.openBootstrap(); err == nil {
				if rootfs, err = allocateRootfs(sandbox.RootfsBase); err == nil {
					// Prepare owns the pinned handle, including on failure.
					launch.Rootfs = rootfs.path
					if task && launch.GoRoot != "" {
						session, err = linux.PrepareGo(launch, bootstrap, ws.dir, ws.goRoot.dir, ws.goCache.dir)
					} else if task && spec.Security.Workspace != workload.WorkspaceNone {
						session, err = linux.PrepareWithWorkspace(launch, bootstrap, ws.dir)
					} else {
						session, err = linux.Prepare(launch, bootstrap)
					}
				} else {
					bootstrap.Close()
				}
			}
		}
		if err != nil {
			r.record(audit.EventSandboxFailed, w.ID(), 0, "config")
			return abort(err)
		}
		defer session.Close()
		req = runner.Request{Command: sandbox.Launcher, ExtraFiles: session.ExtraFiles(),
			Startup: &runner.Startup{Timeout: sandbox.StartupTimeout, Wait: session.WaitReady}}
		req.Linux.ParentDeathSignal = r.parentDeath
	}
	req.Linux.UseCgroupFD = true
	req.Linux.CgroupFD = int(cgroupFile.Fd())

	if err := runCtx.Err(); err != nil {
		return abort(err)
	}

	// Runner hooks and status observations enter one queue. Only this Run
	// goroutine transitions the workload; the order in which it accepts events
	// decides completion/cancellation races.
	type event struct {
		apply func() error
		done  chan error
	}
	events := make(chan event)
	post := func(apply func() error) error {
		done := make(chan error, 1)
		events <- event{apply: apply, done: done}
		return <-done
	}
	readerCtx, stopReader := context.WithCancel(context.Background())
	defer stopReader()
	var readerDone chan struct{}
	req.Hooks.OnStarted = func(pid int) error {
		return post(func() error {
			if session != nil {
				session.Started(pid)
			}
			return lc.started(pid)
		})
	}
	if session != nil {
		waitReady := req.Startup.Wait
		req.Startup.Wait = func(ctx context.Context) error {
			err := waitReady(ctx)
			if err != nil && ctx.Err() == nil {
				_ = post(func() error {
					reason := ReasonStartupFailed
					var failure *linux.Failure
					if errors.As(err, &failure) && failure.Stage == "protocol" {
						reason = ReasonProtocolError
						lc.protocolErr, lc.protocolDetail = true, failure.Reason
					}
					lc.mu.Lock()
					lc.observations = append(lc.observations, observation{at: time.Now(), reason: reason, detail: err.Error()})
					lc.beginStopLocked(reason)
					lc.mu.Unlock()
					return nil
				})
			}
			return err
		}
		req.Hooks.OnReady = func(pid int) error {
			return post(func() error {
				if err := lc.readyConfirmed(pid); err != nil {
					return err
				}
				readerDone = make(chan struct{})
				go lc.readStatus(readerCtx, session, readerDone, post, cancelRun)
				return nil
			})
		}
	}
	req.Hooks.OnTerminating = func(why runner.TerminationReason) error {
		var stop bool
		_ = post(func() error {
			stop = lc.beginTermination(why)
			return nil
		})
		if !stop {
			return nil
		}
		// Keep the event loop available to consume status during the grace
		// period. Runner waits for this hook before reaping its child.
		return lc.stopLauncher()
	}
	type execution struct {
		result runner.Result
		err    error
	}
	executed := make(chan execution, 1)
	go func() {
		result, err := r.execute(runCtx, req)
		executed <- execution{result, err}
	}()
	var result runner.Result
	var runErr error
	var readerTimer *time.Timer
	var readerTimeout <-chan time.Time
	for executed != nil || readerDone != nil {
		select {
		case e := <-events:
			e.done <- e.apply()
		case e := <-executed:
			result, runErr = e.result, e.err
			executed = nil
			if session != nil {
				session.Started(0)
			}
			if readerDone != nil {
				readerTimer = time.NewTimer(sandbox.StartupTimeout)
				readerTimeout = readerTimer.C
			}
		case <-readerDone:
			readerDone = nil
		case <-readerTimeout:
			stopReader()
			readerTimeout = nil
		}
	}
	if readerTimer != nil {
		readerTimer.Stop()
	}

	// Runner checks its context again before starting a child. A stop in
	// that window still belongs to PREPARING and has no process to signal.
	if w.State() == workload.StatePreparing && (result.TimedOut || result.Canceled) {
		cause := context.Canceled
		if result.TimedOut {
			cause = context.DeadlineExceeded
		}
		return abort(errors.Join(cause, runErr))
	}

	if session == nil && (runErr == nil || isWaitDelay(runErr)) {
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

	if session != nil && !lc.completed && lc.stopReason == "" {
		reason := ReasonLauncherLost
		if !lc.ready {
			reason = ReasonStartupFailed
		}
		lc.mu.Lock()
		lc.beginStopLocked(reason)
		lc.mu.Unlock()
	}
	if lc.stopReason != "" && !lc.emptied {
		// The Runner has reaped its child. Use pinned cgroup members instead
		// of a possibly reused launcher PID to finish stopping descendants.
		_ = lc.stopProcesses(func() { r.signalGroup(group, syscall.SIGTERM) })
	}

	cleanupStart := time.Now()
	var errs []error
	if err := proxy.Close(); err != nil {
		errs = append(errs, fmt.Errorf("network cleanup: %w", err))
	}
	if err := cgroupFile.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close workload cgroup: %w", err))
	}

	result.DescendantsKilled = lc.descendantsKilled()
	if result.DescendantsKilled {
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
	var peak *uint64
	cleanupErr := r.cleanupGroup(group, !lc.emptied && !lc.completed, func() {
		if events, err := group.MemoryEvents(); err == nil {
			final = &events
		}
		if source, ok := group.(interface{ MemoryPeak() (uint64, error) }); ok {
			if bytes, err := source.MemoryPeak(); err == nil {
				peak = &bytes
			}
		}
		lc.finalAncestors = lc.ancestorEvents()
	}, rootfs)
	cleanupDuration := time.Since(cleanupStart)

	o := lc.classify(runErr, result.ExitCode, final)
	result.CleanupFailed = errors.Join(errs...) != nil || cleanupErr != nil
	if cleanupErr != nil {
		errs = append(errs, cleanupErr)
		result.ResourcesRetained = retainedResources(cleanupErr)
	}
	if result.CleanupFailed {
		r.record(audit.EventCleanupFailed, w.ID(), 0, "resource_cleanup")
		o.state = workload.StateFailed
		if o.reason == "" {
			o.reason = ReasonCleanupFailed
		}
		o.detail = joinDetail(o.detail, "cleanup_failed=true")
		if result.ResourcesRetained {
			o.detail = joinDetail(o.detail, "resources_retained=true")
		}
	}
	if o.err != nil {
		errs = append(errs, fmt.Errorf("runner execution failed: %w", o.err))
	}
	if session != nil && o.state == workload.StateFailed && o.reason != ReasonCleanupFailed {
		r.record(audit.EventSandboxFailed, w.ID(), 0, sandboxFailureStage(o.err, o.reason))
	}

	lc.mu.Lock()
	result.GuestExited = lc.guestExited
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
			r.recordEvent(audit.Event{
				Type: event, WorkloadID: w.ID(), Reason: o.reason, Detail: o.detail,
				MemoryPeakBytes: peak, CleanupDuration: cleanupDuration,
			})
		}
	}
	return result, errors.Join(errs...)
}

// abortPreparing releases resources allocated before a child started and
// preserves cancellation or deadline expiry as the failure reason.
func (r *Runtime) abortPreparing(w *workload.Workload, group cgroupGroup, rootfs *rootfsAllocation, cause error) (runner.Result, error) {
	errs := []error{cause}
	reason := ReasonPrepareFailed
	if errors.Is(cause, context.Canceled) {
		reason = ReasonCanceled
	} else if errors.Is(cause, context.DeadlineExceeded) {
		reason = ReasonTimeout
	}
	detail := ""
	cleanupFailed, resourcesRetained := false, false
	if err := w.Transition(workload.StateCleaning); err != nil {
		errs = append(errs, fmt.Errorf("transition workload to cleaning: %w", err))
		return runner.Result{ExitCode: -1, Reason: reason}, errors.Join(errs...)
	}
	r.record(audit.EventCleanupStarted, w.ID(), 0, "")
	if group != nil {
		if err := r.cleanupGroup(group, true, nil, rootfs); err != nil {
			errs = append(errs, err)
			r.record(audit.EventCleanupFailed, w.ID(), 0, "resource_cleanup")
			cleanupFailed, resourcesRetained = true, retainedResources(err)
			detail = "cleanup_failed=true"
			if resourcesRetained {
				detail = joinDetail(detail, "resources_retained=true")
			}
		}
	}
	if err := w.TransitionWithReason(workload.StateFailed, reason); err != nil {
		errs = append(errs, fmt.Errorf("transition workload to failed: %w", err))
	} else {
		r.recordEvent(audit.Event{Type: audit.EventWorkloadFailed, WorkloadID: w.ID(), Reason: reason, Detail: detail})
	}
	return runner.Result{ExitCode: -1, Reason: reason, Detail: detail, CleanupFailed: cleanupFailed, ResourcesRetained: resourcesRetained, TimedOut: reason == ReasonTimeout, Canceled: reason == ReasonCanceled}, errors.Join(errs...)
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
	} else if audit.IsNilSink(auditSink) {
		return nil, fmt.Errorf("configured audit sink must not be nil")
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

type cleanupError struct {
	err               error
	resourcesRetained bool
}

func (e *cleanupError) Error() string { return e.err.Error() }
func (e *cleanupError) Unwrap() error { return e.err }

func retainedResources(err error) bool {
	var cleanup *cleanupError
	return errors.As(err, &cleanup) && cleanup.resourcesRetained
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
	retained := false

	if killFirst {
		if err := group.Kill(); err != nil {
			errs = append(errs, fmt.Errorf("kill workload cgroup: %w", err))
		}
	}

	if err := group.WaitEmpty(cleanupCtx); err != nil {
		errs = append(errs, fmt.Errorf("wait for workload cgroup to become empty: %w", err))
		// Retain allocations and cgroup when live processes cannot be ruled out.
		return &cleanupError{err: errors.Join(errs...), resourcesRetained: true}
	}
	if onEmpty != nil {
		onEmpty() // Counters are final once the cgroup is empty.
	}
	for _, allocation := range allocations {
		if allocation != nil {
			if err := allocation.remove(cleanupCtx); err != nil {
				retained = true
				errs = append(errs, fmt.Errorf("remove rootfs %s: %w", allocation.path, err))
			}
		}
	}

	if err := group.Remove(); err != nil {
		retained = true
		errs = append(errs, fmt.Errorf("remove workload cgroup: %w", err))
	}

	if err := errors.Join(errs...); err != nil {
		return &cleanupError{err: err, resourcesRetained: retained}
	}
	return nil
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

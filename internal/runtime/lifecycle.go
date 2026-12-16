package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/cgroupv2"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// Reasons recorded for terminal states. See the lifecycle design, section 7.
const (
	ReasonPrepareFailed   = "prepare_failed"
	ReasonStartupTimeout  = "startup_timeout"
	ReasonStartupFailed   = "startup_failed"
	ReasonTimeout         = "timeout"
	ReasonDrainTimeout    = "drain_timeout"
	ReasonCanceled        = "canceled"
	ReasonGuestExited     = "guest_exited" // terminate policy; a normal finish
	ReasonOOMKilled       = "oom_killed"
	ReasonLauncherLost    = "launcher_lost"
	ReasonProtocolError   = "protocol_error"
	ReasonSupervisorError = "supervisor_error"
	ReasonCleanupFailed   = "cleanup_failed"
)

// lifecycle tracks one Task run. Runner hooks and status observations are
// dispatched by Runtime.Run on one event loop. The outcome is classified once,
// after the cgroup is confirmed empty.
type lifecycle struct {
	mu        sync.Mutex
	r         *Runtime
	w         *workload.Workload
	group     cgroupGroup
	sandboxed bool
	terminate bool // on_guest_exit=terminate
	grace     time.Duration

	launcherPID int
	ready       bool

	guestExited           bool
	exitCode              int
	completed             bool // EXIT received (sandbox) or direct run fully drained
	completionWon         bool // EXIT was processed before a late Runner stop hook
	initKilledDescendants bool // reported by PID 1 in EXIT
	groupKilled           bool // successful cgroup.kill after the grace period
	emptied               bool // cgroup confirmed empty or killed during the run

	stopReason           string
	stopEvents           *cgroupv2.MemoryEvents // memory.events when we decided to stop
	stopHadDeathEvidence bool
	stopAncestors        map[string]cgroupv2.MemoryEvents
	finalAncestors       map[string]cgroupv2.MemoryEvents
	stopOnce             sync.Once
	stopErr              error

	supervisorErr  *linux.Failure
	protocolErr    bool
	protocolDetail string
	observations   []observation
}

// time.Now retains its monotonic component for causal ordering within a run.
type observation struct {
	at     time.Time
	reason string
	detail string
}

func (l *lifecycle) record(t audit.EventType, pid int, reason, detail string) {
	l.r.recordEvent(audit.Event{Type: t, WorkloadID: l.w.ID(), PID: pid, Reason: reason, Detail: detail})
}

// started runs when the Runner has started the direct child.
func (l *lifecycle) started(pid int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.launcherPID = pid
	if err := l.w.Transition(workload.StateStarting); err != nil {
		return err
	}
	l.record(audit.EventWorkloadStarting, pid, "", "")
	if l.sandboxed {
		return nil // RUNNING only after kernel-confirmed guest exec.
	}
	return l.runningLocked(pid)
}

// readyConfirmed runs after READY (sandbox only).
func (l *lifecycle) readyConfirmed(pid int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.runningLocked(pid)
}

func (l *lifecycle) runningLocked(pid int) error {
	if err := l.w.Transition(workload.StateRunning); err != nil {
		return err
	}
	l.ready = true
	l.record(audit.EventWorkloadStarted, pid, "", "")
	return nil
}

// guestExitedWithDescendants handles GUEST_EXITED: the guest is gone but
// descendants remain.
func (l *lifecycle) guestExitedWithDescendants(code int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.guestExited, l.exitCode = true, code
	if l.w.State() != workload.StateRunning {
		return // Already stopping: only record the exit code (sticky termination).
	}
	if l.terminate {
		// PID1 stops the descendants itself; this is a normal finish.
		l.beginStopLocked(ReasonGuestExited)
		return
	}
	if err := l.w.Transition(workload.StateDraining); err == nil {
		l.record(audit.EventWorkloadDraining, 0, "", fmt.Sprintf("guest_exit_code=%d", code))
	}
}

// exited handles EXIT: the guest and every descendant are gone.
func (l *lifecycle) exited(code int, descendantsKilled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.guestExited, l.exitCode, l.completed = true, code, true
	l.initKilledDescendants = descendantsKilled
}

// The status pipe may deliver GUEST_EXITED after cgroup.kill returns. Combine
// the evidence once the reader and Runner have both finished. A complete EXIT
// tells us whether PID 1 actually had to kill any descendants.
func (l *lifecycle) descendantsKilled() bool {
	if l.completed {
		return l.initKilledDescendants
	}
	return l.guestExited && l.groupKilled
}

// beginStopLocked moves to STOPPING once; termination is irreversible.
func (l *lifecycle) beginStopLocked(reason string) bool {
	if l.stopReason != "" || l.completed {
		return false
	}
	switch l.w.State() {
	case workload.StateStarting, workload.StateRunning, workload.StateDraining:
	default:
		return false
	}
	if err := l.w.Transition(workload.StateStopping); err != nil {
		return false
	}
	l.stopReason = reason
	l.observations = append(l.observations, observation{at: time.Now(), reason: reason})
	l.captureStopEvidenceLocked(reason)
	l.record(audit.EventWorkloadStopping, 0, reason, "")
	return true
}

// beginTermination orders the Runner's stop request against status messages.
// It returns false when completion won the race and no signal should be sent.
func (l *lifecycle) beginTermination(why runner.TerminationReason) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.completed {
		l.completionWon = true
		return false
	}
	reason := ReasonStartupFailed
	switch why {
	case runner.TerminationTimeout:
		reason = ReasonTimeout
		if l.w.State() == workload.StateDraining {
			reason = ReasonDrainTimeout
		}
	case runner.TerminationStartupTimeout:
		reason = ReasonStartupTimeout
	case runner.TerminationCanceled:
		reason = ReasonCanceled
	}
	l.beginStopLocked(reason)
	return true
}

// stopLauncher runs on the Runner goroutine before it reaps the child.
func (l *lifecycle) stopLauncher() error {
	pid := l.launcherPID
	return l.stopProcesses(func() {
		if pid > 0 && l.r.signal != nil {
			// The Runner has not reaped this child, so the PID is still ours.
			// Sandbox: the launcher forwards SIGTERM to init, which signals the
			// whole PID namespace. Direct: signal the process group.
			target := pid
			if !l.sandboxed {
				target = -pid
			}
			_ = l.r.signal(target, syscall.SIGTERM)
		}
	})
}

// stopProcesses sends SIGTERM via term, waits up to the grace period for the
// cgroup to empty, then kills it.
func (l *lifecycle) stopProcesses(term func()) error {
	l.stopOnce.Do(func() {
		term()
		ctx, cancel := context.WithTimeout(context.Background(), l.grace)
		waitErr := l.group.WaitEmpty(ctx)
		cancel()
		killed := false
		if waitErr != nil {
			if err := l.group.Kill(); err != nil {
				l.stopErr = fmt.Errorf("kill workload cgroup: %w", err)
			} else {
				killed = true
			}
		}
		l.mu.Lock()
		l.emptied = l.stopErr == nil
		l.groupKilled = killed
		l.mu.Unlock()
	})
	return l.stopErr
}

// readStatus only reads the pipe. Every observation is handled by the Run
// event loop, including supervisor failures that must stop a live launcher.
func (l *lifecycle) readStatus(ctx context.Context, session *linux.Session, done chan<- struct{}, post func(func() error) error, stop context.CancelFunc) {
	defer close(done)
	for {
		m, err := session.Next(ctx)
		if ctx.Err() != nil {
			return
		}
		terminal := err != nil || m.Type == linux.MessageExit || m.Type == linux.MessageError
		_ = post(func() error {
			fail := func(reason string, cause error) {
				l.mu.Lock()
				if reason == ReasonProtocolError {
					l.protocolErr = true
					l.protocolDetail = cause.Error()
				}
				l.observations = append(l.observations, observation{at: time.Now(), reason: reason, detail: cause.Error()})
				l.beginStopLocked(reason)
				l.mu.Unlock()
				stop() // Wake Runner; its hook sends TERM before reaping.
			}
			if err != nil {
				reason := ReasonProtocolError
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					reason = ReasonLauncherLost
				}
				fail(reason, err)
				return nil
			}
			switch m.Type {
			case linux.MessageGuestExited:
				if l.guestExited {
					terminal = true
					fail(ReasonProtocolError, errors.New("duplicate GUEST_EXITED"))
				} else {
					l.guestExitedWithDescendants(*m.ExitCode)
				}
			case linux.MessageExit:
				if l.guestExited && l.exitCode != *m.ExitCode {
					fail(ReasonProtocolError, errors.New("EXIT disagrees with GUEST_EXITED"))
				} else {
					l.exited(*m.ExitCode, m.DescendantsKilled)
				}
			case linux.MessageError:
				l.supervisorErr = &linux.Failure{Stage: m.Stage, Reason: m.Reason}
				reason := ReasonSupervisorError
				if m.Stage == "protocol" {
					reason = ReasonProtocolError
				}
				fail(reason, l.supervisorErr)
			default:
				terminal = true
				fail(ReasonProtocolError, fmt.Errorf("unexpected status message %q", m.Type))
			}
			return nil
		})
		if terminal {
			return
		}
	}
}

// drainDirect applies the guest-exit policy in direct mode, where there is no
// PID1: the Runner returns when the direct child exits.
func (l *lifecycle) drainDirect(ctx context.Context, code int) {
	l.mu.Lock()
	l.guestExited, l.exitCode = true, code
	l.mu.Unlock()
	populated, err := l.group.Populated()
	if err != nil || !populated {
		l.mu.Lock()
		l.completed = err == nil
		l.mu.Unlock()
		return
	}
	l.mu.Lock()
	if l.terminate {
		l.beginStopLocked(ReasonGuestExited)
	} else if err := l.w.Transition(workload.StateDraining); err == nil {
		l.record(audit.EventWorkloadDraining, 0, "", fmt.Sprintf("guest_exit_code=%d", code))
	}
	l.mu.Unlock()
	if !l.terminate {
		if err := l.group.WaitEmpty(ctx); err == nil {
			l.mu.Lock()
			l.completed, l.emptied = true, true
			l.mu.Unlock()
			return
		}
		reason := ReasonDrainTimeout
		if errors.Is(ctx.Err(), context.Canceled) {
			reason = ReasonCanceled
		}
		l.mu.Lock()
		l.beginStopLocked(reason)
		l.mu.Unlock()
	}
	_ = l.stopProcesses(func() { l.r.signalGroup(l.group, syscall.SIGTERM) })
}

type outcome struct {
	state  workload.State
	reason string
	detail string
	err    error
}

func oomKilledBetween(a, b cgroupv2.MemoryEvents) bool {
	return b.OOMGroupKill > a.OOMGroupKill || b.OOMKill > a.OOMKill
}

// ancestorMemoryEvidence is optional for test backends and non-Linux groups.
// Missing snapshots must never be interpreted as evidence of a system OOM.
type ancestorMemoryEvidence interface {
	AncestorMemoryEvents() (map[string]cgroupv2.MemoryEvents, error)
	AncestorMemoryBaseline() map[string]cgroupv2.MemoryEvents
}

func (l *lifecycle) ancestorEvents() map[string]cgroupv2.MemoryEvents {
	if group, ok := l.group.(ancestorMemoryEvidence); ok {
		events, err := group.AncestorMemoryEvents()
		if err == nil {
			return events
		}
	}
	return nil
}

func (l *lifecycle) captureStopEvidenceLocked(reason string) {
	// Only deaths already observed when stopping can explain that decision.
	// An unrelated earlier OOM must not replace a later timeout or cancel.
	l.stopHadDeathEvidence = reason == ReasonLauncherLost ||
		(l.guestExited && l.exitCode == 128+int(syscall.SIGKILL))
	if events, err := l.group.MemoryEvents(); err == nil {
		l.stopEvents = &events
	}
	l.stopAncestors = l.ancestorEvents()
}

func (l *lifecycle) oomScope(baseline, final cgroupv2.MemoryEvents, ancestors map[string]cgroupv2.MemoryEvents) string {
	if final.OOM > baseline.OOM {
		return "oom_scope=workload"
	}
	group, ok := l.group.(ancestorMemoryEvidence)
	if !ok || ancestors == nil {
		return "oom_scope=unknown"
	}
	before := group.AncestorMemoryBaseline()
	if before == nil || len(before) != len(ancestors) {
		return "oom_scope=unknown"
	}
	for path, previous := range before {
		current, ok := ancestors[path]
		if !ok || current.OOM < previous.OOM {
			return "oom_scope=unknown"
		}
	}
	for path, previous := range before {
		if ancestors[path].OOM > previous.OOM {
			return "oom_scope=ancestor"
		}
	}
	return "oom_scope=system"
}

// classify decides the outcome from causal evidence, never from a fixed
// priority. final is memory.events read after the cgroup emptied.
func (l *lifecycle) classify(runErr error, launcherCode int, final *cgroupv2.MemoryEvents) outcome {
	l.mu.Lock()
	defer l.mu.Unlock()
	baseline, haveBaseline := l.group.MemoryBaseline()

	if l.stopReason != "" {
		beforeStop := haveBaseline && l.stopEvents != nil && oomKilledBetween(baseline, *l.stopEvents)
		if beforeStop && l.stopHadDeathEvidence {
			return outcome{workload.StateFailed, ReasonOOMKilled, l.oomScope(baseline, *l.stopEvents, l.stopAncestors),
				errors.New("workload was killed by the OOM killer")}
		}
		o := outcome{state: workload.StateFailed, reason: l.stopReason}
		if l.stopReason == ReasonStartupFailed || l.stopReason == ReasonStartupTimeout {
			var failure *linux.Failure
			if errors.As(runErr, &failure) {
				o.detail = "stage=" + failure.Stage
			}
			o.err = runErr
		}
		switch l.stopReason {
		case ReasonLauncherLost:
			o.err = &linux.Failure{Stage: "protocol", Reason: "launcher disappeared before EXIT"}
		case ReasonProtocolError:
			o.detail = joinDetail(o.detail, l.protocolDetail)
			o.err = fmt.Errorf("invalid status message from launcher: %s", l.protocolDetail)
		case ReasonSupervisorError:
			if l.supervisorErr != nil {
				o.err = l.supervisorErr
				o.detail = joinDetail(o.detail, "stage="+l.supervisorErr.Stage)
			} else {
				o.err = errors.New("workload supervisor failed")
			}
		}
		if beforeStop {
			o.detail = joinDetail(o.detail, "oom_before_stop=true")
		}
		if final != nil && l.stopEvents != nil && oomKilledBetween(*l.stopEvents, *final) {
			o.detail = joinDetail(o.detail, "oom_during_stop=true")
		}
		if l.stopReason == ReasonGuestExited {
			o.state = workload.StateFinished
		}
		return o
	}

	// A confirmed killed guest or unexplained supervisor disappearance can
	// be correlated with OOM. A protocol error alone is not death evidence.
	deathObserved := l.guestExited && l.exitCode == 128+int(syscall.SIGKILL)
	deathObserved = deathObserved || (!l.completed && !l.protocolErr && l.supervisorErr == nil)
	if deathObserved && haveBaseline && final != nil && oomKilledBetween(baseline, *final) {
		return outcome{workload.StateFailed, ReasonOOMKilled, l.oomScope(baseline, *final, l.finalAncestors),
			errors.New("workload was killed by the OOM killer")}
	}

	if l.completed && runErr == nil {
		if l.sandboxed && launcherCode != 0 && !l.completionWon {
			return outcome{workload.StateFailed, ReasonProtocolError, "launcher exited abnormally after result",
				errors.New("launcher exited abnormally after result")}
		}
		return outcome{state: workload.StateFinished}
	}

	if l.supervisorErr != nil {
		return outcome{workload.StateFailed, ReasonSupervisorError, "stage=" + l.supervisorErr.Stage, l.supervisorErr}
	}
	if l.protocolErr {
		return outcome{workload.StateFailed, ReasonProtocolError, l.protocolDetail,
			fmt.Errorf("invalid status message from launcher: %s", l.protocolDetail)}
	}
	if !l.ready {
		return outcome{workload.StateFailed, ReasonStartupFailed, "", runErr}
	}
	if !l.sandboxed {
		return outcome{workload.StateFailed, ReasonLauncherLost, "", runErr}
	}
	err := runErr
	if err == nil {
		err = &linux.Failure{Stage: "protocol", Reason: "missing or malformed EXIT"}
	}
	return outcome{workload.StateFailed, ReasonLauncherLost, "", err}
}

func joinDetail(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "," + b
}

// isWaitDelay reports the Runner giving up on output pipes still held by
// descendants after the direct child exited.
func isWaitDelay(err error) bool {
	return errors.Is(err, exec.ErrWaitDelay)
}

func sandboxFailureStage(err error, reason string) string {
	var failure *linux.Failure
	if errors.As(err, &failure) {
		return failure.Stage
	}
	if strings.HasPrefix(reason, "startup") {
		return "execution"
	}
	return reason
}

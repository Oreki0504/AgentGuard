package linux

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

func prctl(option, arg uintptr) error {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, option, arg, 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// Bootstrap must inherit no capability or ability to reacquire it at exec.
// C rechecks all five sets after the fixed Cx transition.
// The caller must keep the OS thread locked through StartProcess: Linux
// capabilities and securebits are thread-local.
func dropMountAuthority() error {
	// Disable root's implicit exec capabilities, and lock that setting.
	if err := prctl(28 /* PR_SET_SECUREBITS */, 3 /* NOROOT | NOROOT_LOCKED */); err != nil {
		return err
	}
	for capability := uintptr(0); capability < 64; capability++ {
		err := prctl(24 /* PR_CAPBSET_DROP */, capability)
		if errors.Is(err, syscall.EINVAL) {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := prctl(47 /* PR_CAP_AMBIENT */, 4 /* CLEAR_ALL */); err != nil {
		return err
	}
	header := struct {
		Version uint32
		PID     int32
	}{Version: 0x20080522}
	data := [2]struct{ Effective, Permitted, Inheritable uint32 }{}
	_, _, errno := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func runInit(c Config, sources []*os.File, bootstrap, status *os.File) int {
	deadline := time.Now().Add(c.StartupTimeout)
	runtime.LockOSThread()
	// Do not unlock: privileged Go runtime threads must never be selected for
	// the guest fork, and /proc/1/fd must not expose the trusted status channel.
	if err := prctl(4 /* PR_SET_DUMPABLE */, 0); err != nil {
		return reportFailure(status, "privilege", "cannot protect init descriptors")
	}
	var relay *loopbackRelay
	if c.Controlled {
		relay = &loopbackRelay{pin: sources[len(sources)-1]}
		sources = sources[:len(sources)-1]
		defer relay.close()
	}
	if err := prepareProfileRootfs(c, sources, bootstrap, relay); err != nil {
		return reportFailure(
			status,
			"rootfs",
			"cannot establish guest filesystem",
		)
	}
	contract, err := newBootstrapConfig(c, "/tmp")
	if err != nil {
		return reportFailure(status, "config", "cannot create bootstrap contract")
	}
	defer contract.Close()
	if err := dropMountAuthority(); err != nil {
		return reportFailure(status, "privilege", "cannot remove mount authority")
	}
	if relay != nil {
		relay.start()
	}
	signals := launcherSignals(true)
	process, err := os.StartProcess(bootstrapEntry, []string{bootstrapEntry}, &os.ProcAttr{
		Dir: "/", Env: []string{},
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, contract},
		Sys:   &syscall.SysProcAttr{Setpgid: true, Ptrace: true},
	})
	if err != nil {
		return reportFailure(status, "exec", "cannot start traced bootstrap")
	}
	pid := process.Pid
	// wait4 below is the sole reaper, including adopted children.
	_ = process.Release()
	if err := closeVerified(contract); err != nil {
		return reportFailure(status, "config", "cannot close parent bootstrap contract")
	}
	if err := confirmGuestReady(pid, deadline, signals, status, kernelTraceOps()); err != nil {
		return reportFailure(status, "exec", "cannot confirm and resume Guest exec")
	}
	return reapGuest(pid, status, signals, newDrainPolicy(c))
}

// drainPolicy controls what PID1 does when the guest exits while
// descendants are still alive.
type drainPolicy struct {
	// terminate stops leftover descendants (SIGTERM, then SIGKILL after
	// grace). Otherwise PID1 waits for them; the Runtime's deadline bounds
	// the wait from outside.
	terminate bool
	grace     time.Duration
	kill      func(pid int, sig syscall.Signal) error
	now       func() time.Time
}

func newDrainPolicy(c Config) drainPolicy {
	return drainPolicy{
		terminate: c.OnGuestExit == "terminate",
		grace:     c.TerminationGrace,
		kill:      syscall.Kill,
		now:       time.Now,
	}
}

// signalAll signals every process in this PID namespace except PID1. ESRCH
// only means nothing is left.
func (p drainPolicy) signalAll(sig syscall.Signal) error {
	if os.Getpid() != 1 {
		// Outside a PID namespace kill(-1) reaches every process of this user.
		return errors.New("refusing to signal all processes outside a PID namespace")
	}
	if err := p.kill(-1, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// Shared by the existing PID1 path and the confined exec-evidence test. This
// remains the sole wait4 reaper after startup, including adopted descendants.
//
// When the guest exits and wait4 reports no remaining children, PID1 sends
// EXIT immediately. If descendants remain, it sends GUEST_EXITED once and
// then either keeps reaping until they exit (wait) or stops them (terminate),
// finally sending EXIT. ECHILD proves the namespace is empty: an exiting
// process's children are reparented to PID1 before it becomes a zombie, and
// that zombie stays PID1's child until reaped.
func reapGuest(pid int, status *os.File, signals <-chan os.Signal, policy drainPolicy) int {
	return reapGuestWithSignal(pid, status, signals, policy, policy.signalAll)
}

// reapGuestWithSignal also permits subreaper tests to signal only their own
// child process group without requiring a PID namespace.
func reapGuestWithSignal(pid int, status *os.File, signals <-chan os.Signal, policy drainPolicy, signalAll func(syscall.Signal) error) int {
	mainExited := false
	announced := false
	descendantsKilled := false
	var killAt time.Time
	killSent := false
	code := 0
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		for {
			var ws syscall.WaitStatus
			child, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.ECHILD) {
				if !mainExited {
					return reportFailure(status, "init", "lost main process status")
				}
				if err := WriteMessage(status, Message{Version: Version, Type: MessageExit,
					ExitCode: &code, DescendantsKilled: descendantsKilled}); err != nil {
					return 125
				}
				return 0
			}
			if err != nil {
				return reportFailure(status, "init", "child reaping failed")
			}
			if child == 0 {
				break
			}
			if child == pid {
				mainExited = true
				code = ws.ExitStatus()
				if ws.Signaled() {
					code = 128 + int(ws.Signal())
				}
			}
		}
		if mainExited && !announced {
			// The guest is gone but descendants remain.
			announced = true
			guestCode := code
			if err := WriteMessage(status, Message{Version: Version, Type: MessageGuestExited, ExitCode: &guestCode}); err != nil {
				return 125
			}
			if policy.terminate {
				if err := signalAll(syscall.SIGTERM); err != nil {
					return reportFailure(status, "init", "cannot stop descendants")
				}
				killAt = policy.now().Add(policy.grace)
			}
		}
		if policy.terminate && announced && !killSent && !policy.now().Before(killAt) {
			if err := signalAll(syscall.SIGKILL); err != nil {
				return reportFailure(status, "init", "cannot kill descendants")
			}
			descendantsKilled = true
			killSent = true
		}
		select {
		case s := <-signals:
			if s != syscall.SIGCHLD && os.Getpid() == 1 {
				// PID namespace limits -1 to this workload and excludes init.
				_ = syscall.Kill(-1, s.(syscall.Signal))
			}
		case <-ticker.C:
		}
	}
}

package linux

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func namespaceAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
}

func reportFailure(status *os.File, stage, reason string) int {
	_ = WriteMessage(status, Message{Version: Version, Type: "ERROR", Stage: stage, Reason: reason})
	return 125
}

// Check the actual attached domain before creating UserNS or preparing rootfs.
// Namespace-local labels alone can conceal an outer stacked profile.
func checkLauncherProfile(readFile func(string) ([]byte, error)) error {
	label, err := readFile("/proc/self/attr/apparmor/current")
	if err != nil || string(label) != "agentguard-launcher (enforce)\n" {
		return &Failure{Stage: "privilege", Reason: "unexpected launcher AppArmor label"}
	}
	for _, name := range []string{".stacked", ".ns_stacked"} {
		data, err := readFile("/sys/kernel/security/apparmor/" + name)
		if err != nil || strings.TrimSpace(string(data)) != "no" {
			return &Failure{Stage: "privilege", Reason: "unexpected launcher AppArmor stacking"}
		}
	}
	return nil
}

// Check each inherited slot before wrapping it or opening replacement files.
// A hole may already have been reused by Go for a close-on-exec descriptor.
func inheritedFDs(first, last int) bool {
	for fd := first; fd <= last; fd++ {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		if errno != 0 || flags&syscall.FD_CLOEXEC != 0 {
			return false
		}
	}
	return true
}

// Both launcher processes call os.Exit immediately after Launch returns.
// Keep the subscription until process exit so a late TERM cannot turn a
// successful EXIT frame into a failed Wait while deferred closes run.
func launcherSignals(isInit bool) <-chan os.Signal {
	signals := make(chan os.Signal, 16)
	watched := []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT}
	if isInit {
		watched = append(watched, syscall.SIGCHLD)
	}
	signal.Notify(signals, watched...)
	return signals
}

// Launch is the only executable entry point. The namespace init has an
// independent status pipe; it never inherits the outer Runtime status FD.
func Launch(args []string) int {
	// Parent-death signals follow the thread that forked the child. Keep the
	// outer launcher on one thread for its whole life so init's PDEATHSIG
	// fires only when this process really exits.
	runtime.LockOSThread()
	isInit := len(args) == 1 && args[0] == "--init"
	// Die with the parent: the Runtime for the outer launcher, the outer
	// launcher for init. Both arm PDEATHSIG themselves after exec because a
	// parent-set signal does not survive: the AppArmor transition into
	// agentguard-launcher makes the exec secure (AT_SECURE), which clears
	// pdeath_signal, and Go's SysProcAttr.Pdeathsig kills a CLONE_NEWPID
	// child outright because it sees getppid() == 0.
	if err := prctl(1 /* PR_SET_PDEATHSIG */, uintptr(syscall.SIGKILL)); err != nil {
		return 125
	}
	if !inheritedFDs(3, 4) {
		return 125
	}
	configFile := os.NewFile(3, "config")
	status := os.NewFile(4, "status")
	defer status.Close()
	defer configFile.Close()
	if err := checkLauncherProfile(os.ReadFile); err != nil {
		return reportFailure(status, "privilege", err.Error())
	}
	var c Config
	if err := readFrame(configFile, &c, MaxConfigSize); err != nil {
		return reportFailure(status, "config", "invalid configuration frame")
	}
	if err := c.Validate(); err != nil {
		return reportFailure(status, "config", "invalid launch configuration")
	}
	sourceCount := len(c.Files) + len(c.directories())
	if c.Controlled {
		sourceCount++
	}
	bootstrapFD := 5 + sourceCount
	lifeline := bootstrapFD + 1
	if !inheritedFDs(5, lifeline) {
		return reportFailure(status, "config", "missing inherited launch descriptor")
	}
	// Go preserves inherited non-CLOEXEC descriptors unless told otherwise.
	// Mark every non-stdio descriptor before either re-exec or guest exec;
	// ExtraFiles below is the only allowlist that can clear CLOEXEC again.
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return reportFailure(status, "config", "cannot inspect inherited descriptors")
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err == nil && fd >= 3 {
			syscall.CloseOnExec(fd)
		}
	}
	sources := make([]*os.File, sourceCount)
	for i := range sources {
		sources[i] = os.NewFile(uintptr(5+i), "source")
		defer sources[i].Close()
	}
	bootstrap := os.NewFile(uintptr(bootstrapFD), "bootstrap")
	defer bootstrap.Close()
	// The lifeline's only writer is the parent. EOF means the parent exited
	// before PDEATHSIG was armed, so nothing would stop this process later.
	if err := checkLifeline(lifeline); err != nil {
		return reportFailure(status, "namespace", "parent exited during launcher startup")
	}
	// Bind the supplied handle to the fixed installed source in both outer
	// and init processes. No caller-selected image may use the Cx entry.
	installed, err := openSource(BootstrapPath, false)
	if err != nil {
		return reportFailure(status, "config", "cannot inspect installed bootstrap")
	}
	providedInfo, providedErr := bootstrap.Stat()
	installedInfo, installedErr := installed.Stat()
	installed.Close()
	if providedErr != nil || installedErr != nil || !os.SameFile(providedInfo, installedInfo) {
		return reportFailure(status, "config", "bootstrap source identity mismatch")
	}
	if isInit {
		if err := closeVerified(configFile); err != nil {
			return reportFailure(status, "config", "cannot close host configuration")
		}
		if os.Getpid() != 1 {
			return reportFailure(status, "namespace", "init must be namespace PID 1")
		}
		return runInit(c, sources, bootstrap, status)
	}
	if len(args) != 0 {
		return reportFailure(status, "config", "unexpected launcher argument")
	}
	if err := ValidateTrustedExecutable(BootstrapPath); err != nil {
		return reportFailure(status, "config", "untrusted installed bootstrap")
	}
	if _, err := configFile.Seek(0, io.SeekStart); err != nil {
		return reportFailure(status, "config", "cannot rewind config")
	}
	exe, err := os.Executable()
	if err != nil {
		return reportFailure(status, "namespace", "cannot resolve launcher")
	}
	childRead, childWrite, err := os.Pipe()
	if err != nil {
		return reportFailure(status, "namespace", "cannot create init channel")
	}
	defer childRead.Close()
	defer childWrite.Close()
	// lifeWrite stays open (and close-on-exec) for this process's lifetime.
	lifeRead, lifeWrite, err := os.Pipe()
	if err != nil {
		return reportFailure(status, "namespace", "cannot create init lifeline")
	}
	defer lifeWrite.Close()
	cmd := exec.Command(exe, "--init")
	cmd.Env = []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = append(append([]*os.File{configFile, childWrite}, sources...), bootstrap, lifeRead)
	cmd.SysProcAttr = namespaceAttributes()
	signals := launcherSignals(false)
	if err := cmd.Start(); err != nil {
		return reportFailure(status, "namespace", "cannot start namespace init")
	}
	childWrite.Close()
	lifeRead.Close()
	configFile.Close()
	bootstrap.Close()
	for _, f := range sources {
		f.Close()
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case s := <-signals:
				_ = cmd.Process.Signal(s)
			case <-done:
				return
			}
		}
	}()
	// Runner imposes the startup deadline and kills the entire cgroup on any
	// failure. Closing this pipe on child death yields an immediate failure.
	ready, err := ReadMessage(childRead)
	if err != nil || (ready.Type != "READY" && ready.Type != "ERROR") {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return reportFailure(status, "protocol", "init exited before READY or sent invalid status")
	}
	if err := WriteMessage(status, ready); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 125
	}
	if ready.Type == "ERROR" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 125
	}
	// Forward GUEST_EXITED (at most once) until EXIT or ERROR.
	result, readErr := ReadMessage(childRead)
	if readErr == nil && result.Type == MessageGuestExited {
		if err := WriteMessage(status, result); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return 125
		}
		result, readErr = ReadMessage(childRead)
	}
	if readErr != nil || (result.Type != MessageExit && result.Type != MessageError) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return reportFailure(status, "init", "init exited without a valid result")
	}
	waitErr := cmd.Wait()
	if result.Type == "ERROR" {
		_ = WriteMessage(status, result)
		return 125
	}
	if waitErr != nil {
		return reportFailure(status, "init", "init did not terminate normally")
	}
	if err := WriteMessage(status, result); err != nil {
		return 125
	}
	return 0 // The actual command's status is carried by EXIT, never guessed.
}

// checkLifeline reports an error if every writer of the pipe at fd has
// closed it, i.e. the outer launcher has exited.
func checkLifeline(fd int) error {
	if err := syscall.SetNonblock(fd, true); err != nil {
		return err
	}
	var buf [1]byte
	for {
		n, err := syscall.Read(fd, buf[:])
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EAGAIN):
			return syscall.Close(fd) // Writer alive; PDEATHSIG covers the rest.
		case err != nil:
			return err
		case n == 0:
			return errors.New("lifeline closed")
		default:
			return errors.New("unexpected lifeline data")
		}
	}
}

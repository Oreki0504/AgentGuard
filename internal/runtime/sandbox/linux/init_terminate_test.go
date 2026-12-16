package linux

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// The helper owns a process group and acts as its subreaper. Only that group
// receives signals, so these tests exercise the real reaper without PID1.
func TestReapTerminateHelper(t *testing.T) {
	mode := os.Getenv("AGENTGUARD_TERMINATE_HELPER")
	if mode == "" {
		return
	}
	if err := prctl(36 /* PR_SET_CHILD_SUBREAPER */, 1); err != nil {
		os.Exit(91)
	}
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, syscall.SIGCHLD)
	script := "sleep 10 & exit 3"
	if mode == "force" {
		script = "trap '' TERM; sleep 10 & exit 3"
	}
	guest := exec.Command("/bin/sh", "-c", script)
	guest.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := guest.Start(); err != nil {
		os.Exit(92)
	}
	pid := guest.Process.Pid
	_ = guest.Process.Release()
	policy := drainPolicy{terminate: true, grace: 100 * time.Millisecond, now: time.Now}
	signalGroup := func(sig syscall.Signal) error {
		err := syscall.Kill(-pid, sig)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	os.Exit(reapGuestWithSignal(pid, os.Stdout, signals, policy, signalGroup))
}

func TestReapTerminateMarksOnlyForcedDescendants(t *testing.T) {
	for _, mode := range []string{"graceful", "force"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestReapTerminateHelper$")
			cmd.Env = append(os.Environ(), "AGENTGUARD_TERMINATE_HELPER="+mode)
			start := time.Now()
			out, err := cmd.Output()
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("reaper: %v (%q)", err, out)
			}
			r := bytes.NewReader(out)
			guest, err := ReadMessage(r)
			if err != nil || guest.Type != MessageGuestExited || guest.ExitCode == nil || *guest.ExitCode != 3 {
				t.Fatalf("guest message=%+v error=%v", guest, err)
			}
			final, err := ReadMessage(r)
			if err != nil || final.Type != MessageExit || final.ExitCode == nil || *final.ExitCode != 3 || final.DescendantsKilled != (mode == "force") || r.Len() != 0 {
				t.Fatalf("final message=%+v error=%v trailing=%d", final, err, r.Len())
			}
			if mode == "force" && elapsed < 100*time.Millisecond {
				t.Fatalf("forced descendants did not receive grace: %v", elapsed)
			}
			if elapsed > 3*time.Second {
				t.Fatalf("termination exceeded one grace period: %v", elapsed)
			}
		})
	}
}

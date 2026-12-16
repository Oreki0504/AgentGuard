package linux

import (
	"bytes"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// TestReapGuestHelper runs reapGuest in a child process that is a child
// subreaper, standing in for namespace PID1. Status frames go to stdout.
func TestReapGuestHelper(t *testing.T) {
	mode := os.Getenv("AGENTGUARD_REAP_HELPER")
	if mode == "" {
		return
	}
	if err := prctl(36 /* PR_SET_CHILD_SUBREAPER */, 1); err != nil {
		os.Exit(91)
	}
	signals := launcherSignals(true)
	script := "exit 4"
	if mode != "none" && mode != "late-term" {
		// The guest exits 3 while a background descendant keeps running.
		script = "sleep 0.3 & exit 3"
	}
	guest := exec.Command("/bin/sh", "-c", script)
	if err := guest.Start(); err != nil {
		os.Exit(92)
	}
	policy := drainPolicy{terminate: mode == "terminate", grace: 100 * time.Millisecond, kill: syscall.Kill, now: time.Now}
	code := reapGuest(guest.Process.Pid, os.Stdout, signals, policy)
	if mode == "late-term" && code == 0 {
		// EXIT has been written. Deliver a signal in the window before
		// os.Exit and wait for actual delivery, allowing a pending SIGCHLD.
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			os.Exit(93)
		}
		timeout := time.After(2 * time.Second)
		for {
			select {
			case sig := <-signals:
				if sig == syscall.SIGTERM {
					os.Exit(0)
				}
			case <-timeout:
				os.Exit(94)
			}
		}
	}
	os.Exit(code)
}

func runReapHelper(t *testing.T, mode string) ([]Message, time.Duration, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestReapGuestHelper$")
	cmd.Env = append(os.Environ(), "AGENTGUARD_REAP_HELPER="+mode)
	start := time.Now()
	out, err := cmd.Output()
	elapsed := time.Since(start)
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	var messages []Message
	r := bytes.NewReader(out)
	for r.Len() > 0 {
		m, err := ReadMessage(r)
		if err != nil {
			t.Fatalf("status stream: %v (raw %q)", err, out)
		}
		messages = append(messages, m)
	}
	return messages, elapsed, code
}

func TestReapGuestExitsDirectlyWithoutDescendants(t *testing.T) {
	for _, mode := range []string{"none", "late-term"} {
		messages, _, code := runReapHelper(t, mode)
		if code != 0 || len(messages) != 1 || messages[0].Type != MessageExit || *messages[0].ExitCode != 4 {
			t.Fatalf("mode=%s code=%d messages=%+v", mode, code, messages)
		}
	}
}

func TestInheritedLauncherFDs(t *testing.T) {
	if mode := os.Getenv("AGENTGUARD_FD_TEST"); mode != "" {
		// 3,4 are config/status, 5 is a source, 6 is Bootstrap, 7 is life.
		if !inheritedFDs(3, 4) || !inheritedFDs(7, 7) || inheritedFDs(5, 7) != (mode == "full") {
			t.Fatalf("wrong descriptor validation in %s", mode)
		}
		if mode == "full" {
			syscall.CloseOnExec(6)
			if inheritedFDs(5, 7) {
				t.Fatal("accepted a close-on-exec slot as inherited")
			}
			if err := syscall.Close(5); err != nil || inheritedFDs(5, 5) {
				t.Fatalf("closed source slot: %v", err)
			}
		}
		return
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, mode := range []string{"full", "missing-bootstrap"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestInheritedLauncherFDs$")
		cmd.Env = append(os.Environ(), "AGENTGUARD_FD_TEST="+mode)
		cmd.ExtraFiles = []*os.File{f, f, f, f, f}
		if mode == "missing-bootstrap" {
			cmd.ExtraFiles[3] = nil
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", mode, err, out)
		}
	}
}

func TestReapGuestDrainsDescendants(t *testing.T) {
	messages, elapsed, code := runReapHelper(t, "wait")
	if code != 0 || len(messages) != 2 {
		t.Fatalf("code=%d messages=%+v", code, messages)
	}
	if messages[0].Type != MessageGuestExited || *messages[0].ExitCode != 3 {
		t.Fatalf("first message = %+v", messages[0])
	}
	if messages[1].Type != MessageExit || *messages[1].ExitCode != 3 || messages[1].DescendantsKilled {
		t.Fatalf("final message = %+v", messages[1])
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("EXIT before the descendant finished: %v", elapsed)
	}
}

// kill(-1) outside a PID namespace would reach every process of this user.
// The terminate policy must refuse instead of signaling.
func TestTerminatePolicyRefusesOutsidePIDNamespace(t *testing.T) {
	messages, _, code := runReapHelper(t, "terminate")
	if code != 125 || len(messages) != 2 || messages[0].Type != MessageGuestExited ||
		messages[1].Type != MessageError || messages[1].Reason != "cannot stop descendants" {
		t.Fatalf("code=%d messages=%+v", code, messages)
	}
}

func TestCheckLifeline(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	fd, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if err := checkLifeline(fd); err != nil {
		t.Fatalf("live writer reported dead: %v", err)
	}

	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w2.Close()
	fd2, err := syscall.Dup(int(r2.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	r2.Close()
	defer syscall.Close(fd2)
	if err := checkLifeline(fd2); err == nil {
		t.Fatal("closed lifeline reported alive")
	}
}

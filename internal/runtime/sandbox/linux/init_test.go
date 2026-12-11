package linux

import (
	"bytes"
	"os"
	"os/exec"
	"os/signal"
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
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, syscall.SIGCHLD)
	script := "exit 4"
	if mode != "none" {
		// The guest exits 3 while a background descendant keeps running.
		script = "sleep 0.3 & exit 3"
	}
	guest := exec.Command("/bin/sh", "-c", script)
	if err := guest.Start(); err != nil {
		os.Exit(92)
	}
	policy := drainPolicy{terminate: mode == "terminate", grace: 100 * time.Millisecond, kill: syscall.Kill, now: time.Now}
	os.Exit(reapGuest(guest.Process.Pid, os.Stdout, signals, policy))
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
	messages, _, code := runReapHelper(t, "none")
	if code != 0 || len(messages) != 1 || messages[0].Type != MessageExit || *messages[0].ExitCode != 4 {
		t.Fatalf("code=%d messages=%+v", code, messages)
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

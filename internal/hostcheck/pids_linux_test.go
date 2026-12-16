package hostcheck

import (
	"strings"
	"testing"
)

func TestPIDHeadroomCountsOnlyRecyclableIDs(t *testing.T) {
	h := newFakeHost(t)
	h.write("/proc/sys/kernel/pid_max", "512\n")
	// A live thread can have an ID above a recently lowered pid_max.
	// A process leader's PID is counted only once via its task directory.
	for _, path := range []string{"1/task/1", "300/task/300", "300/task/511", "701/task/701", "701/task/512", "701/task/399"} {
		h.mkdir("/proc/" + path)
	}
	a, err := ProbeAvailability(h.env, scope)
	if err != nil || a.PIDs.Value != 512-300-3 || !strings.Contains(a.PIDs.Source, "pid_max") {
		t.Fatalf("available = %+v, error = %v", a.PIDs, err)
	}
}

func TestPIDHeadroomUsesRealUIDAndThreads(t *testing.T) {
	h := newFakeHost(t)
	h.write("/proc/self/limits", "Max processes 24 512 processes\n")
	h.write("/proc/self/status", "Uid:\t1000\t0\t0\t0\nCapEff:\t0000\n")
	h.write("/proc/301/status", "Uid:\t1000\t0\t0\t0\nThreads:\t6\n")
	h.write("/proc/302/status", "Uid:\t1000\t1000\t1000\t1000\nThreads:\t4\n")
	h.write("/proc/303/status", "Uid:\t1001\t1000\t1000\t1000\nThreads:\t40\n")
	h.mkdir("/proc/304") // disappeared mid-scan
	h.write(slice+"/pids.max", "1000\n")
	h.write(slice+"/pids.current", "980\n")
	c, err := ProbeCapacity(h.env, scope)
	if err != nil || c.Check(DefaultMinimum) != nil {
		t.Fatalf("dynamic PID headroom affected startup: %+v, %v", c.PIDs, err)
	}
	a, err := ProbeAvailability(h.env, scope)
	if err != nil || a.PIDs.Value != 14 || !strings.Contains(a.PIDs.Source, "RLIMIT_NPROC") {
		t.Fatalf("available = %+v, error = %v", a.PIDs, err)
	}
	h.write("/proc/self/limits", "Max processes 8 512 processes\n")
	a, err = ProbeAvailability(h.env, scope)
	if err != nil || a.PIDs.Value != 0 {
		t.Fatalf("exhausted user limit = %+v, error = %v", a.PIDs, err)
	}
}

func TestPIDHeadroomNoPressure(t *testing.T) {
	h := newFakeHost(t)
	h.write("/proc/self/limits", "Max processes 1000 1000 processes\n")
	a, err := ProbeAvailability(h.env, scope)
	// Even if all 400 threads belong to the caller, there is ample room.
	if err != nil || a.PIDs.Value != 600 || !strings.Contains(a.PIDs.Source, "conservative estimate") {
		t.Fatalf("available = %+v, error = %v", a.PIDs, err)
	}
}

func TestNprocExemptions(t *testing.T) {
	h := newFakeHost(t)
	h.write("/proc/self/limits", "Max processes 1 2 processes\n")
	h.write("/proc/self/uid_map", "         0          0 4294967295\n")
	for _, status := range []string{
		"Uid: 0\nCapEff: 0\n",
		"Uid: 1000\nCapEff: 00200000\n", // CAP_SYS_ADMIN
		"Uid: 1000\nCapEff: 01000000\n", // CAP_SYS_RESOURCE
	} {
		h.write("/proc/self/status", status)
		a, err := ProbeAvailability(h.env, scope)
		if err != nil || a.PIDs.Value != 59600 {
			t.Errorf("status %q: available = %+v, error = %v", status, a.PIDs, err)
		}
	}
	h.write("/proc/self/uid_map", "0 1000 1\n")
	h.write("/proc/self/status", "Uid: 0\nCapEff: 01000000\n")
	h.write("/proc/100/status", "Uid: 0\nThreads: 1\n")
	a, err := ProbeAvailability(h.env, scope)
	if err != nil || a.PIDs.Value != 0 {
		t.Fatalf("remapped root was exempt: %+v, error = %v", a.PIDs, err)
	}
}

func TestPIDHeadroomRejectsUnreadableSelfLimits(t *testing.T) {
	h := newFakeHost(t)
	for _, data := range []string{"", "Max processes invalid 10 processes\n"} {
		h.write("/proc/self/limits", data)
		if _, err := ProbeAvailability(h.env, scope); err == nil {
			t.Fatalf("accepted invalid self limits %q", data)
		}
	}
}

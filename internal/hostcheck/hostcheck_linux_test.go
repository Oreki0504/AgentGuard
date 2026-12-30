package hostcheck

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const gib = 1 << 30

// fakeHost builds a minimal /proc and /sys/fs/cgroup tree under a temp root.
type fakeHost struct {
	t    *testing.T
	root string
	env  Env
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	root := t.TempDir()
	h := &fakeHost{t: t, root: root}
	h.env = Env{
		Root:           root,
		Affinity:       func() (int, error) { return 8, nil },
		FilesystemType: func(string) (int64, error) { return cgroup2SuperMagic, nil },
	}
	h.write("/proc/meminfo", "MemTotal:       8388608 kB\nMemFree:        1000 kB\nMemAvailable:   6291456 kB\n")
	h.write("/proc/sys/kernel/pid_max", "4194304\n")
	h.write("/proc/sys/kernel/threads-max", "60000\n")
	h.write("/proc/loadavg", "0.10 0.20 0.30 2/400 12345\n")
	h.write("/proc/self/limits", "Max processes             unlimited            unlimited            processes\n")
	h.write("/proc/self/status", "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n")
	h.write("/proc/self/cgroup", "0::/user.slice/user-1000.slice/run-1.scope\n")
	h.write("/sys/fs/cgroup/cpuset.cpus.effective", "0-7\n")
	h.mkdir("/sys/fs/cgroup/user.slice/user-1000.slice/run-1.scope")
	return h
}

func (h *fakeHost) write(hostPath, content string) {
	h.t.Helper()
	full := filepath.Join(h.root, hostPath)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *fakeHost) mkdir(hostPath string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Join(h.root, hostPath), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

const (
	scope = "/sys/fs/cgroup/user.slice/user-1000.slice/run-1.scope"
	slice = "/sys/fs/cgroup/user.slice/user-1000.slice"
)

func TestProbeCapacityUsesMemTotalWithoutCgroupLimits(t *testing.T) {
	h := newFakeHost(t)
	h.write(scope+"/memory.max", "max\n")
	c, err := ProbeCapacity(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if c.MemoryBytes.Value != 8*gib || c.MemoryBytes.Source != "/proc/meminfo" {
		t.Fatalf("memory = %+v", c.MemoryBytes)
	}
	if c.CPUs.Value != 8 || c.PIDs.Value != 60000 || c.PIDs.Source != "/proc/sys/kernel/threads-max" {
		t.Fatalf("cpu=%+v pids=%+v", c.CPUs, c.PIDs)
	}
	if err := c.Check(DefaultMinimum); err != nil {
		t.Fatalf("8 GiB host must pass: %v", err)
	}
}

func TestProbeCapacityTakesStrictestAncestor(t *testing.T) {
	h := newFakeHost(t)
	h.write(scope+"/memory.max", "6442450944\n") // 6 GiB on the scope
	h.write(slice+"/memory.max", "1073741824\n") // 1 GiB on the parent
	h.write(scope+"/pids.max", "max\n")
	h.write(slice+"/pids.max", "127\n")
	h.write(slice+"/cpu.max", "50000 100000\n")
	c, err := ProbeCapacity(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if c.MemoryBytes.Value != gib || c.MemoryBytes.Source != slice+"/memory.max" {
		t.Fatalf("memory = %+v", c.MemoryBytes)
	}
	if c.PIDs.Value != 127 || c.PIDs.Source != slice+"/pids.max" {
		t.Fatalf("pids = %+v", c.PIDs)
	}
	if c.CPUs.Value != 0.5 || c.CPUs.Source != slice+"/cpu.max" {
		t.Fatalf("cpu = %+v", c.CPUs)
	}
	var insufficient *InsufficientError
	if err := c.Check(DefaultMinimum); !errors.As(err, &insufficient) || len(insufficient.Shortfalls) != 3 {
		t.Fatalf("expected memory, cpu and pids shortfalls, got %v", err)
	}
	msg := c.Check(DefaultMinimum).Error()
	for _, want := range []string{"memory 1.0 GiB < 2 GB", "cpu 0.5 vCPU < 1 vCPU", "pids 127 < 128", slice + "/memory.max"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q missing %q", msg, want)
		}
	}
}

func TestProbeCapacityCPUAffinityAndCpuset(t *testing.T) {
	h := newFakeHost(t)
	h.write(scope+"/cpuset.cpus.effective", "0-1,4\n")
	c, err := ProbeCapacity(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if c.CPUs.Value != 3 || c.CPUs.Source != scope+"/cpuset.cpus.effective" {
		t.Fatalf("cpuset should limit CPUs: %+v", c.CPUs)
	}
	h.env.Affinity = func() (int, error) { return 2, nil }
	c, err = ProbeCapacity(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if c.CPUs.Value != 2 || c.CPUs.Source != "sched_getaffinity" {
		t.Fatalf("affinity should limit CPUs: %+v", c.CPUs)
	}
}

func TestProbeCapacityWarnsOnMemoryHigh(t *testing.T) {
	h := newFakeHost(t)
	h.write(slice+"/memory.high", "1073741824\n")
	c, err := ProbeCapacity(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "memory.high") {
		t.Fatalf("warnings = %v", c.Warnings)
	}
	if c.MemoryBytes.Value != 8*gib {
		t.Fatal("memory.high must not be treated as a hard limit")
	}
}

func TestProbeCapacityRejectsNonCgroup2(t *testing.T) {
	h := newFakeHost(t)
	h.env.FilesystemType = func(string) (int64, error) { return 0x01021994, nil } // tmpfs
	if _, err := ProbeCapacity(h.env, scope); err == nil || !strings.Contains(err.Error(), "not cgroup v2") {
		t.Fatalf("err = %v", err)
	}
}

func TestProbeCapacityRejectsMalformedControlFile(t *testing.T) {
	h := newFakeHost(t)
	h.write(scope+"/memory.max", "lots\n")
	if _, err := ProbeCapacity(h.env, scope); err == nil {
		t.Fatal("malformed memory.max must fail closed")
	}
}

// Rule three: low current availability never fails the startup check.
func TestLowAvailabilityDoesNotFailCapacityCheck(t *testing.T) {
	h := newFakeHost(t)
	h.write("/proc/meminfo", "MemTotal:       8388608 kB\nMemAvailable:   102400 kB\n")
	c, err := ProbeCapacity(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(DefaultMinimum); err != nil {
		t.Fatalf("startup check must ignore MemAvailable: %v", err)
	}
	a, err := ProbeAvailability(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if a.MemoryBytes.Value != 100<<20 {
		t.Fatalf("availability = %+v", a.MemoryBytes)
	}
}

func TestNominalTwoGBHostPasses(t *testing.T) {
	h := newFakeHost(t)
	h.write("/proc/meminfo", "MemTotal:       1950000 kB\nMemAvailable:   1200000 kB\n")
	h.write(slice+"/memory.max", "1879048192\n") // exactly 1.75 GiB
	h.write(slice+"/cpu.max", "100000 100000\n")
	h.write(slice+"/pids.max", "128\n")
	c, err := ProbeCapacity(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(DefaultMinimum); err != nil {
		t.Fatalf("a nominal 2 GB host must pass: %v", err)
	}
	if got := FormatBytes(c.MemoryBytes.Value); got != "1.75 GiB" {
		t.Fatalf("rounded the effective minimum to %s", got)
	}
	for _, field := range []*Limit{&c.MemoryBytes, &c.CPUs, &c.PIDs} {
		field.Value--
		if err := c.Check(DefaultMinimum); err == nil {
			t.Errorf("accepted shortfall in %s", field.Source)
		} else if field == &c.MemoryBytes && !strings.Contains(err.Error(), "short by 1 B") {
			t.Errorf("lost exact memory shortfall: %v", err)
		}
		field.Value++
	}
}

func TestProbeAvailabilityUsesCgroupHeadroom(t *testing.T) {
	h := newFakeHost(t)
	h.write(slice+"/memory.max", "4294967296\n")     // 4 GiB
	h.write(slice+"/memory.current", "3758096384\n") // 3.5 GiB used
	h.write(slice+"/memory.stat", "anon 1\ninactive_file 268435456\n")
	h.write(slice+"/pids.max", "1000\n")
	h.write(slice+"/pids.current", "990\n")
	a, err := ProbeAvailability(h.env, scope)
	if err != nil {
		t.Fatal(err)
	}
	// 4 GiB - 3.5 GiB + 256 MiB reclaimable = 768 MiB.
	if a.MemoryBytes.Value != 768<<20 || a.MemoryBytes.Source != slice+"/memory.max" {
		t.Fatalf("memory availability = %+v", a.MemoryBytes)
	}
	if a.PIDs.Value != 10 || a.PIDs.Source != slice+"/pids.max" {
		t.Fatalf("pids availability = %+v", a.PIDs)
	}
}

func TestResolveCgroupRoot(t *testing.T) {
	h := newFakeHost(t)
	got, err := ResolveCgroupRoot(h.env, "")
	if err != nil || got != scope {
		t.Fatalf("own cgroup = %q, %v", got, err)
	}
	for _, bad := range []string{"relative", "/sys/fs/cgroup/../etc", "/tmp/x", "/sys/fs/cgroup2"} {
		if _, err := ResolveCgroupRoot(h.env, bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
	if got, err := ResolveCgroupRoot(h.env, scope); err != nil || got != scope {
		t.Fatalf("configured = %q, %v", got, err)
	}
}

func TestCountCPUList(t *testing.T) {
	for list, want := range map[string]int{"0": 1, "0-3": 4, "0-1,4": 3, "0-3,8-11,15": 9} {
		if got, err := countCPUList(list); err != nil || got != want {
			t.Fatalf("%q = %d, %v; want %d", list, got, err, want)
		}
	}
	for _, bad := range []string{"a", "3-1", "-1"} {
		if _, err := countCPUList(bad); err == nil {
			t.Fatalf("%q must fail", bad)
		}
	}
}

// Smoke test against the real host. It asserts sanity, not specific values.
func TestRealHostSmoke(t *testing.T) {
	env := DefaultEnv()
	root, err := ResolveCgroupRoot(env, "")
	if err != nil {
		t.Skipf("no cgroup v2 membership: %v", err)
	}
	c, err := ProbeCapacity(env, root)
	if err != nil {
		if strings.Contains(err.Error(), "not cgroup v2") {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	if c.MemoryBytes.Value <= 0 || c.CPUs.Value <= 0 || c.PIDs.Value <= 0 {
		t.Fatalf("implausible capacity: %+v", c)
	}
	a, err := ProbeAvailability(env, root)
	if err != nil {
		t.Fatal(err)
	}
	if a.MemoryBytes.Value < 0 || a.MemoryBytes.Value > c.MemoryBytes.Value {
		t.Fatalf("availability %+v exceeds capacity %+v", a.MemoryBytes, c.MemoryBytes)
	}
	t.Logf("capacity: memory=%s (%s) cpu=%v (%s) pids=%v (%s) warnings=%v",
		FormatBytes(c.MemoryBytes.Value), c.MemoryBytes.Source, c.CPUs.Value, c.CPUs.Source,
		c.PIDs.Value, c.PIDs.Source, c.Warnings)
	t.Logf("available: memory=%s (%s) pids=%v (%s)",
		FormatBytes(a.MemoryBytes.Value), a.MemoryBytes.Source, a.PIDs.Value, a.PIDs.Source)
}

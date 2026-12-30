package runtime

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

const testGiB = int64(1) << 30

type fakeHost struct {
	capacity     hostcheck.Capacity
	availability hostcheck.Availability
	capacityErr  error
	availErr     error
	availCalls   int
}

func (h *fakeHost) Capacity(string) (hostcheck.Capacity, error) {
	return h.capacity, h.capacityErr
}

func (h *fakeHost) Availability(string) (hostcheck.Availability, error) {
	h.availCalls++
	return h.availability, h.availErr
}

// passingHost is an 8 GiB, 4 vCPU host with plenty of headroom.
func passingHost() *fakeHost {
	return &fakeHost{
		capacity: hostcheck.Capacity{
			MemoryBytes: hostcheck.Limit{Value: float64(8 * testGiB), Source: "/proc/meminfo"},
			CPUs:        hostcheck.Limit{Value: 4, Source: "sched_getaffinity"},
			PIDs:        hostcheck.Limit{Value: 10000, Source: "/sys/fs/cgroup/user.slice/pids.max"},
		},
		availability: hostcheck.Availability{
			MemoryBytes: hostcheck.Limit{Value: float64(6 * testGiB), Source: "/proc/meminfo"},
			PIDs:        hostcheck.Limit{Value: 9000, Source: "/sys/fs/cgroup/user.slice/pids.max"},
		},
	}
}

func testGuardWith(h *fakeHost) *guard {
	b, err := resolveBaseline(Baseline{}, h.capacity)
	if err != nil {
		panic(err)
	}
	a, err := resolveAdmission(Admission{}, h.capacity)
	if err != nil {
		panic(err)
	}
	return &guard{cgroupRoot: "/sys/fs/cgroup/test", host: h, baseline: b, admission: a}
}

func testGuard() *guard { return testGuardWith(passingHost()) }

// testSpec fills unset fields with values inside the baseline, so tests that
// predate the baseline keep exercising their original behavior.
func testSpec(s workload.Spec) workload.Spec {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	if s.Resources.MemoryBytes == 0 {
		s.Resources.MemoryBytes = 64 << 20
	}
	if s.Resources.MaxTasks == 0 {
		s.Resources.MaxTasks = MinTasks
	}
	if s.Resources.CPUMilliCores == 0 {
		s.Resources.CPUMilliCores = 500
	}
	return s
}

func TestResolveBaselineDefaults(t *testing.T) {
	b, err := resolveBaseline(Baseline{}, passingHost().capacity)
	if err != nil {
		t.Fatal(err)
	}
	if b.MaxTimeout != time.Hour || b.MaxMemoryBytes != 4*testGiB || b.HostReserveBytes != testGiB ||
		b.MaxTasks != 1024 || b.MaxCPUMilliCores != 4000 {
		t.Fatalf("defaults = %+v", b)
	}

	// A 4 GiB host: max_memory = effective - 1 GiB reserve.
	small := passingHost().capacity
	small.MemoryBytes.Value = float64(4 * testGiB)
	small.PIDs.Value = 600
	b, err = resolveBaseline(Baseline{}, small)
	if err != nil {
		t.Fatal(err)
	}
	if b.MaxMemoryBytes != 3*testGiB || b.MaxTasks != 600 {
		t.Fatalf("small host defaults = %+v", b)
	}
}

func TestAdaptiveLimits(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct{ total, reserve, free, limit int64 }{
		{1792, 512, 256, 1280},
		{2048, 512, 256, 1536},
		{3072, 768, 384, 2304},
		{4096, 1024, 512, 3072},
		{8192, 1024, 512, 4096},
	} {
		c := passingHost().capacity
		c.MemoryBytes.Value = float64(tc.total * mib)
		c.CPUs.Value, c.PIDs.Value = 1, 128
		resolved, err := (Config{}).ResolveLimits(c)
		b := resolved.Baseline
		if err != nil || b.HostReserveBytes != tc.reserve*mib || b.MaxMemoryBytes != tc.limit*mib ||
			b.MaxCPUMilliCores != 1000 || b.MaxTasks != 128 || resolved.Admission.MinFreeMemoryBytes != tc.free*mib {
			t.Fatalf("%d MiB: %+v %v", tc.total, resolved, err)
		}
	}
	cfg := Config{Baseline: Baseline{HostReserveBytes: 640 * mib}, Admission: Admission{MinFreeMemoryBytes: 256 * mib}}
	got, err := cfg.ResolveLimits(passingHost().capacity)
	if err != nil || got.Admission != cfg.Admission || got.Baseline.HostReserveBytes != cfg.Baseline.HostReserveBytes {
		t.Fatal("changed explicit settings", got, err)
	}
}

func TestResolveBaselineRejectsWhatHostCannotHonor(t *testing.T) {
	c := passingHost().capacity
	cases := map[string]Baseline{
		"negative":           {MaxTasks: -1},
		"negative timeout":   {MaxTimeout: -1},
		"timeout over 24h":   {MaxTimeout: 24*time.Hour + 1},
		"reserve too small":  {HostReserveBytes: 256 << 20},
		"memory over usable": {MaxMemoryBytes: 7*testGiB + 1},
		"memory too small":   {MaxMemoryBytes: 32 << 20},
		"tasks below 16":     {MaxTasks: 8},
		"tasks above 1024":   {MaxTasks: 2048},
		"cpu over host":      {MaxCPUMilliCores: 4001},
		"cpu below minimum":  {MaxCPUMilliCores: 5},
		"reserve eats all":   {HostReserveBytes: 8 * testGiB},
	}
	for name, cfg := range cases {
		if _, err := resolveBaseline(cfg, c); err == nil {
			t.Errorf("%s: accepted %+v", name, cfg)
		}
	}
	// Explicit values inside capacity are kept, never lowered.
	b, err := resolveBaseline(Baseline{MaxMemoryBytes: 7 * testGiB, MaxTasks: 512, MaxTimeout: time.Minute}, c)
	if err != nil || b.MaxMemoryBytes != 7*testGiB || b.MaxTasks != 512 || b.MaxTimeout != time.Minute {
		t.Fatalf("b=%+v err=%v", b, err)
	}
	pids := c
	pids.PIDs.Value = 500
	if _, err := resolveBaseline(Baseline{MaxTasks: 600}, pids); err == nil {
		t.Fatal("max_tasks above effective PIDs accepted")
	}
}

func TestResolveAdmission(t *testing.T) {
	a, err := resolveAdmission(Admission{}, passingHost().capacity)
	if err != nil || a.MinFreeMemoryBytes != 512<<20 {
		t.Fatalf("a=%+v err=%v", a, err)
	}
	for _, bad := range []int64{-1, 32 << 20, (256 << 20) - 1} {
		if _, err := resolveAdmission(Admission{MinFreeMemoryBytes: bad}, passingHost().capacity); err == nil {
			t.Fatalf("%d accepted", bad)
		}
	}
}

func TestMemoryLimitDiagnostics(t *testing.T) {
	h := passingHost()
	if _, err := resolveAdmission(Admission{MinFreeMemoryBytes: (256 << 20) - 1}, h.capacity); err == nil ||
		!strings.Contains(err.Error(), "short by 1 B") {
		t.Fatalf("missing one-byte shortfall: %v", err)
	}
	h.availability.MemoryBytes.Value = (768 << 20) - 4096
	a := Admission{MinFreeMemoryBytes: 256 << 20}
	r := workload.ResourceSpec{MemoryBytes: 2 << 30, MinMemoryBytes: 512 << 20}
	if _, err := a.Fit(r, h.availability); err == nil || !strings.Contains(err.Error(), "short by 4.0 KiB") {
		t.Fatalf("missing page shortfall: %v", err)
	}
}

func TestAdmissionPendingMemory(t *testing.T) {
	h := passingHost()
	a := Admission{MinFreeMemoryBytes: 256 << 20}
	r := workload.ResourceSpec{MemoryBytes: 2 << 30, MinMemoryBytes: 512 << 20}
	h.availability.MemoryBytes.Value = 896 << 20
	got, err := a.Probe(h, "/sys/fs/cgroup/test", r, 128<<20)
	if err != nil || got.MemoryBytes != 512<<20 {
		t.Fatalf("exact fit with snapshot: %+v, %v", got, err)
	}
	h.availability.MemoryBytes.Value -= 128 << 20
	got, err = a.Probe(h, "/sys/fs/cgroup/test", r, 0)
	if err != nil || got.MemoryBytes != 512<<20 || h.availCalls != 2 {
		t.Fatalf("fresh sample after import: %+v, %v", got, err)
	}
	h.availability.MemoryBytes.Value--
	if _, err := a.Probe(h, "/sys/fs/cgroup/test", r, 0); err == nil {
		t.Fatal("admitted a command after headroom decreased")
	}
	if _, err := a.Probe(h, "/sys/fs/cgroup/test", r, -1); err == nil {
		t.Fatal("negative snapshot increased headroom")
	}
	h.availability.MemoryBytes.Value = 0
	a.MinFreeMemoryBytes = math.MaxInt64
	if _, err := a.Probe(h, "/sys/fs/cgroup/test", r, 128<<20); err == nil {
		t.Fatal("free floor plus snapshot wrapped into a positive budget")
	}
}

func TestBaselineCheck(t *testing.T) {
	b, _ := resolveBaseline(Baseline{}, passingHost().capacity)
	ok := testSpec(workload.Spec{Command: "/bin/true"})
	if err := b.check(ok); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(*workload.Spec)) workload.Spec { s := ok; f(&s); return s }
	cases := map[string]workload.Spec{
		"timeout":         mutate(func(s *workload.Spec) { s.Timeout = 0 }),
		"timeout max":     mutate(func(s *workload.Spec) { s.Timeout = time.Hour + 1 }),
		"memory":          mutate(func(s *workload.Spec) { s.Resources.MemoryBytes = 0 }),
		"memory max":      mutate(func(s *workload.Spec) { s.Resources.MemoryBytes = 4*testGiB + 1 }),
		"floor too low":   mutate(func(s *workload.Spec) { s.Resources.MinMemoryBytes = 1 }),
		"floor above cap": mutate(func(s *workload.Spec) { s.Resources.MinMemoryBytes = s.Resources.MemoryBytes + 1 }),
		"tasks":           mutate(func(s *workload.Spec) { s.Resources.MaxTasks = 15 }),
		"tasks max":       mutate(func(s *workload.Spec) { s.Resources.MaxTasks = 1025 }),
		"cpu":             mutate(func(s *workload.Spec) { s.Resources.CPUMilliCores = 9 }),
		"cpu max":         mutate(func(s *workload.Spec) { s.Resources.CPUMilliCores = 4001 }),
		"zero timeout":    mutate(func(s *workload.Spec) { s.Timeout = 0; s.Resources = workload.ResourceSpec{} }),
	}
	for name, spec := range cases {
		var rejected *RejectedError
		if err := b.check(spec); !errors.As(err, &rejected) || rejected.Reason != ReasonRejectedBaseline {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	edge := mutate(func(s *workload.Spec) {
		s.Timeout = time.Hour
		s.Resources = workload.ResourceSpec{MemoryBytes: 4 * testGiB, MaxTasks: 1024, CPUMilliCores: 4000}
	})
	if err := b.check(edge); err != nil {
		t.Fatalf("exact limits must pass: %v", err)
	}
	edge.Timeout = 24 * time.Hour
	if err := b.check(edge); err == nil {
		t.Fatal("24h command accepted without a configured ceiling")
	}
	extended, err := resolveBaseline(Baseline{MaxTimeout: 24 * time.Hour}, passingHost().capacity)
	if err != nil {
		t.Fatal(err)
	}
	if err := extended.check(edge); err != nil {
		t.Fatalf("24h command with explicit ceiling: %v", err)
	}
}

func TestNewRefusesHostBelowMinimumBeforeAnythingElse(t *testing.T) {
	h := passingHost()
	h.capacity.MemoryBytes = hostcheck.Limit{Value: float64(testGiB), Source: "/proc/meminfo"}
	// An invalid launcher proves the host check runs first.
	_, err := New(Config{CgroupRoot: "/sys/fs/cgroup/test", Host: h, Sandbox: &SandboxConfig{Launcher: "relative"}})
	var insufficient *hostcheck.InsufficientError
	if !errors.As(err, &insufficient) {
		t.Fatalf("err = %v", err)
	}
	if h.availCalls != 0 {
		t.Fatal("availability must not be probed at startup")
	}
}

func TestNewIgnoresLowAvailability(t *testing.T) {
	h := passingHost()
	h.availability.MemoryBytes.Value = 1 // nearly nothing free right now
	rt, err := New(Config{CgroupRoot: "/sys/fs/cgroup/test", Host: h})
	if err != nil {
		t.Fatalf("startup must not depend on current availability: %v", err)
	}
	if rt.Baseline().MaxMemoryBytes != 4*testGiB {
		t.Fatalf("baseline = %+v", rt.Baseline())
	}
}

func TestNewRejectsBadCgroupRootAndConfig(t *testing.T) {
	if _, err := New(Config{CgroupRoot: "/tmp/not-cgroup", Host: passingHost()}); err == nil {
		t.Fatal("cgroup root outside /sys/fs/cgroup accepted")
	}
	if _, err := New(Config{CgroupRoot: "/sys/fs/cgroup/test", Host: passingHost(),
		Baseline: Baseline{MaxMemoryBytes: 100 * testGiB}}); err == nil || !strings.Contains(err.Error(), "max_memory") {
		t.Fatalf("err = %v", err)
	}
}

func rejectionRuntime(h *fakeHost) (*Runtime, *fakeCgroupBackend, *[]audit.Event, *bool) {
	executed := false
	var events []audit.Event
	rt, backend, _ := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		executed = true
		return runner.Result{}, nil
	})
	rt.guard = testGuardWith(h)
	rt.audit = audit.SinkFunc(func(e audit.Event) { events = append(events, e) })
	return rt, backend, &events, &executed
}

func TestRunRejectsBaselineBeforeCreatingResources(t *testing.T) {
	rt, backend, events, executed := rejectionRuntime(passingHost())
	spec := testSpec(workload.Spec{Command: "/bin/true"})
	spec.Resources.MemoryBytes = 5 * testGiB
	w, err := workload.New("baseline-reject", spec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rt.Run(context.Background(), w)
	var rejected *RejectedError
	if !errors.As(err, &rejected) || rejected.Reason != ReasonRejectedBaseline || rejected.Detail != "memory" {
		t.Fatalf("err = %v", err)
	}
	if backend.created || *executed || w.State() != workload.StateFailed {
		t.Fatalf("created=%v executed=%v state=%s", backend.created, *executed, w.State())
	}
	found := false
	for _, e := range *events {
		if e.Type == audit.EventWorkloadRejected && e.Reason == ReasonRejectedBaseline && e.Detail == "memory" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing workload_rejected event: %+v", *events)
	}
	wantEvents := []audit.EventType{audit.EventWorkloadValidating, audit.EventWorkloadRejected, audit.EventWorkloadFailed}
	if got := eventTypes(*events); !reflect.DeepEqual(got, wantEvents) {
		t.Fatalf("rejection audit sequence = %v, want %v", got, wantEvents)
	}
}

func TestRunAdmission(t *testing.T) {
	cases := map[string]func(*fakeHost){
		"available_memory":     func(h *fakeHost) { h.availability.MemoryBytes.Value = float64(256 << 20) },
		"available_pids":       func(h *fakeHost) { h.availability.PIDs.Value = 10 },
		"availability_unknown": func(h *fakeHost) { h.availErr = errors.New("unreadable") },
	}
	for detail, mutate := range cases {
		t.Run(detail, func(t *testing.T) {
			h := passingHost()
			mutate(h)
			rt, backend, _, executed := rejectionRuntime(h)
			w, _ := workload.New("admission-"+detail, testSpec(workload.Spec{Command: "/bin/true"}))
			_, err := rt.Run(context.Background(), w)
			var rejected *RejectedError
			if !errors.As(err, &rejected) || rejected.Reason != ReasonRejectedAdmission || rejected.Detail != detail {
				t.Fatalf("err = %v", err)
			}
			if backend.created || *executed {
				t.Fatal("rejected workload created resources or executed")
			}
		})
	}

	// An exact request must leave the free-memory floor intact.
	h := passingHost()
	h.availability.MemoryBytes.Value = float64(600 << 20)
	rt, backend, _, executed := rejectionRuntime(h)
	spec := testSpec(workload.Spec{Command: "/bin/true"})
	spec.Resources.MemoryBytes = 2 * testGiB
	w, _ := workload.New("admission-large", spec)
	var rejected *RejectedError
	if _, err := rt.Run(t.Context(), w); !errors.As(err, &rejected) || rejected.Detail != "available_memory" || backend.created || *executed {
		t.Fatalf("oversized exact request admitted or misclassified: %v", err)
	}

	// The same Runtime keeps serving after a rejection.
	h.availability.MemoryBytes.Value = 1
	w2, _ := workload.New("admission-low", testSpec(workload.Spec{Command: "/bin/true"}))
	if _, err := rt.Run(context.Background(), w2); err == nil {
		t.Fatal("expected rejection")
	}
	h.availability.MemoryBytes.Value = float64(6 * testGiB)
	*executed = false
	w3, _ := workload.New("admission-recovered", testSpec(workload.Spec{Command: "/bin/true"}))
	rt.Run(context.Background(), w3)
	if !*executed {
		t.Fatal("runtime must keep serving after a rejection")
	}
}

func TestLiveMemoryFitPerWorkload(t *testing.T) {
	const mib = 1 << 20
	h := passingHost()
	h.capacity.MemoryBytes.Value = float64(2 * testGiB)
	rt, backend, _, executed := rejectionRuntime(h)
	spec := testSpec(workload.Spec{Command: "/bin/true"})
	spec.Resources.MemoryBytes = 1536 * mib
	spec.Resources.MinMemoryBytes = 512 * mib
	for i, tc := range []struct{ available, granted int64 }{
		{1800 * mib, 1536 * mib},
		{300 * mib, 0}, // Only 44 MiB beyond the free-memory floor.
		{768*mib - 1, 0},
		{768 * mib, 512 * mib},
		{1024*mib + 1, 768 * mib},
		{2048 * mib, 1536 * mib},
	} {
		h.availability.MemoryBytes.Value = float64(tc.available)
		backend.created, *executed = false, false
		w, err := workload.New("adaptive", spec)
		if err != nil {
			t.Fatal(err)
		}
		_, err = rt.Run(t.Context(), w)
		if h.availCalls != i+1 || w.Spec().Resources != spec.Resources {
			t.Fatal("expected one fresh measurement and an immutable requested spec")
		}
		if tc.granted == 0 {
			var rejected *RejectedError
			if !errors.As(err, &rejected) || rejected.Detail != "available_memory" || backend.created || *executed {
				t.Fatalf("headroom %d: workload should be refused before creation, got %v", tc.available, err)
			}
		} else if !backend.created || !*executed || backend.resources.MemoryBytes != tc.granted {
			t.Fatalf("headroom %d: cgroup %+v, want %d, err %v", tc.available, backend.resources, tc.granted, err)
		}
	}
}

func TestRunWithoutGuardFailsClosed(t *testing.T) {
	rt, backend, _ := newTestRuntime(func(context.Context, runner.Request) (runner.Result, error) {
		t.Fatal("executed without a baseline")
		return runner.Result{}, nil
	})
	rt.guard = nil
	w, _ := workload.New("no-guard", testSpec(workload.Spec{Command: "/bin/true"}))
	if _, err := rt.Run(context.Background(), w); err == nil || backend.created {
		t.Fatalf("err=%v created=%v", err, backend.created)
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestReportResult(t *testing.T) {
	for _, test := range []struct {
		name   string
		result runner.Result
		err    error
		code   int
		out    string
		errout string
	}{
		{"startup-diagnostic", runner.Result{Stdout: "partial output\n", Stderr: "agentguard-bootstrap: guest exec\n", ExitCode: -1},
			errors.New("sandbox startup failed"), 1, "partial output\n", "agentguard-bootstrap: guest exec\nagentguard: sandbox startup failed\n"},
		{"truncated-startup-diagnostic", runner.Result{Stdout: "out", Stderr: "diagnostic\n", StdoutTruncated: true, StderrTruncated: true, ExitCode: -1},
			errors.New("startup failed"), 1, "out", "diagnostic\nagentguard: warning: stdout was truncated\nagentguard: warning: stderr was truncated\nagentguard: startup failed\n"},
		{"success", runner.Result{Stdout: "ok\n"}, nil, 0, "ok\n", ""},
		{"guest-failure", runner.Result{ExitCode: 42, Stderr: "guest error\n"}, nil, 42, "", "guest error\n"},
		{"timeout", runner.Result{TimedOut: true, Duration: time.Second}, nil, 124, "", "agentguard: command timed out after 1s\n"},
		{"canceled", runner.Result{Canceled: true}, nil, 130, "", "agentguard: canceled\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out, errout bytes.Buffer
			code := reportResult(test.result, test.err, &out, &errout)
			if code != test.code || out.String() != test.out || errout.String() != test.errout {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errout.String())
			}
		})
	}
}

type fakeHost struct {
	capacity     hostcheck.Capacity
	availability hostcheck.Availability
	calls        int
}

func (h *fakeHost) Capacity(string) (hostcheck.Capacity, error) {
	h.calls++
	return h.capacity, nil
}

func (h *fakeHost) Availability(string) (hostcheck.Availability, error) {
	return h.availability, nil
}

func hostWithMemory(gib float64) *fakeHost {
	return &fakeHost{
		capacity: hostcheck.Capacity{
			MemoryBytes: hostcheck.Limit{Value: gib * (1 << 30), Source: "/proc/meminfo"},
			CPUs:        hostcheck.Limit{Value: 2, Source: "sched_getaffinity"},
			PIDs:        hostcheck.Limit{Value: 4096, Source: "pids.max"},
		},
		availability: hostcheck.Availability{
			MemoryBytes: hostcheck.Limit{Value: 4 << 30},
			PIDs:        hostcheck.Limit{Value: 4000},
		},
	}
}

type fakeRuntime struct {
	config agruntime.Config
	spec   workload.Spec
	result runner.Result
}

func (f *fakeRuntime) Run(_ context.Context, w *workload.Workload) (runner.Result, error) {
	f.spec = w.Spec()
	return f.result, nil
}

func (f *fakeRuntime) Baseline() agruntime.Baseline {
	return agruntime.Baseline{MaxTimeout: 10 * time.Minute, MaxMemoryBytes: 4 << 30, MaxTasks: 1024, MaxCPUMilliCores: 2000}
}

type cliHarness struct {
	deps       deps
	out, err   bytes.Buffer
	runtimes   int
	direct     int
	rt         *fakeRuntime
	host       *fakeHost
	environ    map[string]string
	directReq  runner.Request
	directDone runner.Result
}

func newHarness(t *testing.T, host *fakeHost) *cliHarness {
	h := &cliHarness{host: host, rt: &fakeRuntime{}, environ: map[string]string{"HOME": t.TempDir()}}
	h.deps = deps{
		stdout: &h.out, stderr: &h.err,
		getenv:            func(k string) string { return h.environ[k] },
		host:              host,
		resolveCgroupRoot: func(string) (string, error) { return "/sys/fs/cgroup/test", nil },
		newRuntime: func(c agruntime.Config) (workloadRunner, error) {
			h.runtimes++
			h.rt.config = c
			return h.rt, nil
		},
		runDirect: func(_ context.Context, req runner.Request) (runner.Result, error) {
			h.direct++
			h.directReq = req
			return h.directDone, nil
		},
	}
	return h
}

func TestVersionWorksOnUndersizedHost(t *testing.T) {
	h := newHarness(t, hostWithMemory(2))
	if code := run([]string{"version"}, h.deps); code != 0 || !strings.Contains(h.out.String(), "launcher protocol: v3") {
		t.Fatalf("code=%d out=%q", code, h.out.String())
	}
	if h.host.calls != 0 {
		t.Fatal("version must not inspect the host")
	}
}

func TestDoctorReportsUndersizedHost(t *testing.T) {
	h := newHarness(t, hostWithMemory(2))
	code := run([]string{"doctor"}, h.deps)
	if code != 1 || !strings.Contains(h.out.String(), "✗ memory") || !strings.Contains(h.out.String(), "2.0 GiB") {
		t.Fatalf("code=%d out=%s", code, h.out.String())
	}
	h = newHarness(t, hostWithMemory(2))
	if code := run([]string{"doctor", "--json"}, h.deps); code != 1 || !strings.Contains(h.out.String(), `"ok": false`) {
		t.Fatalf("json code=%d out=%s", code, h.out.String())
	}
}

func TestRunRefusesUndersizedHostBeforeInitializing(t *testing.T) {
	h := newHarness(t, hostWithMemory(2))
	code := run([]string{"run", "--", "/bin/true"}, h.deps)
	if code != exitUnavailable || h.runtimes != 0 || h.direct != 0 {
		t.Fatalf("code=%d runtimes=%d direct=%d", code, h.runtimes, h.direct)
	}
	if !strings.Contains(h.err.String(), "memory 2.0 GiB < 4 GB") || !strings.Contains(h.err.String(), "agentguard doctor") {
		t.Fatalf("stderr=%q", h.err.String())
	}
	// --unsafe-direct is gated too.
	h = newHarness(t, hostWithMemory(2))
	if code := run([]string{"run", "--unsafe-direct", "--", "/bin/true"}, h.deps); code != exitUnavailable || h.direct != 0 {
		t.Fatalf("unsafe-direct code=%d direct=%d", code, h.direct)
	}
}

func TestRunSandboxesByDefault(t *testing.T) {
	h := newHarness(t, hostWithMemory(8))
	h.rt.result = runner.Result{ExitCode: 7, GuestExited: true}
	code := run([]string{"run", "--", "/bin/sh", "-c", "exit 7"}, h.deps)
	if code != 7 || h.runtimes != 1 || h.direct != 0 || h.rt.config.Sandbox == nil {
		t.Fatalf("code=%d runtimes=%d direct=%d", code, h.runtimes, h.direct)
	}
	r := h.rt.spec.Resources
	if h.rt.spec.Timeout != 2*time.Minute || r.MemoryBytes != 1<<30 || r.MaxTasks != 256 || r.CPUMilliCores != 1000 {
		t.Fatalf("built-in defaults not applied: %+v", h.rt.spec)
	}
}

func TestRunFlagsAndModes(t *testing.T) {
	h := newHarness(t, hostWithMemory(8))
	if code := run([]string{"run", "--sandbox=false", "--", "/bin/true"}, h.deps); code != exitUsage {
		t.Fatalf("--sandbox=false without --unsafe-direct: %d", code)
	}
	h = newHarness(t, hostWithMemory(8))
	if code := run([]string{"run", "--pids", "64", "--", "/bin/true"}, h.deps); code != exitUsage {
		t.Fatalf("--pids must be gone: %d", code)
	}
	h = newHarness(t, hostWithMemory(8))
	code := run([]string{"run", "--memory", "512MiB", "--tasks", "64", "--cpu", "0.5", "--timeout", "30s", "--on-guest-exit", "terminate", "--", "/bin/true"}, h.deps)
	r := h.rt.spec.Resources
	if code != 0 || r.MemoryBytes != 512<<20 || r.MaxTasks != 64 || r.CPUMilliCores != 500 ||
		h.rt.spec.Timeout != 30*time.Second || h.rt.spec.OnGuestExit != "terminate" {
		t.Fatalf("code=%d spec=%+v", code, h.rt.spec)
	}
	h = newHarness(t, hostWithMemory(8))
	h.directDone = runner.Result{ExitCode: -1, Signal: 15}
	code = run([]string{"run", "--unsafe-direct", "--", "/bin/true"}, h.deps)
	if code != 143 || h.direct != 1 || h.runtimes != 0 || !strings.Contains(h.err.String(), "WARNING") || h.directReq.Timeout != 2*time.Minute {
		t.Fatalf("code=%d direct=%d stderr=%q req=%+v", code, h.direct, h.err.String(), h.directReq)
	}
}

func TestRunUsesConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"limits": {"max_tasks": 512}, "defaults": {"tasks": 128, "memory": "256MiB"}, "lifecycle": {"on_guest_exit": "terminate"}}`)
	h := newHarness(t, hostWithMemory(8))
	if code := run([]string{"run", "--config", path, "--", "/bin/true"}, h.deps); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, h.err.String())
	}
	if h.rt.config.Baseline.MaxTasks != 512 || h.rt.config.Lifecycle.OnGuestExit != "terminate" ||
		h.rt.spec.Resources.MaxTasks != 128 || h.rt.spec.Resources.MemoryBytes != 256<<20 {
		t.Fatalf("config not applied: %+v %+v", h.rt.config.Baseline, h.rt.spec)
	}

	write(`{"defaults": {"memory": "8GiB"}}`) // above the effective 4 GiB limit
	h = newHarness(t, hostWithMemory(8))
	if code := run([]string{"run", "--config", path, "--", "/bin/true"}, h.deps); code != exitUsage ||
		!strings.Contains(h.err.String(), "defaults.memory exceeds limits.max_memory") {
		t.Fatalf("code=%d stderr=%q", code, h.err.String())
	}

	write(`{"limits": {"max_memroy": "1GiB"}}`)
	h = newHarness(t, hostWithMemory(8))
	if code := run([]string{"run", "--config", path, "--", "/bin/true"}, h.deps); code != exitUsage || h.runtimes != 0 {
		t.Fatalf("unknown key: code=%d", code)
	}

	// A config file inside a writable exposure would let the sandbox edit
	// its own limits.
	write(`{}`)
	h = newHarness(t, hostWithMemory(8))
	scratch, _ := filepath.EvalSymlinks(dir)
	if code := run([]string{"run", "--config", path, "--scratch", scratch, "--", "/bin/true"}, h.deps); code != exitUsage ||
		!strings.Contains(h.err.String(), "inside writable") {
		t.Fatalf("code=%d stderr=%q", code, h.err.String())
	}
	// Read-only workspace is fine.
	h = newHarness(t, hostWithMemory(8))
	if code := run([]string{"run", "--config", path, "--workspace", scratch, "--", "/bin/true"}, h.deps); code != 0 {
		t.Fatalf("read-only workspace: code=%d stderr=%q", code, h.err.String())
	}
}

func TestRunRequiresCanonicalExposure(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, hostWithMemory(8))
	if code := run([]string{"run", "--workspace", link, "--", "/bin/true"}, h.deps); code != exitUsage ||
		!strings.Contains(h.err.String(), "must be canonical") {
		t.Fatalf("code=%d stderr=%q", code, h.err.String())
	}
}

func TestReportLifecycleResults(t *testing.T) {
	var out, errout bytes.Buffer
	if code := reportResult(runner.Result{TimedOut: true, Reason: agruntime.ReasonDrainTimeout, ExitCode: 0, GuestExited: true}, nil, &out, &errout); code != exitTimeout ||
		!strings.Contains(errout.String(), "background processes did not finish") {
		t.Fatalf("drain timeout: code=%d stderr=%q", code, errout.String())
	}
	errout.Reset()
	if code := reportResult(runner.Result{Reason: agruntime.ReasonGuestExited, DescendantsKilled: true}, nil, &out, &errout); code != 0 ||
		!strings.Contains(errout.String(), "background processes were stopped") {
		t.Fatalf("terminate: code=%d stderr=%q", code, errout.String())
	}
	errout.Reset()
	if code := reportResult(runner.Result{Reason: agruntime.ReasonOOMKilled, Detail: "oom_scope=workload", ExitCode: -1}, nil, &out, &errout); code != 1 ||
		!strings.Contains(errout.String(), "oom_killed") {
		t.Fatalf("oom: code=%d stderr=%q", code, errout.String())
	}
}

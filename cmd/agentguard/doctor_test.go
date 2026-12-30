package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/config"
	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/task"
)

func TestDoctorReportsCommandTimeout(t *testing.T) {
	h := newHarness(t, hostWithMemory(8))
	limits := func(cfg config.File) map[string]check {
		var r report
		describeLimits(&r, config.Loaded{File: cfg}, h.host.capacity, &h.host.availability)
		byName := make(map[string]check)
		for _, c := range r.Checks {
			byName[c.Name] = c
		}
		return byName
	}
	var cfg config.File
	got := limits(cfg)
	if got["max_timeout"].Detail != "1h0m0s (default)" || got["defaults.timeout"].Detail != "10m0s (default)" {
		t.Fatalf("incorrect timeout defaults: %+v", got)
	}
	cfg.Limits.MaxTimeout = config.Duration(time.Minute)
	cfg.Defaults.Timeout = config.Duration(2 * time.Minute)
	if got := limits(cfg)["defaults.timeout"]; got.Status != statusFail || !strings.Contains(got.Detail, "exceeds") {
		t.Fatalf("invalid default: %+v", got)
	}
}

func TestDoctorNativeTimeoutCeiling(t *testing.T) {
	h := hostWithMemory(2)
	var cfg config.File
	cfg.Limits.MaxTimeout = config.Duration(2 * time.Hour)
	for _, timeout := range []time.Duration{time.Hour, 90 * time.Minute} {
		cfg.Defaults.Timeout = config.Duration(timeout)
		var r report
		describeLimits(&r, config.Loaded{File: cfg}, h.capacity, &h.availability)
		checks := make(map[string]check)
		for _, c := range r.Checks {
			checks[c.Name] = c
		}
		if r.ok() != (timeout == time.Hour) || checks["run"].Status != statusInfo {
			t.Fatalf("timeout %s: %+v", timeout, checks)
		}
		for _, profile := range []string{task.Shell, task.Go} {
			c := checks[profile]
			s := task.Sandbox{Profile: profile}
			if err := configureTask(&s, cfg, false); err != nil {
				if c.Status != statusFail || !strings.Contains(c.Detail, err.Error()) {
					t.Errorf("doctor %+v disagrees with task error %v", c, err)
				}
			} else if c.Status != statusInfo {
				t.Errorf("valid timeout %s: %+v", timeout, c)
			}
			s.ShellTimeout = time.Hour
			if err := configureTask(&s, cfg, true); err != nil {
				t.Errorf("valid explicit timeout rejected: %v", err)
			}
		}
	}
}

func TestDoctorProfileCapacity(t *testing.T) {
	h := hostWithMemory(2)
	h.capacity.CPUs.Value, h.capacity.PIDs.Value = 1, 128
	var cfg config.File
	checks := func(mib int) map[string]check {
		t.Helper()
		h.availability.MemoryBytes.Value = float64(mib << 20)
		var r report
		describeLimits(&r, config.Loaded{File: cfg}, h.capacity, &h.availability)
		got := make(map[string]check)
		for _, c := range r.Checks {
			got[c.Name] = c
		}
		return got
	}
	got := checks(1024)
	if got["host_reserve"].Detail != "512.0 MiB (default)" || got["min_free_memory"].Detail != "256.0 MiB (default)" ||
		!strings.Contains(got["run"].Detail, "768.0 MiB cap, 1 vCPU, 128 tasks") ||
		!strings.Contains(got["go"].Detail, "768.0 MiB cap, 1 vCPU, 128 tasks, GOMAXPROCS=1") ||
		!strings.Contains(got["shell"].Detail, "128.0 MiB cap, 0.5 vCPU, 128 tasks") {
		t.Fatalf("wrong low-host capacity: %+v", got)
	}
	if got := checks(384); got["shell"].Status != statusInfo || got["go"].Status != statusWarn {
		t.Fatalf("Go pressure must not block Shell: %+v", got)
	}
	if got := checks(300); got["run"].Status != statusWarn || got["shell"].Status != statusWarn || got["go"].Status != statusWarn {
		t.Fatalf("insufficient headroom for both profiles: %+v", got)
	}
	cfg.Defaults.Memory = 1 << 30
	if got := checks(1024); got["run"].Status != statusWarn || got["go"].Status != statusInfo {
		t.Fatalf("run defaults must stay exact and independent of task limits: %+v", got)
	}
	cfg.Admission.MinFreeMemory = 255 << 20
	if got := checks(1024); got["limits"].Status != statusFail || !strings.Contains(got["limits"].Detail, "min_free_memory") {
		t.Fatal("doctor accepted an unsafe configured floor", got)
	}
}

func TestDoctorSwapControl(t *testing.T) {
	root := t.TempDir()
	check := func(dir string, hierarchyRoot bool, want checkStatus) {
		t.Helper()
		var r report
		checkSwapControl(&r, dir, hierarchyRoot)
		if len(r.Checks) != 1 || r.Checks[0].Status != want || r.Checks[0].Name != "memory.swap.max" {
			t.Fatalf("checks = %+v, want %s", r.Checks, want)
		}
	}
	check(root, true, statusWarn)
	child := filepath.Join(root, "user.slice")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(child, "memory.max"), []byte("max\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	check(root, true, statusFail)
	check(child, false, statusFail)
	if err := os.WriteFile(filepath.Join(child, "memory.swap.max"), []byte("0\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	check(root, true, statusOK)
	check(child, false, statusOK)
}

type unavailableHost struct{ *fakeHost }

func (h unavailableHost) Availability(string) (hostcheck.Availability, error) {
	return hostcheck.Availability{}, errors.New("cannot measure task count")
}

func TestDoctorReportsAdmissionProbe(t *testing.T) {
	h := newHarness(t, hostWithMemory(8))
	h.host.availability.PIDs = hostcheck.Limit{Value: 12, Source: "RLIMIT_NPROC"}
	run([]string{"doctor"}, h.deps)
	if !strings.Contains(h.out.String(), "PIDs 12 (limited by RLIMIT_NPROC") {
		t.Fatal(h.out.String())
	}
	h.out.Reset()
	h.deps.host = unavailableHost{h.host}
	run([]string{"doctor", "--json"}, h.deps)
	var r report
	if err := json.Unmarshal(h.out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if c.Name == "available now" && c.Status == statusWarn && strings.Contains(c.Detail, "cannot measure task count") {
			return
		}
	}
	t.Fatalf("missing admission warning in %s", h.out.String())
}

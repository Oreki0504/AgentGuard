package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
)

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

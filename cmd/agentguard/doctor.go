package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Oreki0504/AgentGuard/internal/config"
	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/task"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// Host paths doctor inspects. Variables so tests can point them elsewhere.
var (
	apparmorEnabledPath = "/sys/module/apparmor/parameters/enabled"
	apparmorProfilesDir = "/sys/kernel/security/apparmor/policy/profiles"
	apparmorProfileFile = "/etc/apparmor.d/agentguard-launcher"
	usernsRestrictPath  = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
	legacyProbePaths    = []string{"/usr/local/libexec/agentguard-ns-probe", "/etc/apparmor.d/agentguard-ns-probe"}
)

type checkStatus string

const (
	statusOK   checkStatus = "ok"
	statusFail checkStatus = "fail"
	statusWarn checkStatus = "warn"
	statusInfo checkStatus = "info"
)

type check struct {
	Group  string      `json:"group"`
	Name   string      `json:"name"`
	Status checkStatus `json:"status"`
	Detail string      `json:"detail"`
}

type report struct{ Checks []check }

func (r *report) add(group, name string, status checkStatus, format string, args ...any) {
	r.Checks = append(r.Checks, check{group, name, status, fmt.Sprintf(format, args...)})
}

func (r *report) ok() bool {
	for _, c := range r.Checks {
		if c.Status == statusFail {
			return false
		}
	}
	return true
}

// cmdDoctor is read-only and never needs root. It reports every check and
// exits 1 if anything required for "agentguard run" is missing.
func cmdDoctor(args []string, d deps) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(d.stderr)
	asJSON := fs.Bool("json", false, "machine-readable output")
	configPath := fs.String("config", "", "configuration file")
	cgroupRoot := fs.String("cgroup-root", d.getenv("AGENTGUARD_CGROUP_ROOT"), "delegated cgroup v2 root")
	launcher := fs.String("launcher", defaultLauncher, "installed launcher")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if !d.launcherMatchesCheck(*launcher) {
		return exitUsage
	}

	var r report
	r.add("agentguard", "version", statusInfo, "%s (commit %s, launcher protocol v%d)", version, commit(), linux.Version)

	// Host resources against the minimum (rule two: cgroup-aware).
	root, rootErr := d.resolveCgroupRoot(*cgroupRoot)
	var capacity *hostcheck.Capacity
	var available *hostcheck.Availability
	if rootErr != nil {
		r.add("host", "cgroup", statusFail, "%v", rootErr)
	} else if c, err := d.host.Capacity(root); err != nil {
		r.add("host", "capacity", statusFail, "%v", err)
	} else {
		capacity = &c
		min := hostcheck.DefaultMinimum
		status := func(ok bool) checkStatus {
			if ok {
				return statusOK
			}
			return statusFail
		}
		r.add("host", "memory", status(c.MemoryBytes.Value >= float64(min.MemoryBytes)), "%s (limited by %s, minimum %s, recommended 4 GB)",
			hostcheck.FormatBytes(c.MemoryBytes.Value), c.MemoryBytes.Source, min.MemoryRequirement(c.MemoryBytes.Value))
		r.add("host", "cpu", status(c.CPUs.Value >= min.CPUs), "%g vCPU (limited by %s, minimum %g, recommended 2)", c.CPUs.Value, c.CPUs.Source, min.CPUs)
		r.add("host", "pids", status(c.PIDs.Value >= float64(min.PIDs)), "%.0f (limited by %s; minimum %d)", c.PIDs.Value, c.PIDs.Source, min.PIDs)
		for _, w := range c.Warnings {
			r.add("host", "warning", statusWarn, "%s", w)
		}
		if a, err := d.host.Availability(root); err != nil {
			r.add("host", "available now", statusWarn, "cannot check admission: %v", err)
		} else {
			available = &a
			state := statusInfo
			if a.PIDs.Value < agruntime.MinTasks {
				state = statusWarn
			}
			r.add("host", "available now", state, "memory %s, PIDs %.0f (limited by %s, affects admission of new runs only)",
				hostcheck.FormatBytes(a.MemoryBytes.Value), a.PIDs.Value, a.PIDs.Source)
		}
	}

	// Delegated cgroup root used by sandbox runs.
	if *cgroupRoot == "" {
		r.add("cgroup", "root", statusFail, "%s", missingCgroupRoot)
	} else if rootErr == nil {
		if err := syscall.Access(root, 2 /* W_OK */); err != nil {
			r.add("cgroup", "root", statusFail, "%s is not writable: %v", root, err)
		} else {
			r.add("cgroup", "root", statusOK, "%s", root)
		}
		data, err := os.ReadFile(root + "/cgroup.subtree_control")
		enabled := strings.Fields(string(data))
		var missing []string
		for _, want := range []string{"cpu", "memory", "pids"} {
			found := false
			for _, e := range enabled {
				found = found || e == want
			}
			if !found {
				missing = append(missing, want)
			}
		}
		if err != nil || len(missing) > 0 {
			r.add("cgroup", "controllers", statusFail, "subtree_control lacks %v (have %q)", missing, strings.TrimSpace(string(data)))
		} else {
			r.add("cgroup", "controllers", statusOK, "cpu memory pids enabled")
			checkSwapControl(&r, root, root == "/sys/fs/cgroup")
		}
	}

	// Installed components.
	for _, component := range []struct{ name, path string }{{"launcher", *launcher}, {"bootstrap", linux.BootstrapPath}} {
		name, path := component.name, component.path
		if err := linux.ValidateTrustedExecutable(path); err != nil {
			r.add("install", name, statusFail, "%s: %v", path, err)
		} else {
			r.add("install", name, statusOK, "%s", path)
		}
	}

	// AppArmor.
	if data, err := os.ReadFile(apparmorEnabledPath); err != nil || strings.TrimSpace(string(data)) != "Y" {
		r.add("apparmor", "enabled", statusFail, "AppArmor is not enabled")
	} else {
		r.add("apparmor", "enabled", statusOK, "yes")
	}
	if _, err := os.Stat(apparmorProfileFile); err != nil {
		r.add("apparmor", "profile file", statusFail, "%s missing; run scripts/install-launcher.sh", apparmorProfileFile)
	} else {
		r.add("apparmor", "profile file", statusOK, "%s", apparmorProfileFile)
	}
	checkAppArmorProfiles(&r, apparmorProfilesDir)
	if data, err := os.ReadFile(usernsRestrictPath); err == nil {
		r.add("apparmor", "userns restriction", statusInfo, "apparmor_restrict_unprivileged_userns=%s", strings.TrimSpace(string(data)))
	}
	for _, path := range legacyProbePaths {
		if _, err := os.Lstat(path); err == nil {
			r.add("legacy", "ns-probe", statusWarn,
				"%s is present: an unconfined userns profile that bypasses Ubuntu's userns restriction. Remove with: sudo apparmor_parser -R /etc/apparmor.d/agentguard-ns-probe; sudo rm %s",
				path, strings.Join(legacyProbePaths, " "))
		}
	}

	// Configuration and effective limits.
	loaded, err := config.Load(*configPath, d.getenv)
	if err != nil {
		r.add("config", "file", statusFail, "%v", err)
	} else {
		r.add("config", "file", statusOK, "%s", loaded.Source())
		if capacity != nil {
			describeLimits(&r, loaded, *capacity, available)
		} else {
			r.add("config", "limits", statusWarn, "unavailable until host capacity can be measured")
		}
	}

	if *asJSON {
		out := struct {
			OK     bool    `json:"ok"`
			Checks []check `json:"checks"`
		}{r.ok(), r.Checks}
		enc := json.NewEncoder(d.stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		printReport(d.stdout, &r)
	}
	if !r.ok() {
		return 1
	}
	return 0
}

// memory.swap.max is a non-root memory controller file. At the hierarchy
// root, inspect an existing child with the memory controller instead of
// creating a probe cgroup. The runtime still requires the actual write.
func checkSwapControl(r *report, root string, hierarchyRoot bool) {
	dir := root
	if hierarchyRoot {
		dir = memoryChild(root)
		if dir == "" {
			r.add("cgroup", "memory.swap.max", statusWarn, "unknown (no visible child with memory.max)")
			return
		}
	}
	path := filepath.Join(dir, "memory.swap.max")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		r.add("cgroup", "memory.swap.max", statusFail, "%s is missing, sandbox runs require swap control", path)
	} else if err != nil {
		r.add("cgroup", "memory.swap.max", statusWarn, "unknown (%v)", err)
	} else {
		r.add("cgroup", "memory.swap.max", statusOK, "available at %s", path)
	}
}

func memoryChild(root string) string {
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if e.IsDir() {
			dir := filepath.Join(root, e.Name())
			if _, err := os.Stat(filepath.Join(dir, "memory.max")); err == nil {
				return dir
			}
		}
	}
	return ""
}

func describeLimits(r *report, loaded config.Loaded, capacity hostcheck.Capacity, available *hostcheck.Availability) {
	f := loaded.File
	settings, err := runtimeSettings(f).ResolveLimits(capacity)
	if err != nil {
		var insufficient *hostcheck.InsufficientError
		if errors.As(err, &insufficient) {
			r.add("config", "limits", statusWarn, "unavailable: host is below the minimum")
			return
		}
		r.add("config", "limits", statusFail, "%v", err)
		return
	}
	b := settings.Baseline
	source := func(configured bool) string {
		if configured {
			return loaded.Source()
		}
		return "default"
	}
	r.add("limits", "max_timeout", statusInfo, "%s (%s)", b.MaxTimeout, source(f.Limits.MaxTimeout != 0))
	if timeout, err := resolveRunTimeout(f, false, 0); err != nil {
		r.add("limits", "defaults.timeout", statusFail, "%v", err)
	} else {
		r.add("limits", "defaults.timeout", statusInfo, "%s (%s)", timeout, source(f.Defaults.Timeout != 0))
	}
	r.add("limits", "max_memory", statusInfo, "%s (%s)", hostcheck.FormatBytes(float64(b.MaxMemoryBytes)), source(f.Limits.MaxMemory != 0))
	r.add("limits", "host_reserve", statusInfo, "%s (%s)", hostcheck.FormatBytes(float64(b.HostReserveBytes)), source(f.Limits.HostReserve != 0))
	r.add("limits", "max_tasks", statusInfo, "%d (%s)", b.MaxTasks, source(f.Limits.MaxTasks != 0))
	r.add("limits", "max_cpu", statusInfo, "%g (%s)", float64(b.MaxCPUMilliCores)/1000, source(f.Limits.MaxCPU != 0))
	r.add("admission", "min_free_memory", statusInfo, "%s (%s)", hostcheck.FormatBytes(float64(settings.Admission.MinFreeMemoryBytes)), source(f.Admission.MinFreeMemory != 0))
	run, err := resolveRunResources(f, b, nil, workload.ResourceSpec{})
	if err == nil {
		err = b.CheckResources(run)
	}
	if err != nil {
		r.add("limits", "defaults", statusFail, "%v", err)
	} else {
		describeCapacity(r, "run", run, settings.Admission, available)
	}
	for _, profile := range []string{task.Shell, task.Go} {
		resources, err := task.ProfileResources(profile, b)
		if err != nil {
			r.add("capacity now", profile, statusWarn, "%v", err)
			continue
		}
		// A longer timeout can be valid for run but exceed the native
		// single-command ceiling. Check the same defaults as task.
		if err := configureTask(&task.Sandbox{Profile: profile}, f, false); err != nil {
			r.add("capacity now", profile, statusFail, "%v", err)
			continue
		}
		describeCapacity(r, profile, resources, settings.Admission, available)
	}
}

func describeCapacity(r *report, profile string, resources workload.ResourceSpec, admission agruntime.Admission, available *hostcheck.Availability) {
	if available == nil {
		r.add("capacity now", profile, statusWarn, "unknown until headroom can be measured")
		return
	}
	resources, err := admission.Fit(resources, *available)
	if err != nil {
		r.add("capacity now", profile, statusWarn, "%v", err)
		return
	}
	extra := ""
	if profile == task.Go {
		extra = ", " + agruntime.GoParallelismEnv(resources) + " (toolchain checked at task start)"
	}
	r.add("capacity now", profile, statusInfo, "%s cap, %g vCPU, %d tasks%s",
		hostcheck.FormatBytes(float64(resources.MemoryBytes)), float64(resources.CPUMilliCores)/1000, resources.MaxTasks, extra)
}

func printReport(w io.Writer, r *report) {
	marks := map[checkStatus]string{statusOK: "✓", statusFail: "✗", statusWarn: "!", statusInfo: "·"}
	group := ""
	for _, c := range r.Checks {
		if c.Group != group {
			group = c.Group
			fmt.Fprintf(w, "\n%s\n", group)
		}
		fmt.Fprintf(w, "  %s %-20s %s\n", marks[c.Status], c.Name, c.Detail)
	}
	if r.ok() {
		fmt.Fprintln(w, "\nStatic checks passed. Available resources are checked again at launch.")
	} else {
		fmt.Fprintln(w, "\nResult: not ready (see ✗ above)")
	}
}

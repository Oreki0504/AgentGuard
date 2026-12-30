package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/config"
	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/runner"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// Exit codes.
const (
	exitUsage       = 2
	exitUnavailable = 69 // EX_UNAVAILABLE: host below minimum requirements
	exitTimeout     = 124
	exitCanceled    = 130
)

// Built-in per-run defaults, used when neither a flag nor defaults.* in the
// config file sets a value.
const (
	builtinMemory = int64(1 << 30)
	builtinTasks  = 256
	builtinCPU    = config.CPU(1)
)

const defaultLauncher = "/usr/local/libexec/agentguard-launcher"
const missingCgroupRoot = "sandbox runs require a delegated cgroup v2 root. Set AGENTGUARD_CGROUP_ROOT or pass --cgroup-root"

type workloadRunner interface {
	Run(context.Context, *workload.Workload) (runner.Result, error)
	Baseline() agruntime.Baseline
}

// deps isolates the CLI from the host for tests.
type deps struct {
	stdout, stderr    io.Writer
	getenv            func(string) string
	host              agruntime.HostProbe
	resolveCgroupRoot func(configured string) (string, error)
	newRuntime        func(agruntime.Config) (workloadRunner, error)
	runDirect         func(context.Context, runner.Request) (runner.Result, error)
}

// The wrapper can require the path it checked, never select an executable.
// The Runtime still validates the selected file and its ancestors.
func (d deps) launcherMatchesCheck(selected string) bool {
	if checked := d.getenv("AGENTGUARD_CHECKED_LAUNCHER"); checked != "" && checked != selected {
		fmt.Fprintln(d.stderr, "agentguard: --launcher must match the path checked by with-delegation.sh (AGENTGUARD_LAUNCHER)")
		return false
	}
	return true
}

type realHost struct{ env hostcheck.Env }

func (h realHost) Capacity(root string) (hostcheck.Capacity, error) {
	return hostcheck.ProbeCapacity(h.env, root)
}

func (h realHost) Availability(root string) (hostcheck.Availability, error) {
	return hostcheck.ProbeAvailability(h.env, root)
}

func defaultDeps() deps {
	env := hostcheck.DefaultEnv()
	return deps{
		stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv,
		host:              realHost{env: env},
		resolveCgroupRoot: func(configured string) (string, error) { return hostcheck.ResolveCgroupRoot(env, configured) },
		newRuntime: func(c agruntime.Config) (workloadRunner, error) {
			return agruntime.New(c)
		},
		runDirect: runner.Run,
	}
}

func main() {
	os.Exit(run(os.Args[1:], defaultDeps()))
}

const usage = `usage:
  agentguard task --project DIR --input PATH --output NEW_DIR [flags] (--goal TEXT --model NAME | --script SCRIPT)
  agentguard login [--manual]
  agentguard models --auth chatgpt
  agentguard logout
  agentguard run [flags] -- <command> [args...]
  agentguard doctor [--json] [--config PATH] [--cgroup-root PATH]
  agentguard version`

// run dispatches subcommands. Execution commands check the host minimum, so
// "version" and "doctor" keep working on undersized hosts.
func run(args []string, d deps) int {
	if len(args) == 0 {
		fmt.Fprintln(d.stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "task":
		return cmdTask(args[1:], d)
	case "login", "logout", "models":
		return cmdAuth(args, d)
	case "version", "--version", "-version":
		printVersion(d.stdout)
		return 0
	case "doctor":
		return cmdDoctor(args[1:], d)
	case "run":
		return cmdRun(args[1:], d)
	default:
		fmt.Fprintln(d.stderr, usage)
		return exitUsage
	}
}

type environmentFlags []string

func (e *environmentFlags) String() string         { return "explicit KEY=value (repeatable)" }
func (e *environmentFlags) Set(value string) error { *e = append(*e, value); return nil }

func cmdRun(args []string, d deps) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(d.stderr)
	configPath := fs.String("config", "", "configuration file (default $AGENTGUARD_CONFIG, then ~/.config/agentguard/config.json)")
	sandbox := fs.Bool("sandbox", true, "deprecated: runs are sandboxed by default; use --unsafe-direct to opt out")
	unsafeDirect := fs.Bool("unsafe-direct", false, "run directly on the host WITHOUT isolation or cgroup limits (development only)")
	cgroupRoot := fs.String("cgroup-root", d.getenv("AGENTGUARD_CGROUP_ROOT"), "delegated cgroup v2 root")
	launcher := fs.String("launcher", defaultLauncher, "trusted installed launcher")
	workspace := fs.String("workspace", "", "host directory exposed at /workspace (canonical path)")
	readOnly := fs.Bool("workspace-readonly", true, "expose the workspace read-only")
	scratch := fs.String("scratch", "", "writable host directory exposed at /scratch (canonical path)")
	workingDir := fs.String("cwd", "", "working directory (guest path in sandbox mode)")
	startupTimeout := fs.Duration("startup-timeout", linux.DefaultStartupTimeout, "bounded sandbox startup deadline")
	timeout := fs.Duration("timeout", 0, "per-command timeout from start (defaults.timeout or 10m, up to limits.max_timeout)")
	memory := fs.String("memory", "", "memory limit such as 512MiB (default defaults.memory or 1GiB)")
	tasks := fs.Int("tasks", 0, "processes and threads, cgroup pids.max, 16-1024 (default defaults.tasks or 256)")
	var cpu config.CPU
	fs.Func("cpu", "CPU cores such as 0.5 (default defaults.cpu or 1)", func(value string) error {
		var err error
		cpu, err = config.ParseCPU(value)
		return err
	})
	onGuestExit := fs.String("on-guest-exit", "", "wait or terminate background processes after the command exits (default lifecycle.on_guest_exit)")
	var env environmentFlags
	fs.Var(&env, "env", "explicit KEY=value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	command := fs.Args()
	if len(command) == 0 {
		fmt.Fprintln(d.stderr, usage)
		return exitUsage
	}
	if !*sandbox && !*unsafeDirect {
		fmt.Fprintln(d.stderr, "agentguard: running without the sandbox requires --unsafe-direct")
		return exitUsage
	}
	if *unsafeDirect && (*workspace != "" || *scratch != "") {
		fmt.Fprintln(d.stderr, "agentguard: --workspace and --scratch require the sandbox")
		return exitUsage
	}
	if !*unsafeDirect && !d.launcherMatchesCheck(*launcher) {
		return exitUsage
	}

	// 1-3. The host minimum is checked before anything is initialized.
	root, err := d.resolveCgroupRoot(*cgroupRoot)
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v\n", err)
		return exitUsage
	}
	capacity, err := d.host.Capacity(root)
	if err == nil {
		err = capacity.Check(hostcheck.DefaultMinimum)
	}
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v\nagentguard: run \"agentguard doctor\" for details\n", err)
		return exitUnavailable
	}
	if !*unsafeDirect && *cgroupRoot == "" {
		fmt.Fprintln(d.stderr, "agentguard:", missingCgroupRoot)
		return exitUsage
	}

	loaded, err := config.Load(*configPath, d.getenv)
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v\n", err)
		return exitUsage
	}
	f := loaded.File

	var mounts []linux.BindMount
	for _, exposure := range []struct {
		flag, source, target string
		readOnly             bool
	}{{"--workspace", *workspace, "/workspace", *readOnly}, {"--scratch", *scratch, "/scratch", false}} {
		if exposure.source == "" {
			continue
		}
		source, err := canonical(exposure.source)
		if err != nil {
			fmt.Fprintf(d.stderr, "agentguard: %s: %v\n", exposure.flag, err)
			return exitUsage
		}
		// Even a read-only mount would disclose the account to the guest.
		if err := protectedPaths(source); err != nil {
			fmt.Fprintf(d.stderr, "agentguard: %s: %v\n", exposure.flag, err)
			return exitUsage
		}
		// A guest must not edit or create the configuration for later runs.
		if path := loaded.CandidatePath; !exposure.readOnly && path != "" && config.Within(path, source) {
			fmt.Fprintf(d.stderr, "agentguard: config %s may be inside writable %s %s\n", path, exposure.flag, source)
			return exitUsage
		}
		mounts = append(mounts, linux.BindMount{Source: source, Target: exposure.target, ReadOnly: exposure.readOnly})
	}

	runTimeout, err := resolveRunTimeout(f, set["timeout"], *timeout)
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v (settings from %s)\n", err, loaded.Source())
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *unsafeDirect {
		fmt.Fprintln(d.stderr, "agentguard: WARNING: --unsafe-direct runs the command on the host without isolation or cgroup limits")
		result, err := d.runDirect(ctx, runner.Request{Command: command[0], Args: command[1:],
			Timeout: runTimeout, WorkingDir: *workingDir, Env: env})
		return reportResult(result, err, d.stdout, d.stderr)
	}

	files, err := linux.ShellFiles()
	if err != nil {
		fmt.Fprintln(d.stderr, err)
		return 1
	}
	settings := runtimeSettings(f)
	settings.CgroupRoot, settings.Host = root, d.host
	settings.Sandbox = &agruntime.SandboxConfig{Launcher: *launcher, Files: files, Mounts: mounts, StartupTimeout: *startupTimeout}
	rt, err := d.newRuntime(settings)
	if err != nil {
		var insufficient *hostcheck.InsufficientError
		if errors.As(err, &insufficient) {
			fmt.Fprintf(d.stderr, "agentguard: %v\n", err)
			return exitUnavailable
		}
		fmt.Fprintf(d.stderr, "agentguard: %v (settings from %s)\n", err, loaded.Source())
		return 1
	}

	spec := workload.Spec{Timeout: runTimeout, Security: workload.SecuritySpec{Isolation: workload.IsolationRestricted}}
	requested := workload.ResourceSpec{MaxTasks: *tasks, CPUMilliCores: cpu.MilliCores()}
	if set["memory"] {
		requested.MemoryBytes, err = config.ParseSize(*memory)
		if err != nil {
			fmt.Fprintf(d.stderr, "agentguard: %v\n", err)
			return exitUsage
		}
	}
	spec.Resources, err = resolveRunResources(f, rt.Baseline(), set, requested)
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v (settings from %s)\n", err, loaded.Source())
		return exitUsage
	}
	spec.Command, spec.Args, spec.WorkingDir, spec.Env, spec.OnGuestExit = command[0], command[1:], *workingDir, env, *onGuestExit

	w, err := workload.New(fmt.Sprintf("cli-%d-%d", os.Getpid(), time.Now().UnixNano()), spec)
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v\n", err)
		return exitUsage
	}
	result, err := rt.Run(ctx, w)
	return reportResult(result, err, d.stdout, d.stderr)
}

// canonical requires an absolute, symlink-free path that exists.
func canonical(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	if resolved != abs {
		return "", fmt.Errorf("path must be canonical: %s resolves to %s", abs, resolved)
	}
	return abs, nil
}

// Keep doctor, run and every native task workload on the same host policy.
func runtimeSettings(f config.File) agruntime.Config {
	return agruntime.Config{
		Baseline: agruntime.Baseline{
			MaxTimeout:       time.Duration(f.Limits.MaxTimeout),
			MaxMemoryBytes:   int64(f.Limits.MaxMemory),
			HostReserveBytes: int64(f.Limits.HostReserve),
			MaxTasks:         f.Limits.MaxTasks,
			MaxCPUMilliCores: f.Limits.MaxCPU.MilliCores(),
		},
		Admission: agruntime.Admission{MinFreeMemoryBytes: int64(f.Admission.MinFreeMemory)},
		Lifecycle: agruntime.Lifecycle{OnGuestExit: f.Lifecycle.OnGuestExit,
			TerminationGrace: time.Duration(f.Lifecycle.TerminationGrace)},
	}
}

// Apply the same limit before either execution path. Only the built-in
// default can be shortened automatically when the host lowers its ceiling.
func resolveRunTimeout(f config.File, explicit bool, requested time.Duration) (time.Duration, error) {
	limit, err := agruntime.ResolveMaxTimeout(time.Duration(f.Limits.MaxTimeout))
	if err != nil {
		return 0, err
	}
	configured := time.Duration(f.Defaults.Timeout)
	if configured > limit {
		return 0, fmt.Errorf("defaults.timeout %s exceeds limits.max_timeout %s", configured, limit)
	}
	if explicit {
		if requested <= 0 || requested > limit {
			return 0, fmt.Errorf("timeout must be positive and at most %s", limit)
		}
		return requested, nil
	}
	if configured > 0 {
		return configured, nil
	}
	return min(agruntime.DefaultTimeout, limit), nil
}

// Flags take precedence over configured defaults. Only the built-in memory
// target may shrink further when the runtime samples live headroom.
func resolveRunResources(f config.File, b agruntime.Baseline, set map[string]bool, requested workload.ResourceSpec) (workload.ResourceSpec, error) {
	memory, memErr := pickInt64(set["memory"], requested.MemoryBytes, int64(f.Defaults.Memory), builtinMemory, b.MaxMemoryBytes, "memory")
	tasks, taskErr := pickInt64(set["tasks"], int64(requested.MaxTasks), int64(f.Defaults.Tasks), builtinTasks, int64(b.MaxTasks), "tasks")
	cpu, cpuErr := pickInt64(set["cpu"], int64(requested.CPUMilliCores), int64(f.Defaults.CPU.MilliCores()),
		int64(builtinCPU.MilliCores()), int64(b.MaxCPUMilliCores), "cpu")
	if err := errors.Join(memErr, taskErr, cpuErr); err != nil {
		return workload.ResourceSpec{}, err
	}
	r := workload.ResourceSpec{MemoryBytes: memory, MaxTasks: int(tasks), CPUMilliCores: int(cpu)}
	if !set["memory"] && f.Defaults.Memory == 0 {
		r.MinMemoryBytes = agruntime.MinWorkloadMemory
	}
	return r, nil
}

func pickInt64(explicit bool, flagValue, configured, builtin, limit int64, name string) (int64, error) {
	switch {
	case explicit:
		return flagValue, nil
	case configured > 0:
		if configured > limit {
			return 0, fmt.Errorf("defaults.%s exceeds limits.max_%s", name, name)
		}
		return configured, nil
	}
	return min(builtin, limit), nil
}

// Startup errors can carry Bootstrap diagnostics and truncated output. Emit
// those before the Runtime error, using the same output path as normal exits.
func reportResult(result runner.Result, err error, stdout, stderr io.Writer) int {
	fmt.Fprint(stdout, result.Stdout)
	fmt.Fprint(stderr, result.Stderr)

	if result.StdoutTruncated {
		fmt.Fprintln(stderr, "agentguard: warning: stdout was truncated")
	}
	if result.StderrTruncated {
		fmt.Fprintln(stderr, "agentguard: warning: stderr was truncated")
	}
	if result.DescendantsKilled && result.Reason == agruntime.ReasonGuestExited {
		fmt.Fprintln(stderr, "agentguard: warning: background processes were stopped after the command exited")
	}

	if err != nil {
		fmt.Fprintf(stderr, "agentguard: %v\n", err)
	}
	if !result.CleanupFailed && result.TimedOut {
		if result.Reason == agruntime.ReasonDrainTimeout {
			fmt.Fprintf(stderr, "agentguard: command exited with %d, but its background processes did not finish before the timeout\n", result.ExitCode)
		} else {
			fmt.Fprintf(stderr, "agentguard: command timed out after %v\n", result.Duration)
		}
		return exitTimeout
	}
	if !result.CleanupFailed && result.Canceled {
		fmt.Fprintln(stderr, "agentguard: canceled")
		return exitCanceled
	}
	if result.Reason != "" && result.Reason != agruntime.ReasonGuestExited {
		fmt.Fprintf(stderr, "agentguard: run failed: %s", result.Reason)
		if result.Detail != "" {
			fmt.Fprintf(stderr, " %s", result.Detail)
		}
		fmt.Fprintln(stderr)
		return 1
	}
	if err != nil || result.CleanupFailed {
		return 1
	}
	if result.ExitCode == -1 && result.Signal > 0 {
		return 128 + result.Signal // Same convention as sandbox PID1.
	}
	return result.ExitCode
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/config"
	"github.com/Oreki0504/AgentGuard/internal/credential"
	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/task"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

func cmdAuth(args []string, d deps) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case slices.Equal(args, []string{"models", "--auth", "chatgpt"}):
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		source, e := credential.Bind(ctx)
		if e != nil {
			fmt.Fprintln(d.stderr, e)
			return 1
		}
		models, e := modelgateway.ChatGPTModels(ctx, source)
		if e != nil {
			fmt.Fprintln(d.stderr, e)
			return 1
		}
		if json.NewEncoder(d.stdout).Encode(models) != nil {
			return 1
		}
		return 0
	case len(args) == 1 && args[0] == "logout":
		err = credential.Logout(ctx)
	case args[0] == "login" && (len(args) == 1 || len(args) == 2 && args[1] == "--manual"):
		fmt.Fprintln(d.stderr, "Continue with ChatGPT in your browser.")
		err = credential.Login(ctx, func(link string) error {
			if len(args) == 2 {
				// The authorization URL contains transient state. Keep it out
				// of redirected console output and audit streams.
				tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
				if err != nil {
					return err
				}
				defer tty.Close()
				_, err = fmt.Fprintln(tty, link)
				return err
			}
			cmd := exec.Command("/usr/bin/xdg-open", link)
			cmd.Dir = "/"
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			for _, k := range []string{"HOME", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_CURRENT_DESKTOP", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY"} {
				if v := d.getenv(k); v != "" {
					cmd.Env = append(cmd.Env, k+"="+v)
				}
			}
			if err := cmd.Start(); err != nil {
				return err
			}
			go cmd.Wait()
			return nil
		})
	default:
		fmt.Fprintln(d.stderr, usage)
		return exitUsage
	}
	if err != nil {
		fmt.Fprintln(d.stderr, err)
		return 1
	}
	fmt.Fprintf(d.stdout, "ChatGPT %s complete.\n", args[0])
	return 0
}

func appendValue(dst *[]string) func(string) error {
	return func(s string) error { *dst = append(*dst, s); return nil }
}

func absolutePath(s string) (string, error) {
	if s == "" || slices.Contains(strings.Split(s, "/"), "..") {
		return "", errors.New("missing path or parent traversal")
	}
	return filepath.Abs(s)
}

func protectedPaths(paths ...string) error {
	store, err := credential.Dir()
	if err != nil {
		return err
	}
	for _, name := range paths {
		if name == "" {
			continue
		}
		if name == "/" || name == store || strings.HasPrefix(store, name+"/") || strings.HasPrefix(name, store+"/") {
			return errors.New("path must not overlap credential storage")
		}
	}
	return nil
}

func bindCredential(ctx context.Context, c *task.Config, mode string, getenv func(string) string) error {
	switch mode {
	case "chatgpt":
		if c.Endpoint != "" && c.Endpoint != modelgateway.OfficialEndpoint {
			return errors.New("ChatGPT requires the official Responses endpoint")
		}
		c.SIWC = true
		source, err := credential.Bind(ctx)
		if err != nil {
			return err
		}
		c.Credential = source
	case "api-key", "":
		name := "OPENAI_API_KEY"
		if c.Endpoint != "" && c.Endpoint != modelgateway.OfficialEndpoint {
			name = "AGENTGUARD_API_KEY"
		}
		key := getenv(name)
		if key == "" {
			return fmt.Errorf("missing %s", name)
		}
		c.Credential = func(context.Context) (string, error) { return key, nil }
	default:
		return errors.New("unknown credential type")
	}
	return nil
}

func configureTask(s *task.Sandbox, f config.File, explicitTimeout bool) error {
	timeout, err := resolveRunTimeout(f, explicitTimeout, s.ShellTimeout)
	if err != nil {
		return err
	}
	settings := runtimeSettings(f)
	s.Baseline, s.Admission, s.Lifecycle = settings.Baseline, settings.Admission, settings.Lifecycle
	s.ShellTimeout = timeout
	return s.ValidateLimits()
}

func cmdTask(args []string, d deps) int {
	var c task.Config
	f := flag.NewFlagSet("task", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	configPath := f.String("config", "", "configuration file (default $AGENTGUARD_CONFIG, then ~/.config/agentguard/config.json)")
	f.StringVar(&c.Project, "project", "", "project root")
	f.Func("input", "selected relative file or subdirectory (repeatable)", appendValue(&c.Selections))
	f.StringVar(&c.Output, "output", "", "new private output directory outside the project")
	f.StringVar(&c.Profile, "profile", task.Shell, "shell or go")
	f.StringVar(&c.GoRoot, "go-root", "", "dedicated verified Go release directory")
	f.StringVar(&c.GoVersion, "go-version", "", "expected release, e.g. go1.25.0")
	f.StringVar(&c.Launcher, "launcher", defaultLauncher, "approved launcher")
	f.StringVar(&c.CgroupRoot, "cgroup-root", d.getenv("AGENTGUARD_CGROUP_ROOT"), "delegated cgroup v2 root")
	f.StringVar(&c.Fuse2fs, "fuse2fs", d.getenv("FUSE2FS_BIN"), "absolute trusted fuse2fs path")
	f.BoolVar(&c.ReadOnly, "read-only", false, "force a read-only project mount")
	f.StringVar(&c.Network, "network", "disabled", "disabled or controlled")
	f.Func("allow-host", "controlled proxy destination as hostname:port (repeatable)", appendValue(&c.Allow))
	f.DurationVar(&c.Timeout, "deadline", 30*time.Minute, "finite task duration, including setup and cleanup")
	f.DurationVar(&c.StartupTimeout, "startup-timeout", linux.DefaultStartupTimeout, "per-Workload sandbox startup limit (up to 30s)")
	f.DurationVar(&c.ShellTimeout, "shell-timeout", agruntime.DefaultTimeout, "command duration (defaults.timeout or 10m, up to the smaller of limits.max_timeout and 1h)")
	f.Uint64Var(&c.MaxShellCalls, "max-shell-calls", 0, "optional admitted script limit")
	f.Func("script", "run one host-specified script in a sandbox without a model (repeatable)", appendValue(&c.Scripts))
	f.StringVar(&c.Goal, "goal", "", "user goal for the native agent")
	f.StringVar(&c.Model, "model", "", "Responses model")
	f.StringVar(&c.Endpoint, "endpoint", "", "full Responses URL (defaults to OpenAI)")
	auth := f.String("auth", "", "api-key or chatgpt")
	f.Uint64Var(&c.MaxTurns, "max-turns", 32, "maximum dispatched model requests")
	f.IntVar(&c.ContextWindow, "context-window", 0, "known model context size in tokens (optional)")
	// Do not echo a malformed flag, a goal or a command body in diagnostics.
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			f.SetOutput(d.stdout)
			f.PrintDefaults()
			return 0
		}
		fmt.Fprintln(d.stderr, usage)
		return exitUsage
	}
	if f.NArg() != 0 || len(c.Selections) == 0 || c.Timeout <= 0 || c.Project == "" || c.Output == "" || c.ContextWindow < 0 ||
		c.StartupTimeout <= 0 || c.StartupTimeout > linux.MaxStartupTimeout || c.ShellTimeout <= 0 || c.ShellTimeout > agruntime.DefaultMaxTimeout {
		fmt.Fprintln(d.stderr, usage)
		return exitUsage
	}
	if !d.launcherMatchesCheck(c.Launcher) {
		return exitUsage
	}
	for _, name := range []*string{&c.Project, &c.Output, &c.GoRoot} {
		if *name == "" {
			continue
		}
		p, err := absolutePath(*name)
		if err != nil {
			fmt.Fprintln(d.stderr, err)
			return exitUsage
		}
		*name = p
	}
	if err := protectedPaths(c.Project, c.Output, c.GoRoot); err != nil {
		fmt.Fprintln(d.stderr, err)
		return exitUsage
	}
	if c.Fuse2fs == "" {
		c.Fuse2fs = "/usr/bin/fuse2fs"
	}
	if c.CgroupRoot == "" {
		fmt.Fprintln(d.stderr, missingCgroupRoot)
		return exitUsage
	}
	loaded, err := config.Load(*configPath, d.getenv)
	if err != nil {
		fmt.Fprintln(d.stderr, err)
		return exitUsage
	}
	var explicitTimeout, modelFlag bool
	f.Visit(func(k *flag.Flag) {
		switch k.Name {
		case "shell-timeout":
			explicitTimeout = true
		case "auth", "max-turns", "goal", "model", "endpoint", "context-window":
			modelFlag = true
		}
	})
	if err := configureTask(&c.Sandbox, loaded.File, explicitTimeout); err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v (settings from %s)\n", err, loaded.Source())
		return exitUsage
	}
	// Reject an undersized host or invalid operator policy before binding
	// credentials or importing any project data. Runtime rechecks on bind.
	root, err := d.resolveCgroupRoot(c.CgroupRoot)
	if err != nil {
		fmt.Fprintln(d.stderr, err)
		return exitUsage
	}
	c.CgroupRoot, c.Host = root, d.host
	capacity, err := d.host.Capacity(root)
	if err != nil {
		fmt.Fprintln(d.stderr, err)
		return exitUnavailable
	}
	settings, err := runtimeSettings(loaded.File).ResolveLimits(capacity)
	if err == nil {
		_, err = task.ProfileResources(c.Profile, settings.Baseline)
	}
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard: %v (settings from %s)\n", err, loaded.Source())
		var insufficient *hostcheck.InsufficientError
		if errors.As(err, &insufficient) {
			return exitUnavailable
		}
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	if len(c.Scripts) > 0 {
		if modelFlag {
			fmt.Fprintln(d.stderr, "script mode cannot use model options")
			return exitUsage
		}
		c.MaxTurns = 0
	} else {
		if c.Model == "" || strings.TrimSpace(c.Goal) == "" || c.MaxTurns == 0 {
			fmt.Fprintln(d.stderr, usage)
			return exitUsage
		}
		if err := bindCredential(ctx, &c, *auth, d.getenv); err != nil {
			fmt.Fprintln(d.stderr, err)
			return 1
		}
	}
	report, err := task.Run(ctx, c)
	fmt.Fprintf(d.stdout, "%s %s (%s), %d model requests, %d admitted scripts\n", report.TaskID, report.Status, report.Reason, report.Meter.Turns, report.Meter.ShellCalls)
	if err != nil {
		fmt.Fprintf(d.stderr, "agentguard task failed %q\n", err.Error())
	}
	if report.AdmissionRejected(err) {
		fmt.Fprintln(d.stderr, "agentguard: insufficient or unverified host resources. Run 'agentguard doctor' to check available memory and PIDs.")
	}
	if report.Candidate != "" {
		fmt.Fprintf(d.stdout, "Review the unverified result in %q\n", filepath.Join(c.Output, "result"))
	}
	return taskExitCode(report, err)
}

func taskExitCode(report task.Report, err error) int {
	switch report.Status {
	case agent.Timeout:
		return exitTimeout
	case agent.Canceled:
		return exitCanceled
	case agent.BudgetExceeded:
		return 3
	case agent.Completed:
		if report.Mode == "scripts" && (report.LastTool == nil || report.LastTool.Outcome != toolgateway.Succeeded) {
			return 1
		}
		if err == nil {
			return 0
		}
	}
	return 1
}

// agentguard-shell serves one host-bound task on stdin/stdout.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

const (
	pipeTimeout   = 2 * time.Second
	exportTimeout = 15 * time.Second
)

func main() {
	// Keep signal handling installed until process exit. Restoring SIGTERM
	// after a successful link could turn a committed result into exit 143.
	ctx, _ := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, in io.Reader, out, log io.Writer) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sink := audit.NewStream(log, pipeTimeout, cancel)
	var reason string
	if len(args) == 3 && args[0] == "publish-result" {
		if err := publishStaged(ctx, args[1], args[2], os.Link); err != nil {
			reason = "publication_failed"
		}
	} else {
		reason = session(ctx, args, in, out, sink)
	}
	if reason != "" {
		sink.Record(audit.Event{Time: time.Now(), Type: "session_failed", Reason: reason})
	}
	// Successful sessions already flushed all events before export. A late
	// shutdown error cannot revoke a committed result.
	_ = sink.Close()
	if reason != "" {
		return 1
	}
	return 0
}

// Only fixed reason codes may cross the audit boundary. In particular,
// flag parsing and filesystem errors can contain private host paths.
func session(ctx context.Context, args []string, in io.Reader, stdout io.Writer, sink *audit.Stream) string {
	flags := flag.NewFlagSet("agentguard-shell", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("workspace-root", "", "trusted quota-backed workspace root")
	source := flags.String("source-dir", "", "selected input directory to stage")
	result := flags.String("result", "", "new private file for the owner to receive changes after finish")
	stage := flags.String("stage-dir", "", "private wrapper directory for handoff after unmount")
	launcher := flags.String("launcher", "/usr/local/libexec/agentguard-launcher", "trusted AgentGuard launcher")
	cgroup := flags.String("cgroup-root", "", "delegated AgentGuard cgroup root")
	maxCalls := flags.Uint64("max-calls", 0, "optional admitted-call limit")
	deadline := flags.Duration("deadline", 0, "optional session lifetime from startup")
	ceiling := flags.Duration("max-timeout", agruntime.DefaultMaxTimeout, "host command timeout ceiling (up to 24h)")
	access := flags.String("workspace-access", "read_write", "host-selected workspace ceiling")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return ""
		}
		return "invalid_configuration"
	}
	mode := workload.WorkspaceAccess(*access)
	if flags.NArg() != 0 || *root == "" || *cgroup == "" || !mode.Valid() || *deadline < 0 ||
		(*stage != "" && *result != "") ||
		*ceiling <= 0 || *ceiling > agruntime.MaxTimeoutCeiling {
		return "invalid_configuration"
	}

	if *deadline != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *deadline)
		defer cancel()
	}
	until, _ := ctx.Deadline()

	files, err := linux.OfflineFiles()
	if err != nil {
		return "offline_tools_unavailable"
	}
	inputs, err := snapshotFiles(ctx, *source)
	if err != nil {
		return "invalid_inputs"
	}

	rt, err := agruntime.New(agruntime.Config{
		CgroupRoot: *cgroup,
		Audit:      sink,
		Baseline:   agruntime.Baseline{MaxTimeout: *ceiling},
		Sandbox: &agruntime.SandboxConfig{
			Launcher:       *launcher,
			RootfsBase:     "/tmp",
			StartupTimeout: linux.DefaultStartupTimeout,
			Files:          files,
		},
	})
	if err != nil {
		return "runtime_unavailable"
	}
	policy := toolgateway.StaticPolicy{
		ID: "shell-local", Version: "1", WorkspaceRoot: *root,
		MaxWorkspaceAccess: mode,
		ShellRules: []toolgateway.ShellRule{{
			SubjectID: "pi", TaskID: "session", Resource: "task-shell",
			Resources:          workload.ResourceSpec{MemoryBytes: 128 << 20, MaxTasks: 128, CPUMilliCores: 500},
			MaxWorkspaceAccess: mode, MaxTimeout: *ceiling,
			MaxStorageBytes: storageBytes, MaxStorageFiles: storageFiles,
		}},
	}
	gateway, err := toolgateway.New(rt, policy, sink)
	if err != nil {
		return "invalid_policy"
	}
	binding, err := gateway.BindShellTask("pi", "session", toolgateway.ShellTaskOptions{
		MaxWorkspaceAccess: mode, Inputs: inputs, Deadline: until, MaxCalls: *maxCalls,
	})
	if err != nil {
		return "binding_failed"
	}
	err = writeFrame(ctx, stdout, readyFrame{
		Op: "ready", WorkspaceAccess: mode, MaxScriptBytes: toolgateway.MaxShellScriptBytes,
		DefaultTimeout: min(agruntime.DefaultTimeout, *ceiling).Seconds(), MaxTimeout: ceiling.Seconds(),
	})
	if err == nil {
		err = serve(ctx, in, stdout, sink.Flush, func(ctx context.Context, req toolgateway.ShellRequest) toolgateway.ToolResult {
			return gateway.ExecuteShell(ctx, binding, req)
		})
	}
	if err != nil || ctx.Err() != nil {
		if _, closeErr := gateway.CancelTask(binding); closeErr != nil {
			return "cleanup_failed"
		}
		return "session_canceled"
	}
	out, err := gateway.CloseTask(binding)
	if err != nil {
		return "cleanup_failed"
	}
	if sink.Flush() != nil || ctx.Err() != nil {
		return "session_canceled"
	}
	if *result != "" || *stage != "" {
		exportCtx, cancel := context.WithTimeout(ctx, exportTimeout)
		defer cancel()
		dst := *result
		if *stage != "" {
			// The wrapper checks this same cutoff after releasing the FUSE volume.
			until, _ := exportCtx.Deadline()
			err := publish(exportCtx, filepath.Join(*stage, "publish-before"), func(w io.Writer) error {
				_, err := io.WriteString(w, strconv.FormatInt(until.UnixNano(), 10)+"\n")
				return err
			})
			if err != nil {
				return "export_failed"
			}
			dst = filepath.Join(*stage, "result")
		}
		if err := writeResult(exportCtx, dst, inputs, out); err != nil {
			return "export_failed"
		}
	}
	return ""
}

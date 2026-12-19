package toolgateway

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// This benign public-ingress test uses the existing installed launcher and
// delegated cgroup. It neither installs policy nor changes host protections.
func TestGatewaySandboxIntegration(t *testing.T) {
	root, launcher := os.Getenv("AGENTGUARD_CGROUP_ROOT"), os.Getenv("AGENTGUARD_LAUNCHER")
	if root == "" && launcher == "" {
		t.Skip("requires AGENTGUARD_CGROUP_ROOT and AGENTGUARD_LAUNCHER; real sandbox execution not verified")
	}
	if root == "" || launcher == "" {
		t.Fatal("explicit sandbox prerequisites are incomplete")
	}
	files, err := linux.ShellFiles()
	if err != nil {
		t.Fatal(err)
	}
	// Keep the Runtime default: the installed AppArmor profile permits
	// mounts directly under /tmp/agentguard-rootfs-*.
	c := &collector{}
	rt, err := agruntime.New(agruntime.Config{CgroupRoot: root, Audit: c,
		Sandbox: &agruntime.SandboxConfig{Launcher: launcher, Files: files}})
	if err != nil {
		t.Fatal(err)
	}
	over := testPolicy()
	over.Rules[0].Limits.Resources.MemoryBytes = rt.Baseline().MaxMemoryBytes + 1
	var rejected *agruntime.RejectedError
	if bad, err := New(rt, over, c); bad != nil || !errors.As(err, &rejected) ||
		rejected.Reason != agruntime.ReasonRejectedBaseline || rejected.Detail != "memory" || len(c.events) != 0 {
		t.Fatalf("expected configuration rejection before admission, got %v, events=%v", err, c.events)
	}
	g, err := New(rt, managedTestPolicy(t), c)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := g.BindTask("agent-1", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	defer g.CloseTask(binding)
	denied := testRequest()
	denied.Command.Args[1] = "printf denied"
	result := g.Execute(context.Background(), binding, denied)
	if result.Decision != Deny || result.WorkloadID != "" || result.Execution != nil || len(c.events) != 2 {
		t.Fatalf("denied result=%+v audit=%+v", result, c.events)
	}
	for _, event := range c.events {
		if event.WorkloadID != "" || event.Gateway != "tool" {
			t.Fatal("denial reached Runtime", event)
		}
	}
	// Runtime's runSandboxIntegration checks the exact rootfs and cgroup
	// paths. At the Gateway boundary check each Workload's cleanup result
	// and lifecycle, even when other packages share the delegated root.
	want := []audit.EventType{
		audit.EventToolExecution, audit.EventWorkloadValidating, audit.EventWorkloadPreparing,
		audit.EventWorkloadStarting, audit.EventWorkloadStarted, audit.EventCleanupStarted,
		audit.EventWorkloadFinished, audit.EventToolCompleted,
	}
	for i := 0; i < 2; i++ {
		allowed := g.Execute(context.Background(), binding, testRequest())
		if allowed.Decision != Allow || allowed.Outcome != Succeeded || allowed.Execution == nil ||
			allowed.Execution.State != workload.StateFinished || !allowed.Execution.GuestExited ||
			allowed.Execution.CleanupFailed || allowed.Execution.ResourcesRetained ||
			allowed.Execution.Stdout != "approved" || allowed.Execution.Stderr != "" || allowed.Execution.ExitCode != 0 ||
			allowed.RequestID == result.RequestID || allowed.WorkloadID == "" || allowed.WorkloadID == result.WorkloadID {
			t.Fatalf("allowed result=%+v execution=%+v", allowed, allowed.Execution)
		}
		var lifecycle []audit.EventType
		for _, event := range c.events {
			if event.WorkloadID != allowed.WorkloadID {
				continue
			}
			if event.Gateway == "tool" && event.RequestID != allowed.RequestID {
				t.Fatalf("wrong request for Workload %s: %+v", allowed.WorkloadID, event)
			}
			lifecycle = append(lifecycle, event.Type)
		}
		if !slices.Equal(lifecycle, want) {
			t.Fatalf("Workload %s lifecycle = %v, want %v", allowed.WorkloadID, lifecycle, want)
		}
		result = allowed
	}
}

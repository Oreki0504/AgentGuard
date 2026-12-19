package toolgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

const workspaceMarker = "private-go-source"

// As in TestSandboxGuest, use the test binary as the exact approved Guest.
// The command runs in the disposable /workspace with private scratch in /tmp.
func TestGatewayWorkspaceGuest(t *testing.T) {
	if os.Getenv("AGENTGUARD_WORKSPACE_GUEST") != "1" {
		return
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	label, err := os.ReadFile("/proc/self/attr/apparmor/current")
	must(err)
	status, err := os.ReadFile("/proc/self/status")
	must(err)
	if string(label) != "agentguard-launcher//workload (enforce)\n" ||
		!strings.Contains(string(status), "NoNewPrivs:\t1\n") || !strings.Contains(string(status), "Seccomp:\t2\n") {
		t.Fatal("missing restricted Guest protections")
	}
	if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); err != syscall.EPERM {
		if err == nil {
			syscall.Close(fd)
		}
		t.Fatalf("socket(AF_INET, SOCK_STREAM, 0) returned %v", err)
	}
	if _, err := os.Stat("/scratch"); !os.IsNotExist(err) {
		t.Fatalf("inherited host scratch: %v", err)
	}
	// O_EXCL also catches scratch files left by a previous request.
	tmp, err := os.OpenFile("/tmp/marker", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	_, err = tmp.WriteString("scratch")
	must(err)
	must(tmp.Close())

	write := func(path, data string) error { return os.WriteFile(path, []byte(data), 0600) }
	action := os.Args[len(os.Args)-1]
	switch action {
	case "seed", "hold", "private", "command-only":
		entries, err := os.ReadDir("/workspace")
		must(err)
		if len(entries) != 0 {
			t.Fatal("expected empty workspace", entries)
		}
		if action == "private" || action == "command-only" {
			must(write("temporary", "private"))
			break
		}
		must(write("old", "rename"))
		must(write("trash", "unlink"))
		must(write("main.go", workspaceMarker))
		if action == "hold" {
			time.Sleep(time.Minute)
		}
	case "read":
		data, err := os.ReadFile("main.go")
		must(err)
		fmt.Print(string(data))
	case "change":
		ops := []error{
			write("new", "created"),
			write("main.go", "changed"),
			os.Rename("old", "renamed"),
			os.Remove("trash"),
		}
		denied := 0
		for _, err := range ops {
			if errors.Is(err, syscall.EROFS) {
				denied++
			} else {
				must(err)
			}
		}
		if denied != 0 {
			fmt.Printf("EROFS=%d", denied)
			os.Exit(42)
		}
	default:
		t.Fatal("unknown probe")
	}
	os.Exit(0)
}

func workspaceProbe(action string, mode workload.WorkspaceAccess) ToolRequest {
	return ToolRequest{
		Command: Command{Executable: "/bin/probe", Args: []string{"-test.run=^TestGatewayWorkspaceGuest$", "--", action},
			WorkingDir: "/workspace", Env: []string{"AGENTGUARD_WORKSPACE_GUEST=1"}},
		Capabilities: []Capability{CommandExecution}, WorkspaceAccess: mode,
	}
}

func checkWorkspaceFiles(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(want) {
		t.Fatalf("entries=%v want=%v err=%v", entries, want, err)
	}
	for name, expected := range want {
		content, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(content) != expected {
			t.Fatalf("%s=%q want=%q err=%v", name, content, expected, err)
		}
	}
}

// Inspect only the active writer's cgroup. Other test packages may share
// the delegated root and create or remove sibling groups concurrently.
func writerCgroup(t *testing.T, c *collector, root string) string {
	t.Helper()
	c.mu.Lock()
	i := slices.IndexFunc(c.events, func(e audit.Event) bool {
		return e.Type == audit.EventToolExecution && e.TaskID == "b"
	})
	var pid int
	if i >= 0 {
		for _, e := range c.events[i:] {
			if e.WorkloadID == c.events[i].WorkloadID && e.Type == audit.EventWorkloadStarting {
				pid = e.PID
			}
		}
	}
	c.mu.Unlock()
	group, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	name := filepath.Base(strings.TrimSpace(string(group)))
	if err != nil || !strings.HasPrefix(name, "agentguard-") {
		t.Fatalf("writer cgroup=%q err=%v", group, err)
	}
	path := filepath.Join(root, name)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGatewayWorkspaceIntegration(t *testing.T) {
	root, launcher := os.Getenv("AGENTGUARD_CGROUP_ROOT"), os.Getenv("AGENTGUARD_LAUNCHER")
	if root == "" && launcher == "" {
		t.Skip("requires AGENTGUARD_CGROUP_ROOT and AGENTGUARD_LAUNCHER to verify workspace enforcement")
	}
	if root == "" || launcher == "" {
		t.Fatal("explicit sandbox prerequisites are incomplete")
	}
	const ro, rw, none = workload.WorkspaceReadOnly, workload.WorkspaceReadWrite, workload.WorkspaceNone
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixed, scratch := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(fixed, "legacy"), []byte("hidden"), 0600); err != nil {
		t.Fatal(err)
	}
	c := &collector{}
	rt, err := agruntime.New(agruntime.Config{CgroupRoot: root, Audit: c, Sandbox: &agruntime.SandboxConfig{
		Launcher: launcher, Files: []linux.File{{Source: exe, Target: "/bin/probe"}},
		Mounts: []linux.BindMount{{Source: fixed, Target: "/workspace"}, {Source: scratch, Target: "/scratch"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	p := workspaceTestPolicy(t)
	rule := p.Rules[0]
	rule.Resource = "task-files"
	rule.Limits.Timeout = 20 * time.Second
	p.Rules = nil
	for _, task := range []string{"a", "b", "project", "editable", "replaced"} {
		for _, action := range []string{"seed", "hold", "read", "change", "private", "command-only"} {
			r := rule
			r.TaskID, r.Command = task, workspaceProbe(action, "").Command
			if action == "command-only" {
				r.MaxWorkspaceAccess = ""
			}
			p.Rules = append(p.Rules, r)
		}
	}
	g, err := New(rt, p, c)
	if err != nil {
		t.Fatal(err)
	}
	execute := func(b Binding, action string, mode, granted workload.WorkspaceAccess, stdout string) ToolResult {
		t.Helper()
		r := g.Execute(t.Context(), b, workspaceProbe(action, mode))
		e := r.Execution
		outcome, code := Succeeded, 0
		if action == "change" && granted == ro {
			outcome, code = CommandFailed, 42
		}
		if r.Decision != Allow || r.WorkloadID == "" || r.GrantedAccess != granted || r.Outcome != outcome ||
			e == nil || !e.GuestExited || e.State != workload.StateFinished || e.ExitCode != code ||
			e.Stdout != stdout || e.Stderr != "" || e.CleanupFailed || e.ResourcesRetained {
			t.Fatalf("%s: result=%+v execution=%+v", action, r, e)
		}
		return r
	}
	deny := func(b Binding, req ToolRequest) {
		t.Helper()
		r := g.Execute(t.Context(), b, req)
		if r.Decision != Deny || r.WorkloadID != "" || r.Execution != nil || r.Outcome != NotStarted {
			t.Fatalf("expected denial before Workload creation: %+v", r)
		}
	}
	before := map[string]string{"main.go": workspaceMarker, "old": "rename", "trash": "unlink"}
	after := map[string]string{"main.go": "changed", "renamed": "rename", "new": "created"}

	opens := make(chan Binding, 2)
	for range 2 {
		go func() {
			binding, err := g.BindTask(rule.SubjectID, "a")
			if err != nil {
				t.Error(err)
			}
			opens <- binding
		}()
	}
	a, again := <-opens, <-opens
	first := execute(a, "seed", "", rw, "")
	second := execute(again, "read", ro, ro, workspaceMarker)
	if first.WorkloadID == second.WorkloadID {
		t.Fatal("workspace continuity requires distinct Workloads")
	}
	execute(a, "private", none, none, "")
	execute(a, "command-only", "", none, "")
	deny(a, workspaceProbe("command-only", rw))
	unknown := workspaceProbe("read", ro)
	unknown.Capabilities = append(unknown.Capabilities, "network")
	deny(a, unknown)
	deny(Binding{}, workspaceProbe("read", ro))
	deny(a, workspaceProbe("unmatched", ro))
	entries, err := os.ReadDir(p.WorkspaceRoot)
	if err != nil || len(entries) != 1 {
		t.Fatalf("managed task entries=%v err=%v", entries, err)
	}
	dirA := filepath.Join(p.WorkspaceRoot, entries[0].Name())
	checkWorkspaceFiles(t, dirA, before)
	t.Log("concurrent bindings shared one workspace across distinct Workloads. none and command-only used private storage")

	// B starts empty and keeps a write mount live while another B request
	// encounters EROFS and A changes its own files with the same command.
	b, err := g.BindTask(rule.SubjectID, "b")
	if err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(p.WorkspaceRoot)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected two managed workspaces: %v err=%v", entries, err)
	}
	var dirB string
	for _, entry := range entries {
		if entry.Name() != filepath.Base(dirA) {
			dirB = filepath.Join(p.WorkspaceRoot, entry.Name())
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan ToolResult, 1)
	go func() {
		defer close(done)
		done <- g.Execute(ctx, b, workspaceProbe("hold", rw))
	}()
	defer func() {
		cancel()
		<-done // Drain even if an assertion fails with the writer still running.
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, err := os.ReadFile(filepath.Join(dirB, "main.go"))
		if err == nil && string(data) == workspaceMarker {
			break
		}
		select {
		case r := <-done:
			t.Fatalf("writer ended early: %+v execution=%+v", r, r.Execution)
		case <-time.After(10 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatalf("writer not ready: %v", err)
			}
		}
	}
	group := writerCgroup(t, c, root)
	failed := execute(b, "change", ro, ro, "EROFS=4")
	checkWorkspaceFiles(t, dirB, before)
	execute(a, "change", rw, rw, "")
	checkWorkspaceFiles(t, dirA, after)
	execute(a, "read", ro, ro, "changed")
	output, err := g.CloseTask(a)
	if err != nil || output.Partial || output.Path != dirA || output.WorkspaceID == "" {
		t.Fatalf("retrieval: %+v err=%v", output, err)
	}
	checkWorkspaceFiles(t, output.Path, after)
	deny(a, workspaceProbe("read", ro))
	partial, err := g.CancelTask(b)
	writer := <-done
	if err != nil || !partial.Partial || partial.Path != dirB || partial.WorkspaceID == output.WorkspaceID ||
		writer.Outcome != Canceled || writer.Execution == nil || !writer.Execution.Canceled ||
		writer.Execution.CleanupFailed || writer.Execution.ResourcesRetained {
		t.Fatalf("cancellation: %+v err=%v writer=%+v execution=%+v", partial, err, writer, writer.Execution)
	}
	if _, err := os.Stat(group); !os.IsNotExist(err) {
		t.Fatalf("writer cgroup remains after cancellation: %v", err)
	}
	checkWorkspaceFiles(t, partial.Path, before)
	deny(b, workspaceProbe("read", ro))
	t.Log("read-only create/overwrite/rename/unlink returned EROFS. Writable control persisted all four. Cancellation preserved partial output and removed the writer cgroup")

	project := t.TempDir()
	for name, body := range before {
		if err := os.WriteFile(filepath.Join(project, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	view, err := g.AttachTask(rule.SubjectID, "project", project, "")
	if err != nil {
		t.Fatal(err)
	}
	deny(view, workspaceProbe("change", rw))
	execute(view, "change", "", ro, "EROFS=4")
	if out, err := g.CloseTask(view); err != nil || out.Path != "" {
		t.Fatalf("read-only project: %+v err=%v", out, err)
	}
	checkWorkspaceFiles(t, project, before)
	edit, err := g.AttachTask(rule.SubjectID, "editable", project, rw)
	if err != nil {
		t.Fatal(err)
	}
	execute(edit, "read", "", ro, workspaceMarker)
	execute(edit, "change", rw, rw, "")
	if out, err := g.CloseTask(edit); err != nil || out.Path != "" {
		t.Fatalf("writable project: %+v err=%v", out, err)
	}
	checkWorkspaceFiles(t, project, after)

	stale, err := g.AttachTask(rule.SubjectID, "replaced", project, rw)
	if err != nil {
		t.Fatal(err)
	}
	execute(stale, "read", ro, ro, "changed")
	original := filepath.Join(t.TempDir(), "original")
	if err := os.Rename(project, original); err != nil {
		t.Fatal(err)
	}
	for _, replaced := range []bool{false, true} {
		if replaced {
			if err := os.Mkdir(project, 0700); err != nil {
				t.Fatal(err)
			}
		}
		r := g.Execute(t.Context(), stale, workspaceProbe("seed", rw))
		if r.Outcome != NotStarted && r.Outcome != RuntimeFailed {
			t.Fatalf("Guest ran on an invalid source: %+v", r)
		}
		for _, event := range c.events {
			if event.WorkloadID == r.WorkloadID && event.Type == audit.EventWorkloadStarted {
				t.Fatalf("started Guest on an invalid source: %+v", event)
			}
		}
	}
	if out, err := g.CloseTask(stale); err != nil || out.Path != "" {
		t.Fatalf("close replaced project: %+v err=%v", out, err)
	}
	checkWorkspaceFiles(t, original, after)
	checkWorkspaceFiles(t, project, nil)
	checkWorkspaceFiles(t, fixed, map[string]string{"legacy": "hidden"})
	checkWorkspaceFiles(t, scratch, nil)

	var correlated []audit.EventType
	for _, event := range c.events {
		if event.RequestID != failed.RequestID {
			continue
		}
		if event.SubjectID != rule.SubjectID || event.TaskID != "b" || event.PolicyVersion != p.Version ||
			event.WorkspaceID != partial.WorkspaceID || event.WorkspaceSource != "managed" ||
			event.RequestedAccess != string(ro) || event.GrantedAccess != string(ro) ||
			event.Decision != string(Allow) || event.Type != audit.EventToolDecision && event.WorkloadID != failed.WorkloadID ||
			event.Type == audit.EventToolCompleted && event.Outcome != string(CommandFailed) {
			t.Fatalf("incorrect read-only audit: %+v", event)
		}
		correlated = append(correlated, event.Type)
	}
	if !slices.Equal(correlated, []audit.EventType{audit.EventToolDecision, audit.EventToolExecution, audit.EventToolCompleted}) {
		t.Fatalf("incomplete correlation: %v", correlated)
	}
	data, err := json.Marshal(c.events)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{workspaceMarker, p.WorkspaceRoot, project, fixed, scratch, "AGENTGUARD_WORKSPACE_GUEST"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("audit leaked workspace data")
		}
	}
	t.Log("attached projects retained and missing/replaced sources rejected. Probes verified private /tmp, AppArmor enforce, NoNewPrivs=1, Seccomp=2 and socket(AF_INET, SOCK_STREAM, 0) = EPERM")
}

package toolgateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

const (
	managed  = "managed"
	attached = "attached"
)

type taskState uint8

const (
	reserved taskState = iota
	active
	closing
	closed
)

// Each task serializes binding, admission and closure independently. The
// Gateway keeps closed entries so stale bindings can never regain authority.
type task struct {
	subjectID, taskID      string
	mu                     sync.Mutex
	state                  taskState
	running                sync.WaitGroup
	ctx                    context.Context
	cancel                 context.CancelFunc
	partial, cleanupFailed bool

	// Immutable while active. Close releases the host path and directory pin.
	source, path, workspaceID string
	maxAccess                 workload.WorkspaceAccess
	workspace                 *agruntime.Workspace
	shell                     *shellTask
}

// TaskOutput belongs only to trusted host code. Path locates retained managed
// output. The owner explicitly removes it when done. Attachments stay in place.
type TaskOutput struct {
	WorkspaceID string
	Path        string `json:"-"`
	Partial     bool
	Attempts    uint64
	Admitted    uint64
}

// guestOutput masks literal workspace locations in diagnostics, including
// the escaped form used in mount listings. Guest output remains untrusted.
func (t *task) guestOutput(text string) string {
	if text == "" {
		return ""
	}
	if t.shell != nil && t.shell.rule.GoToolchain != nil {
		text = strings.ReplaceAll(text, t.shell.rule.GoCacheRoot, "/cache/go")
	}
	if strings.ContainsAny(t.path, " \\\t") {
		escaped := strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`).Replace(t.path)
		text = strings.ReplaceAll(text, escaped, "/workspace")
	}
	return strings.ReplaceAll(text, t.path, "/workspace")
}

// BindTask creates a private managed directory on first use. Only the trusted
// host may bind a verified caller and task, or retrieve the result at close.
func (g *Gateway) BindTask(subjectID, taskID string) (Binding, error) {
	return g.bind(context.Background(), subjectID, taskID, managed, "", workload.WorkspaceReadWrite, nil)
}

// AttachTask never substitutes managed storage for a missing project. The
// host must explicitly opt in to a writable ceiling. Omission defaults to RO.
func (g *Gateway) AttachTask(subjectID, taskID, path string, maxAccess workload.WorkspaceAccess) (Binding, error) {
	if maxAccess == "" {
		maxAccess = workload.WorkspaceReadOnly
	}
	if !maxAccess.Valid() || !cleanPath(path) || path == "/" {
		return Binding{}, fmt.Errorf("invalid attachment")
	}
	if g != nil {
		root := g.policy.WorkspaceRoot
		if root != "" && (root == path || strings.HasPrefix(root, path+"/") || strings.HasPrefix(path, root+"/")) {
			return Binding{}, fmt.Errorf("attachment overlaps managed storage")
		}
	}
	return g.bind(context.Background(), subjectID, taskID, attached, path, maxAccess, nil)
}

func (g *Gateway) bind(ctx context.Context, subjectID, taskID, source, path string, limit workload.WorkspaceAccess, opts *ShellTaskOptions) (Binding, error) {
	if ctx == nil || !g.ready() || !validID(subjectID) || !validID(taskID) {
		return Binding{}, fmt.Errorf("invalid trusted binding")
	}
	if err := ctx.Err(); err != nil {
		return Binding{}, err
	}
	shell, err := g.shellBinding(subjectID, taskID, opts)
	if err != nil {
		return Binding{}, err
	}
	g.mu.Lock()
	t := g.tasks[taskID]
	if t == nil {
		t = &task{subjectID: subjectID, taskID: taskID}
		g.tasks[taskID] = t
	}
	g.mu.Unlock()
	if t.subjectID != subjectID {
		return Binding{}, fmt.Errorf("conflicting task owner")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	b := Binding{gateway: g, subjectID: subjectID, taskID: taskID}
	if t.cleanupFailed {
		return Binding{}, fmt.Errorf("previous workload cleanup incomplete")
	}
	if t.state == active {
		if t.shell != nil || shell != nil {
			return Binding{}, fmt.Errorf("shell task already bound")
		}
		if source != t.source || limit != t.maxAccess || (source == attached && path != t.path) {
			return Binding{}, fmt.Errorf("conflicting task workspace")
		}
		if err := t.workspace.Check(); err != nil {
			return Binding{}, err
		}
		return b, nil
	}
	if t.state != reserved {
		return Binding{}, fmt.Errorf("task is closing or closed")
	}
	t.workspaceID = "ws-" + rand.Text()
	t.source, t.maxAccess, t.shell = source, limit, shell
	if source == managed {
		err = g.provision(ctx, t, opts)
	} else {
		err = g.openWorkspace(t, path, nil)
	}
	if err != nil {
		return Binding{}, err
	}
	if shell != nil && !shell.deadline.IsZero() {
		t.ctx, t.cancel = context.WithDeadline(ctx, shell.deadline)
	} else {
		t.ctx, t.cancel = context.WithCancel(ctx)
	}
	t.state = active
	return b, nil
}

func (g *Gateway) openWorkspace(t *task, path string, created os.FileInfo) error {
	ws, err := agruntime.OpenWorkspace(t.workspaceID, path)
	if err != nil {
		return err
	}
	if created != nil && !ws.Matches(created) {
		return errors.Join(fmt.Errorf("managed workspace changed during creation"), ws.Close())
	}
	if t.shell != nil && t.shell.rule.GoToolchain != nil {
		if g.policy.limit(t.shell.rule.preflight(), t) == workload.WorkspaceNone {
			return errors.Join(fmt.Errorf("Go requires a workspace grant"), ws.Close())
		}
		if err := ws.EnableGo(t.shell.rule.GoToolchain, t.shell.rule.GoCacheRoot); err != nil {
			return errors.Join(err, ws.Close())
		}
	}
	if g.check != nil {
		if err := g.check(g.policy.taskSpecs(t), sampleWorkloadID, ws); err != nil {
			return errors.Join(fmt.Errorf("incompatible task workspace: %w", err), ws.Close())
		}
	}
	t.path, t.workspace = path, ws
	return nil
}

func (g *Gateway) lookup(b Binding) *task {
	if !g.ready() || b.gateway != g {
		return nil
	}
	g.mu.Lock()
	t := g.tasks[b.taskID]
	g.mu.Unlock()
	if t == nil || t.subjectID != b.subjectID {
		return nil
	}
	return t
}

// acquire linearizes admission against close, including the interval between
// the decision and Workload creation. Preview never increments the counter.
func (g *Gateway) acquire(b Binding, execute bool) *task {
	t := g.lookup(b)
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// A shell task with failed cleanup is still bound until close. Meter
	// its rejected calls and correlate their audit records to this task.
	if t.state != active || t.cleanupFailed && (!execute || t.shell == nil) {
		return nil
	}
	if execute {
		t.running.Add(1)
		if t.shell != nil {
			t.shell.attempts++
		}
	}
	return t
}

// Seal admission before reporting the failure. Other exact commands may
// already be using this workspace, so signal them to stop as well.
func (t *task) failCleanup() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cleanupFailed = true
	t.cancel()
}

func (t *task) release(result ToolResult) {
	if result.Decision == Allow {
		t.mu.Lock()
		if t.shell != nil {
			t.shell.busy = false
		}
		t.partial = t.partial || result.Outcome != Succeeded
		t.mu.Unlock()
	}
	t.running.Done()
}

// CloseTask seals admission and waits for outstanding executions and cleanup.
func (g *Gateway) CloseTask(b Binding) (TaskOutput, error) {
	return g.finishTask(b, false)
}

// CancelTask also signals every admitted execution and marks output partial.
func (g *Gateway) CancelTask(b Binding) (TaskOutput, error) {
	return g.finishTask(b, true)
}

func (g *Gateway) finishTask(b Binding, cancel bool) (TaskOutput, error) {
	t := g.lookup(b)
	if t == nil {
		return TaskOutput{}, fmt.Errorf("unverified binding")
	}
	t.mu.Lock()
	if t.state != active {
		t.mu.Unlock()
		return TaskOutput{}, fmt.Errorf("task is not active")
	}
	t.state = closing
	t.mu.Unlock()
	if cancel {
		t.cancel()
	}
	t.running.Wait()
	expired := t.ctx.Err() == context.DeadlineExceeded
	t.cancel()
	out := TaskOutput{WorkspaceID: t.workspaceID, Partial: cancel || expired || t.partial}
	if t.shell != nil {
		out.Attempts, out.Admitted = t.shell.attempts, t.shell.admitted
	}
	var err error
	if t.cleanupFailed {
		err = fmt.Errorf("workload cleanup could not be confirmed")
	} else if t.source == managed {
		err = t.workspace.Check()
		if err == nil && t.shell != nil {
			err = g.checkShellStorage(t)
		}
		if err == nil {
			out.Path = t.path
		}
	}
	err = errors.Join(err, t.workspace.Close())
	if err != nil {
		out.Path = ""
		out.Partial = true
	}
	t.mu.Lock()
	t.state = closed
	// Keep the ID reservation, release host-only references after the drain.
	t.ctx, t.cancel, t.workspace, t.path = nil, nil, nil, ""
	t.mu.Unlock()
	return out, err
}

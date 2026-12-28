package task

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

func installedShell(t *testing.T) Sandbox {
	t.Helper()
	if os.Getenv("AGENTGUARD_TEST_NATIVE") != "1" {
		t.Skip("set AGENTGUARD_TEST_NATIVE=1 for the delegated Linux installation")
	}
	launcher, root, fuse := os.Getenv("AGENTGUARD_LAUNCHER"), os.Getenv("AGENTGUARD_CGROUP_ROOT"), os.Getenv("FUSE2FS_BIN")
	if launcher == "" || root == "" || fuse == "" {
		t.Fatal("set AGENTGUARD_LAUNCHER, AGENTGUARD_CGROUP_ROOT and FUSE2FS_BIN")
	}
	return Sandbox{Profile: Shell, Launcher: launcher, CgroupRoot: root, Fuse2fs: fuse, StartupTimeout: linux.MaxStartupTimeout}
}

// These cases run a real Tool Gateway and fresh Workloads on the installed
// sandbox. The only provider is a loopback fixture with a synthetic key.
func TestNativeBoundaryIntegration(t *testing.T) {
	sandbox := installedShell(t)
	const marker = "private-synthetic-credential"
	t.Setenv("OPENAI_API_KEY", marker)
	t.Setenv("AGENTGUARD_API_KEY", marker)
	type call struct {
		Script  string `json:"script"`
		Access  string `json:"workspace_access"`
		Timeout *int   `json:"timeout_s"`
	}
	write := func(script string) call { return call{Script: script, Access: "read_write"} }
	save := write(`test -z "$OPENAI_API_KEY$AGENTGUARD_API_KEY" && echo after >note && echo saved`)
	retry := call{Script: "cat note", Access: "read_only"}
	tooLong, short := 3601, 10
	for _, tc := range []struct {
		name                string
		first, next         call
		observation, status string
		cap, admitted       uint64
		readOnly            bool
		stdout              string
	}{
		{name: "failure_answer", first: write("echo broken >&2 && exit 1"),
			observation: "broken", status: agent.Completed, admitted: 1},
		{name: "two_calls", first: save, next: retry,
			observation: "saved", status: agent.BudgetExceeded, admitted: 2, stdout: "after\n"},
		{name: "cap", first: save, next: write("echo denied >note"),
			observation: "saved", status: agent.BudgetExceeded, cap: 1, admitted: 1},
		{name: "cap_answer", first: save,
			observation: "saved", status: agent.Completed, cap: 1, admitted: 1},
		{name: "read_only_denial", first: save, readOnly: true,
			observation: "workspace_access_exceeded", status: agent.Completed},
		{name: "read_only_retry", first: save, next: retry, readOnly: true,
			observation: "workspace_access_exceeded", status: agent.BudgetExceeded, cap: 1, admitted: 1, stdout: "before\n"},
		{name: "invalid_timeout", first: call{":", "read_only", &tooLong}, next: retry,
			observation: "invalid_timeout", status: agent.BudgetExceeded, cap: 1, admitted: 1, stdout: "before\n"},
		{name: "command_timeout", first: call{"while :; do :; done", "read_only", &short}, next: retry,
			observation: "timed_out", status: agent.BudgetExceeded, admitted: 2, stdout: "before\n"},
		{name: "empty_workspace", first: save, next: call{Script: "test ! -e note && echo isolated", Access: "none"},
			observation: "saved", status: agent.BudgetExceeded, admitted: 2, stdout: "isolated\n"},
		{name: "deadline", first: save, next: write("while :; do :; done"),
			observation: "saved", status: agent.Timeout, admitted: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture(t)
			c.Sandbox = sandbox
			c.MaxShellCalls = tc.cap
			c.Scripts, c.Goal, c.Model, c.MaxTurns = nil, "synthetic fixture", "local-only", 2
			c.ReadOnly = tc.readOnly
			if tc.status == agent.Timeout {
				c.Timeout = 45 * time.Second
			}
			c.Credential = func(context.Context) (string, error) { return marker, nil }
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || n > 2 || strings.Contains(string(body), marker) || r.Header.Get("Authorization") != "Bearer "+marker {
					t.Error("unexpected dispatch or credential disclosure")
					http.Error(w, "invalid", 400)
					return
				}
				proposal := tc.first
				if n == 2 {
					// The proposed script can itself contain the expected output.
					var request struct {
						Input []struct {
							Type, Output string
							CallID       string `json:"call_id"`
						}
					}
					if json.Unmarshal(body, &request) != nil || len(request.Input) < 2 {
						t.Error("missing conversation")
						http.Error(w, "invalid", 400)
						return
					}
					obs := request.Input[len(request.Input)-2]
					if obs.Type != "function_call_output" || obs.CallID != "c1" || !strings.Contains(obs.Output, tc.observation) ||
						!strings.Contains(string(body), "Turn 2/2") || !strings.Contains(string(body), "unknown (partial)") {
						t.Error("lost observation or incorrect meter")
					}
					proposal = tc.next
				}
				item := `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"finished"}]}`
				if proposal.Script != "" {
					args, _ := json.Marshal(proposal)
					item = fmt.Sprintf(`{"type":"function_call","call_id":"c%d","name":"shell","arguments":%q}`, n, args)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[%s]}}\n\n", item)
			}))
			defer s.Close()
			c.Endpoint = s.URL + "/responses"
			r, err := Run(t.Context(), c)
			if err != nil && tc.status != agent.Timeout || r.Cleanup != "complete" || calls.Load() != 2 ||
				r.Status != tc.status || r.Answered != (tc.next.Script == "") || r.Meter.ShellCalls != tc.admitted ||
				r.Meter.Turns != 2 || !r.Meter.UsagePartial || r.LastTool == nil {
				t.Fatalf("unexpected task %s (%s) with %d calls, %d turns, cleanup %s, error %v",
					r.Status, r.Reason, r.Meter.ShellCalls, r.Meter.Turns, r.Cleanup, err)
			}
			log := read(t, c.Output, "audit.jsonl")
			if strings.Count(log, `"type":"workload_started"`) != int(tc.admitted) ||
				strings.Count(log, `"type":"workload_cleanup_started"`) != int(tc.admitted) ||
				strings.Count(log, `"type":"model_tool_link"`) != int(r.Attempts) {
				t.Fatal("wrong number of real Workloads, cleanups or linked attempts")
			}
			for _, path := range []string{"audit.jsonl", "observations.jsonl", "result/report.json"} {
				if strings.Contains(read(t, c.Output, path), marker) {
					t.Fatal("credential in output")
				}
			}
			if tc.status == agent.Timeout {
				absent(t, filepath.Join(c.Output, "result/changes.patch"))
				if r.Reason != "task_deadline" || r.LastTool.WorkloadID == "" ||
					(r.LastTool.Outcome != toolgateway.Canceled && r.LastTool.Outcome != toolgateway.TimedOut) {
					t.Fatal("deadline lost to turn exhaustion or command was never canceled")
				}
			} else {
				patch := read(t, c.Output, "result/changes.patch")
				if r.Partial != (r.Status == agent.BudgetExceeded) || strings.Contains(patch, "denied") ||
					strings.Contains(patch, marker) || strings.Contains(patch, "+after") != (tc.first == save && !c.ReadOnly) {
					t.Fatal("unexpected partial candidate")
				}
			}
			if tc.name == "cap" && (r.LastTool.Reason != "call_limit" || r.LastTool.WorkloadID != "") {
				t.Fatal("call cap did not deny before launch")
			}
			if tc.stdout != "" {
				last := r.LastTool
				if last.Outcome != toolgateway.Succeeded || string(last.GrantedAccess) != tc.next.Access ||
					last.Execution == nil || last.Execution.Stdout != tc.stdout {
					t.Fatal("unexpected retry access or workspace contents")
				}
				if tc.name == "command_timeout" && (!r.HadCommandFailures || !strings.Contains(log, `"outcome":"timed_out"`)) {
					t.Fatal("lost first command timeout")
				}
			}
			if read(t, c.Project, "note") != "before\n" {
				t.Fatal("source tree changed")
			}
		})
	}
}

// Script mode keeps each command's private observation, including failures.
// Every step must run in a new Workload with the same bounded project copy.
func TestNativeShellIntegration(t *testing.T) {
	sandbox := installedShell(t)
	t.Run("state_and_quota", func(t *testing.T) {
		c := fixture(t)
		c.Sandbox = sandbox
		c.Timeout = 4 * time.Minute
		stdout := func(want string) func(*toolgateway.Execution) {
			return func(e *toolgateway.Execution) {
				if e.Stdout != want {
					t.Fatalf("workspace content mismatch, expected %q", want)
				}
			}
		}
		truncated := func(e *toolgateway.Execution) {
			if len(e.Stdout) != 64<<10 || len(e.Stderr) != 64<<10 || !e.StdoutTruncated || !e.StderrTruncated {
				t.Fatal("output bounds or truncation flags missing")
			}
		}
		volumeFull := func(e *toolgateway.Execution) {
			n, err := strconv.Atoi(strings.TrimSpace(e.Stdout))
			if err != nil || n <= 6<<20 || n > 8<<20 {
				t.Fatal("write did not reach the shell volume limit")
			}
		}
		steps := []struct {
			script  string
			outcome toolgateway.Outcome
			check   func(*toolgateway.Execution)
		}{
			{`export PRIVATE_STATE=first; cd /tmp && echo private > transient && echo long-value > /workspace/note`,
				toolgateway.Succeeded, nil},
			{`test "$PWD" = /workspace && test -z "$PRIVATE_STATE" && test ! -e /tmp/transient && cat note && echo x > note`,
				toolgateway.Succeeded, stdout("long-value\n")},
			{`cat note`, toolgateway.Succeeded, stdout("x\n")},
			{`printf '%100000s' x; printf '%100000s' y >&2`, toolgateway.Succeeded, truncated},
			{`i=0; while [ "$i" -lt 2560 ]; do printf '%4096s' x || exit 1; i=$((i+1)); done > full`,
				toolgateway.CommandFailed, nil},
			{`wc -c < full`, toolgateway.Succeeded, volumeFull},
			{`printf x > overflow`, toolgateway.CommandFailed, nil},
			{`rm -f full overflow && cat note`, toolgateway.Succeeded, stdout("x\n")},
		}
		c.Scripts = make([]string, len(steps))
		for i, step := range steps {
			c.Scripts[i] = step.script
		}
		r, err := Run(t.Context(), c)
		if err != nil || r.Status != agent.Completed || !r.HadCommandFailures || r.Cleanup != "complete" ||
			r.Attempts != uint64(len(c.Scripts)) || r.Meter.ShellCalls != r.Attempts {
			t.Fatalf("unexpected script result %s (%s), %d attempts, cleanup %s: %v", r.Status, r.Reason, r.Attempts, r.Cleanup, err)
		}
		observations := json.NewDecoder(strings.NewReader(read(t, c.Output, "observations.jsonl")))
		seen := make(map[string]bool)
		for i, step := range steps {
			var res toolgateway.ToolResult
			if err := observations.Decode(&res); err != nil {
				t.Fatal(err)
			}
			e := res.Execution
			if res.WorkloadID == "" || seen[res.WorkloadID] || res.Outcome != step.outcome || e == nil ||
				e.CleanupFailed || e.ResourcesRetained {
				t.Fatalf("step %d: unexpected Workload or outcome %s (%s)", i, res.Outcome, res.Reason)
			}
			seen[res.WorkloadID] = true
			if step.check != nil {
				step.check(e)
			}
		}
		if observations.Decode(new(toolgateway.ToolResult)) != io.EOF ||
			!strings.Contains(read(t, c.Output, "result/changes.patch"), "-before\n+x\n") ||
			read(t, c.Project, "note") != "before\n" {
			t.Fatal("unexpected observation count, candidate or host edit")
		}
	})

	t.Run("read_only_mount", func(t *testing.T) {
		c := fixture(t)
		c.Sandbox = sandbox
		c.ReadOnly = true
		c.Scripts = []string{"echo change > note", "cat note"}
		r, err := Run(t.Context(), c)
		if err != nil || r.Status != agent.Completed || r.Cleanup != "complete" || !r.HadCommandFailures ||
			r.Meter.ShellCalls != 2 || r.LastTool == nil || r.LastTool.Execution == nil ||
			r.LastTool.Execution.Stdout != "before\n" || read(t, c.Output, "result/changes.patch") != "" {
			t.Fatalf("read-only command did not recover: %s %s, %v", r.Status, r.Reason, err)
		}
		var first toolgateway.ToolResult
		if err := json.NewDecoder(strings.NewReader(read(t, c.Output, "observations.jsonl"))).Decode(&first); err != nil ||
			first.Decision != toolgateway.Allow || first.GrantedAccess != "read_only" || first.Outcome != toolgateway.CommandFailed ||
			first.Execution == nil || !strings.Contains(first.Execution.Stderr, "Read-only file system") {
			t.Fatal("expected the read-only mount to reject an admitted write")
		}
	})

	t.Run("cancel_running", func(t *testing.T) {
		c := fixture(t)
		c.Sandbox = sandbox
		c.Scripts = []string{"echo edited > note", "while :; do :; done", "echo unexpected"}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// Cancel on startup of the second real Workload, after a pending edit.
		// Avoid racing a timer against sandbox startup on slower hosts.
		var started atomic.Int32
		r, err := run(ctx, c, func(ctx context.Context, b binding) (*session, error) {
			sink := b.sink
			b.sink = audit.SinkFunc(func(e audit.Event) {
				sink.Record(e)
				if e.Type == audit.EventWorkloadStarted && started.Add(1) == 2 {
					cancel()
				}
			})
			return bindSandbox(ctx, b)
		})
		if err != nil || r.Status != agent.Canceled || r.Cleanup != "complete" || r.Candidate != "" ||
			started.Load() != 2 || r.Attempts != 2 || r.LastTool == nil || r.LastTool.Outcome != toolgateway.Canceled {
			t.Fatalf("cancellation did not drain: %s %s, %v", r.Status, r.Reason, err)
		}
		absent(t, filepath.Join(c.Output, "result/changes.patch"))
		absent(t, filepath.Join(c.Output, ".pending"))
		if read(t, c.Project, "note") != "before\n" || strings.Count(read(t, c.Output, "audit.jsonl"), `"type":"workload_cleanup_started"`) != 2 {
			t.Fatal("unexpected host edit or missing cleanup")
		}
	})
}

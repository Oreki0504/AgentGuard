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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

// These cases run a real Tool Gateway and fresh Workloads on the installed
// sandbox. The only provider is a loopback fixture with a synthetic key.
func TestNativeBoundaryIntegration(t *testing.T) {
	if os.Getenv("AGENTGUARD_TEST_NATIVE") != "1" {
		t.Skip("set AGENTGUARD_TEST_NATIVE=1 for the delegated Linux installation")
	}
	launcher, root, fuse := os.Getenv("AGENTGUARD_LAUNCHER"), os.Getenv("AGENTGUARD_CGROUP_ROOT"), os.Getenv("FUSE2FS_BIN")
	if launcher == "" || root == "" || fuse == "" {
		t.Fatal("set AGENTGUARD_LAUNCHER, AGENTGUARD_CGROUP_ROOT and FUSE2FS_BIN")
	}
	const marker = "private-synthetic-credential"
	t.Setenv("OPENAI_API_KEY", marker)
	t.Setenv("AGENTGUARD_API_KEY", marker)
	const first = `test -z "$OPENAI_API_KEY$AGENTGUARD_API_KEY" && echo after >note && echo saved`
	for _, tc := range []struct {
		name, script, next, observation, status string
		cap, admitted                           uint64
	}{
		{"failure_answer", "echo broken >&2 && exit 1", "", "broken", agent.Completed, 0, 1},
		{"two_calls", first, "cat note", "saved", agent.BudgetExceeded, 0, 2},
		{"cap", first, "echo denied >note", "saved", agent.BudgetExceeded, 1, 1},
		{"cap_answer", first, "", "saved", agent.Completed, 1, 1},
		{"read_only_denial", first, "", "workspace_access_exceeded", agent.Completed, 0, 0},
		{"deadline", first, "while :; do :; done", "saved", agent.Timeout, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture(t)
			c.Launcher, c.CgroupRoot, c.Fuse2fs = launcher, root, fuse
			c.StartupTimeout = linux.MaxStartupTimeout
			c.MaxShellCalls = tc.cap
			c.Scripts, c.Goal, c.Model, c.MaxTurns = nil, "synthetic fixture", "local-only", 2
			c.ReadOnly = tc.name == "read_only_denial"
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
				script := tc.script
				if n == 2 {
					if !strings.Contains(string(body), tc.observation) || !strings.Contains(string(body), "Turn 2/2") ||
						!strings.Contains(string(body), "unknown (partial)") || !strings.Contains(string(body), "function_call_output") {
						t.Error("lost observation or incorrect meter")
					}
					script = tc.next
				}
				item := `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"finished"}]}`
				if script != "" {
					args, _ := json.Marshal(map[string]any{"script": script, "workspace_access": "read_write", "timeout_s": nil})
					item = fmt.Sprintf(`{"type":"function_call","call_id":"c%d","name":"shell","arguments":%q}`, n, args)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[%s]}}\n\n", item)
			}))
			defer s.Close()
			c.Endpoint = s.URL + "/responses"
			r, err := Run(t.Context(), c)
			if err != nil && tc.status != agent.Timeout || r.Cleanup != "complete" || calls.Load() != 2 ||
				r.Status != tc.status || r.Answered != (tc.next == "") || r.Meter.ShellCalls != tc.admitted ||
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
					strings.Contains(patch, marker) || strings.Contains(patch, "+after") != (tc.script == first && !c.ReadOnly) {
					t.Fatal("unexpected partial candidate")
				}
			}
			if tc.name == "cap" && (r.LastTool.Reason != "call_limit" || r.LastTool.WorkloadID != "") {
				t.Fatal("call cap did not deny before launch")
			}
			if tc.name == "two_calls" && (r.LastTool.Execution == nil || r.LastTool.Execution.Stdout != "after\n") {
				t.Fatal("lost final observation")
			}
			if read(t, c.Project, "note") != "before\n" {
				t.Fatal("source tree changed")
			}
		})
	}
}

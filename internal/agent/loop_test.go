package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

func TestTwoTurnBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cap           uint64
		first, second string
		status        string
		admitted      uint64
		missing       bool
	}{
		{"test failure then answer", 0, "failure", "answer", Completed, 1, false},
		{"last turn still executes", 0, "ok", "ok", BudgetExceeded, 2, false},
		{"call limit", 1, "ok", "call_limit", BudgetExceeded, 1, false},
		{"last call times out", 0, "ok", "deadline", Timeout, 2, false},
		{"last call canceled", 0, "ok", "cancel", Canceled, 2, false},
		{"last turn answers after cap", 1, "ok", "answer", Completed, 1, false},
		{"policy denial first", 0, "invalid_timeout", "answer", Completed, 0, false},
		{"unknown usage", 0, "ok", "answer", Completed, 1, true},
		{"cleanup failure", 0, "ok", "cleanup", Failed, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			var links []modelgateway.Event
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				body, _ := io.ReadAll(r.Body)
				var req struct {
					Input []struct {
						Type, Role, Content, Output string
						CallID                      string `json:"call_id"`
					}
				}
				if n > 2 || json.Unmarshal(body, &req) != nil || len(req.Input) < 2 {
					t.Error("bad model request")
					w.WriteHeader(500)
					return
				}
				m := req.Input[len(req.Input)-1]
				if m.Role != "developer" || !strings.Contains(m.Content, fmt.Sprintf("Turn %d/2 · %d later turns", n, 2-n)) ||
					!strings.Contains(m.Content, "Cost unknown") || !strings.Contains(m.Content, "estimated") || !strings.Contains(m.Content, "%") ||
					strings.Count(string(body), "Task meter:") != 1 || strings.Contains(string(body), "secret_marker") {
					t.Errorf("meter or secret: %s", m.Content)
				}
				if n == 1 {
					if len(req.Input) != 2 || !strings.Contains(m.Content, "Shell 0") || !strings.Contains(m.Content, "Prior usage unknown") {
						t.Error("bad initial meter")
					}
				} else {
					if len(req.Input) != 4 {
						t.Errorf("history length %d", len(req.Input))
						w.WriteHeader(500)
						return
					}
					v := req.Input[2]
					if v.Type != "function_call_output" || v.CallID != "provider1" || req.Input[1].CallID != v.CallID || strings.Contains(v.Output, "req-") {
						t.Error("unmatched output or private IDs")
					}
					want := "10 input / 3 output tokens"
					if tc.missing {
						want = "unknown (partial)"
					}
					if !strings.Contains(m.Content, want) {
						t.Errorf("wrong usage %s", m.Content)
					}
					if tc.cap > 0 && !strings.Contains(m.Content, "Shell 1/1 (0 remaining)") {
						t.Error("missing cap")
					}
					if tc.first == "failure" && (!strings.Contains(v.Output, "command_failed") || !strings.Contains(v.Output, "test failed") || !strings.Contains(v.Output, `"exit_code":1`) || !strings.Contains(v.Output, `"stdout_truncated":true`)) {
						t.Error("lost failure evidence")
					}
					if tc.first == "invalid_timeout" && (!strings.Contains(v.Output, "invalid_timeout") || !strings.Contains(m.Content, "Shell 0 admitted")) {
						t.Error("lost denial")
					}
				}
				w.Header().Set("Content-Type", "text/event-stream")
				output := fmt.Sprintf(`{"type":"function_call","name":"shell","arguments":"{\"script\":\"test\",\"workspace_access\":null,\"timeout_s\":null}","call_id":"provider%d"}`, n)
				if n == 2 && tc.second == "answer" {
					output = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"finished"}]}`
				}
				usage := `,"usage":{"input_tokens":10,"output_tokens":3,"output_tokens_details":{"reasoning_tokens":2}}`
				if n == 1 && tc.missing {
					usage = ""
				}
				fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[%s]%s}}\n\n", output, usage)
			}))
			defer s.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			deadline := time.Now().Add(5 * time.Second)
			if tc.second == "deadline" {
				deadline = time.Now().Add(300 * time.Millisecond)
			}
			g, err := modelgateway.New(modelgateway.Config{Model: "test", TaskID: "task", SubjectID: "user", Endpoint: s.URL + "/responses",
				EnableShell: true, MaxTurns: 2, Deadline: deadline, Credential: func(context.Context) (string, error) { return "secret_marker", nil },
				Audit: func(e modelgateway.Event) error {
					if e.Type == "model_tool_link" {
						links = append(links, e)
					}
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			calls, workloads := 0, 0
			report := Run(ctx, g, Config{Goal: "fix", MaxShellCalls: tc.cap, ContextWindow: 4096, Shell: func(ctx context.Context, req toolgateway.ShellRequest) toolgateway.ToolResult {
				calls++
				if req.Script != "test" || calls > 2 {
					t.Fatal("unexpected script")
				}
				kind := tc.first
				if calls == 2 {
					kind = tc.second
				}
				res := toolgateway.ToolResult{RequestID: fmt.Sprintf("req-%d", calls)}
				if kind == "invalid_timeout" || kind == "call_limit" {
					res.Outcome, res.Decision, res.Reason = toolgateway.NotStarted, toolgateway.Deny, kind
					return res
				}
				workloads++
				res.Execution = &toolgateway.Execution{GuestExited: true}
				res.Outcome, res.Decision, res.WorkloadID = toolgateway.Succeeded, toolgateway.Allow, fmt.Sprintf("tool-%d", calls)
				switch kind {
				case "failure":
					res.Outcome = toolgateway.CommandFailed
					res.Execution.ExitCode, res.Execution.Stderr, res.Execution.StdoutTruncated = 1, "test failed", true
				case "deadline", "cancel":
					if kind == "cancel" {
						cancel()
					}
					<-ctx.Done()
					res.Outcome = toolgateway.Canceled
				case "cleanup":
					res.Outcome = toolgateway.CleanupFailed
				}
				return res
			}})
			if report.Status != tc.status || report.Meter.Turns != 2 || report.Meter.ShellCalls != tc.admitted ||
				requests.Load() != 2 || uint64(workloads) != tc.admitted || len(links) != calls || report.LastTool == nil {
				t.Fatalf("unexpected result %+v, requests %d", report, requests.Load())
			}
			for i, e := range links {
				if e.ToolRequestID != fmt.Sprintf("req-%d", i+1) || e.RequestID == "" || strings.Contains(e.RequestID, "provider") {
					t.Fatal("bad request link")
				}
			}
			if report.HadCommandFailures != (tc.first == "failure" || tc.second == "deadline" || tc.second == "cancel" || tc.second == "cleanup") {
				t.Error("wrong failure flag")
			}
			if report.Answered != (tc.status == Completed) || report.Answered != (report.Answer == "finished") || report.Meter.UsagePartial != tc.missing {
				t.Error("wrong final report")
			}
			if report.Meter.Usage == nil || report.Meter.Usage.InputTokens != map[bool]int64{true: 10, false: 20}[tc.missing] {
				t.Fatal("incorrect cumulative input")
			}
			if tc.status == BudgetExceeded && (report.Reason != "max_turns" || !report.CanPublish()) {
				t.Error("wrong budget handling")
			}
			if tc.second == "call_limit" && report.LastTool.Reason != "call_limit" {
				t.Error("lost last denial")
			}
		})
	}
}

func TestInvalidToolObservationStops(t *testing.T) {
	for _, res := range []toolgateway.ToolResult{
		{Decision: toolgateway.Deny, Reason: "invalid_timeout", WorkloadID: "unexpected", Outcome: toolgateway.NotStarted},
		{Decision: toolgateway.Deny, Reason: "storage_unavailable", Outcome: toolgateway.NotStarted},
		{Decision: toolgateway.Allow, Outcome: toolgateway.Succeeded},
		{Decision: toolgateway.Allow, Outcome: toolgateway.RuntimeFailed},
	} {
		var r Report
		if r.recoverable(res) || r.Status != Failed || r.CanPublish() {
			t.Fatal(res, r)
		}
	}
}

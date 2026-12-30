package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
	"github.com/Oreki0504/AgentGuard/internal/task"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

func TestTaskTimeoutExitCodes(t *testing.T) {
	var r task.Report
	r.Mode = "scripts"
	r.LastTool = &toolgateway.ToolResult{Outcome: toolgateway.TimedOut}
	for _, tc := range []struct {
		status, reason string
		want           int
	}{
		{agent.Failed, "script_timeout", 1},
		{agent.Failed, "cleanup_failed", 1},
		{agent.Timeout, "task_deadline", 124},
		{agent.Canceled, "task_canceled", 130},
	} {
		r.Status, r.Reason = tc.status, tc.reason
		if got := taskExitCode(r, nil); got != tc.want {
			t.Errorf("%s: exit %d, want %d", tc.reason, got, tc.want)
		}
	}
}

func TestCompletedTaskExitCode(t *testing.T) {
	var r task.Report
	r.Status, r.Mode = agent.Completed, "scripts"
	r.LastTool = &toolgateway.ToolResult{Outcome: toolgateway.CommandFailed, Execution: &toolgateway.Execution{ExitCode: 124}}
	if got := taskExitCode(r, nil); got != 1 {
		t.Fatalf("guest exit 124 must be a script failure, got %d", got)
	}
	r.Mode = "agent"
	if got := taskExitCode(r, nil); got != 0 {
		t.Fatalf("answer after a failed command: exit %d", got)
	}
	r.Mode, r.LastTool.Outcome = "scripts", toolgateway.Succeeded
	if got := taskExitCode(r, nil); got != 0 {
		t.Fatalf("successful final script: exit %d", got)
	}
}

func TestTaskCredentialRoute(t *testing.T) {
	for _, tc := range []struct{ endpoint, env string }{
		{"", "OPENAI_API_KEY"},
		{modelgateway.OfficialEndpoint, "OPENAI_API_KEY"},
		{"https://proxy.example/v1/responses", "AGENTGUARD_API_KEY"},
		{"http://127.0.0.1:8070/responses", "AGENTGUARD_API_KEY"},
	} {
		c := task.Config{Endpoint: tc.endpoint}
		get := func(key string) string {
			if key != tc.env {
				t.Fatalf("looked up %s for %s", key, tc.endpoint)
			}
			return "synthetic-key"
		}
		if err := bindCredential(t.Context(), &c, "api-key", get); err != nil {
			t.Fatal(err)
		}
		if token, err := c.Credential(context.Background()); err != nil || token != "synthetic-key" || c.SIWC {
			t.Fatal("wrong route")
		}
		if err := bindCredential(t.Context(), &task.Config{Endpoint: tc.endpoint}, "api-key", func(string) string { return "" }); err == nil {
			t.Error("accepted absent key")
		}
	}
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	for _, mode := range []string{"chatgpt", "fallback"} {
		c := task.Config{Endpoint: "https://proxy.example/responses"}
		if err := bindCredential(t.Context(), &c, mode, func(string) string {
			t.Fatal("unexpected fallback to key")
			return ""
		}); err == nil || c.Credential != nil {
			t.Fatal("accepted custom ChatGPT route or unknown credential type")
		}
	}
	if entries, err := os.ReadDir(config); err != nil || len(entries) != 0 {
		t.Fatal("accessed the credential store before checking the route")
	}
}

func TestTaskRejectsInvalidFlagsAndOverlaps(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	for _, flags := range [][]string{
		{"--auth", "api-key"}, {"--max-turns", "1"}, {"--model", "a"},
		{"--goal", "secret"}, {"--endpoint", "https://test.invalid/v1/responses"},
		{"--context-window", "0"}, {"--unsafe-direct"}, {"--startup-timeout", "31s"},
		{"--startup-timeout", "0s"}, {"--shell-timeout", "61m"}, {"--shell-timeout", "0"},
		{"--deadline", "0s"}, {"--project", root}, {"--project", filepath.Join(root, "config/agentguard/credentials/inner")},
		{"--output", filepath.Join(root, "config")}, {"--go-root", filepath.Join(root, "config/agentguard")},
		{"--project", root + "/project/../other"}, {"--unknown=secret"},
	} {
		h := newHarness(t, hostWithMemory(8))
		out := filepath.Join(root, "out")
		args := []string{"task", "--project", filepath.Join(root, "project"), "--input", "f", "--output", out, "--script", "secret"}
		if code := run(append(args, flags...), h.deps); code != exitUsage || h.direct != 0 || h.runtimes != 0 {
			t.Fatalf("flags %q, code %d, message %q", flags, code, h.err.String())
		}
		if strings.Contains(h.out.String()+h.err.String(), "secret") {
			t.Fatal("command or option echoed")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("created output before validation")
		}
	}
}

func TestTaskHelpDoesNotLoadCredentials(t *testing.T) {
	h := newHarness(t, hostWithMemory(2))
	h.environ["AGENTGUARD_CGROUP_ROOT"] = ""
	if code := run([]string{"task", "--help"}, h.deps); code != 0 || h.host.calls != 0 || h.err.Len() != 0 {
		t.Fatal(code, h.err.String())
	}
	for _, name := range []string{"-goal", "-script", "-auth", "-input", "-go-root", "-allow-host", "-max-turns", "-shell-timeout"} {
		if !strings.Contains(h.out.String(), name) {
			t.Errorf("missing help for %s", name)
		}
	}
}

func TestModelsRequiresExplicitChatGPTAccount(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, args := range [][]string{
		{"models"}, {"models", "--auth", "api-key"}, {"models", "--auth", "chatgpt", "--endpoint", "secret"},
		{"models", "--auth", "chatgpt"},
	} {
		h := newHarness(t, hostWithMemory(2))
		h.environ["OPENAI_API_KEY"] = "secret"
		want := exitUsage
		if len(args) == 3 && args[2] == "chatgpt" {
			want = 1
		}
		if code := run(args, h.deps); code != want || h.out.Len() != 0 || strings.Contains(h.err.String(), "secret") ||
			h.host.calls != 0 || want == 1 && !strings.Contains(h.err.String(), "sign-in required") {
			t.Fatal(code, h.err.String())
		}
	}
}

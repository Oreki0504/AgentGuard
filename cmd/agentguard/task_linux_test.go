package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/config"
	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
	"github.com/Oreki0504/AgentGuard/internal/project"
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

func TestTaskHostPolicy(t *testing.T) {
	f, err := config.Parse([]byte(`{
		"limits":{"max_memory":"2GiB","host_reserve":"768MiB","max_tasks":256,"max_cpu":2,"max_timeout":"90s"},
		"defaults":{"timeout":"45s","memory":"512MiB","cpu":0.75,"tasks":96},
		"admission":{"min_free_memory":"1GiB"},
		"lifecycle":{"on_guest_exit":"terminate","termination_grace":"2s"}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	s := task.Sandbox{Profile: task.Go}
	if err := configureTask(&s, f, false); err != nil {
		t.Fatal(err)
	}
	b := s.Baseline
	if b.MaxMemoryBytes != 2<<30 || b.HostReserveBytes != 768<<20 || b.MaxTasks != 256 || b.MaxCPUMilliCores != 2000 ||
		b.MaxTimeout != 90*time.Second || s.ShellTimeout != 45*time.Second || s.Admission.MinFreeMemoryBytes != 1<<30 ||
		s.Lifecycle.OnGuestExit != "terminate" || s.Lifecycle.TerminationGrace != 2*time.Second {
		t.Fatalf("lost runtime policy: %+v", s)
	}
	s.ShellTimeout = 90 * time.Second
	if err := configureTask(&s, f, true); err != nil || s.ShellTimeout != 90*time.Second {
		t.Fatal("explicit timeout at limit", err)
	}
	f.Defaults.Timeout = 0
	if err := configureTask(&s, f, false); err != nil || s.ShellTimeout != 90*time.Second {
		t.Fatal("built-in timeout not clamped", err)
	}
}

func TestTaskChecksHostPolicyBeforeCredentials(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	path := filepath.Join(root, "policy.json")
	out := filepath.Join(root, "output")
	args := []string{"task", "--project", filepath.Join(root, "project"), "--input", "f", "--output", out, "--goal", "private", "--model", "m"}
	for _, tc := range []struct {
		body, reason string
		extra        []string
	}{
		{`{"unknown":true}`, "unknown", nil},
		{`{"limits":{"max_timeout":"3s"}}`, "3s", []string{"--shell-timeout", "4s"}},
		{`{"limits":{"max_timeout":"3s"},"defaults":{"timeout":"4s"}}`, "defaults.timeout", nil},
		{`{"limits":{"max_memory":"100MiB"}}`, "max_memory", nil},
		{`{"limits":{"max_tasks":15}}`, "max_tasks", nil},
		{`{"limits":{"max_cpu":0.009}}`, "max_cpu", nil},
		{`{"limits":{"max_cpu":3}}`, "max_cpu", []string{"--profile", "go"}},
		{`{"limits":{"host_reserve":"511MiB"}}`, "host_reserve", nil},
		{`{"limits":{"max_memory":"511MiB"}}`, "max_memory", []string{"--profile", "go"}},
		{`{"admission":{"min_free_memory":"255MiB"}}`, "min_free_memory", nil},
	} {
		if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		for _, explicit := range []bool{false, true} {
			h := newHarness(t, hostWithMemory(8))
			h.environ["AGENTGUARD_CONFIG"] = path
			flags := append([]string{}, tc.extra...)
			if explicit {
				h.environ["AGENTGUARD_CONFIG"] = path + ".missing"
				flags = append(flags, "--config", path)
			}
			if code := run(append(args, flags...), h.deps); code != exitUsage || !strings.Contains(h.err.String(), tc.reason) {
				t.Errorf("config=%s explicit=%t code=%d err=%q", tc.body, explicit, code, h.err.String())
			}
		}
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("output created before validating host limits")
	}
}

func TestTaskMinimumHostBeforeCredentials(t *testing.T) {
	h := newHarness(t, hostWithMemory(1))
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	output := filepath.Join(root, "out")
	args := []string{"task", "--project", filepath.Join(root, "project"), "--input", "f", "--output", output,
		"--profile", "go", "--model", "m", "--goal", "private"}
	if code := run(args, h.deps); code != exitUnavailable || !strings.Contains(h.err.String(), "2 GB") {
		t.Fatalf("undersized host reached credentials: code %d, %s", code, h.err.String())
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("output created for an undersized host")
	}
}

func TestTaskAdmissionBeforeImport(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	src := t.TempDir()
	path := filepath.Join(src, "selected")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, profile, detail string
		size, available       int64
	}{
		{"below free floor", task.Go, "available_memory", project.MaxImportBytes, 200 << 20},
		{"one byte short", task.Go, "available_memory", project.MaxImportBytes, (896 << 20) - 1},
		{"shell pressure", task.Shell, "available_memory", 1, 384 << 20},
		{"probe failed", task.Shell, "availability_unknown", 0, 1 << 30},
		{"pid pressure", task.Shell, "available_pids", 0, 1 << 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Truncate(path, tc.size); err != nil {
				t.Fatal(err)
			}
			h := newHarness(t, hostWithMemory(2))
			h.host.availability.MemoryBytes.Value = float64(tc.available)
			switch tc.detail {
			case "availability_unknown":
				h.deps.host = unavailableHost{h.host}
			case "available_pids":
				h.host.availability.PIDs.Value = 15
			}
			parent := t.TempDir()
			if err := os.Chmod(parent, 0700); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(parent, "result")
			args := []string{"task", "--project", src, "--input", "selected", "--output", out, "--script", "true"}
			if tc.profile == task.Go {
				args = append(args, "--profile", task.Go, "--go-root", t.TempDir(), "--go-version", "go1.25.0")
			}
			if rc := run(args, h.deps); rc != 1 || !strings.Contains(h.out.String(), "failed (rejected_admission)") ||
				!strings.Contains(h.err.String(), tc.detail) || !strings.Contains(h.err.String(), "agentguard doctor") {
				t.Fatalf("code %d, out %q, err %q", rc, h.out.String(), h.err.String())
			}
			for _, name := range []string{"manifest.json", "qualification.json", "observations.jsonl", "result/changes.patch"} {
				if _, err := os.Lstat(filepath.Join(out, name)); !os.IsNotExist(err) {
					t.Fatalf("unexpected %s on admission failure: %v", name, err)
				}
			}
		})
	}
}

func TestTaskHelpDoesNotLoadCredentials(t *testing.T) {
	h := newHarness(t, hostWithMemory(2))
	h.environ["AGENTGUARD_CGROUP_ROOT"] = ""
	if code := run([]string{"task", "--help"}, h.deps); code != 0 || h.host.calls != 0 || h.err.Len() != 0 {
		t.Fatal(code, h.err.String())
	}
	for _, name := range []string{"-config", "-goal", "-script", "-auth", "-input", "-go-root", "-allow-host", "-max-turns", "-shell-timeout"} {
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

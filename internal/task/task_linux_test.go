package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/agent"
	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/hostcheck"
	"github.com/Oreki0504/AgentGuard/internal/project"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

func TestAdmissionRejected(t *testing.T) {
	var r Report
	r.fail("qualification_failed")
	if !r.AdmissionRejected(fmt.Errorf("probe: %w", errQualificationAdmission)) ||
		r.AdmissionRejected(errors.New("compiler failed")) {
		t.Fatal("must distinguish resource rejection from compiler failure before any project call")
	}
	r.fail("script_failed")
	r.LastTool = &toolgateway.ToolResult{Reason: agruntime.ReasonRejectedAdmission}
	if !r.AdmissionRejected(nil) {
		t.Fatal("missing project admission rejection")
	}
	r.Status = agent.Completed
	if r.AdmissionRejected(nil) {
		t.Fatal("a completed task must not produce a resource failure hint")
	}
}

func owner(t *testing.T) string {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}

type fixtureHost struct{ available int64 }

func (fixtureHost) Capacity(string) (hostcheck.Capacity, error) {
	return hostcheck.Capacity{MemoryBytes: hostcheck.Limit{Value: 2 << 30},
		CPUs: hostcheck.Limit{Value: 1}, PIDs: hostcheck.Limit{Value: 128}}, nil
}

func (h fixtureHost) Availability(string) (hostcheck.Availability, error) {
	return hostcheck.Availability{MemoryBytes: hostcheck.Limit{Value: float64(h.available)},
		PIDs: hostcheck.Limit{Value: 128}}, nil
}

func fixture(t *testing.T) Config {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note"), []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := Sandbox{Profile: Shell, CgroupRoot: "/sys/fs/cgroup/test", Host: fixtureHost{1 << 30}}
	return Config{Sandbox: s, Project: dir, Selections: []string{"note"}, Timeout: time.Minute, Output: filepath.Join(owner(t), "out"), Scripts: []string{"first", "second"}}
}

func TestImportUsesActualSizeAndProfileMinimum(t *testing.T) {
	for _, tc := range []struct {
		profile string
		minimum int64
	}{{Shell, 128 << 20}, {Go, 512 << 20}} {
		s := fixture(t).Sandbox
		s.Profile = tc.profile
		for _, floor := range []int64{256 << 20, 512 << 20} {
			s.Admission.MinFreeMemoryBytes = floor
			s.Host = fixtureHost{floor + tc.minimum + 7}
			if err := s.admitImport(7); err != nil {
				t.Fatalf("%s at exact limit: %v", tc.profile, err)
			}
			var rejected *agruntime.RejectedError
			if err := s.admitImport(8); !errors.As(err, &rejected) || rejected.Detail != "available_memory" ||
				!strings.Contains(err.Error(), "short by 1 B") {
				t.Fatalf("%s one byte short: %v", tc.profile, err)
			}
		}
	}
}

func read(t *testing.T, dir, file string) string {
	t.Helper()
	name := filepath.Join(dir, file)
	st, err := os.Stat(name)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("missing or not private", file, err)
	}
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected retained file", path, err)
	}
}

type fakeSession struct {
	t                *testing.T
	drained, cleaned bool
	fail             string
	timeout          string
	expire           bool
	cancel           func()
	output           string
}

func (f *fakeSession) bind(ctx context.Context, b binding) (*session, error) {
	t := f.t
	if len(b.inputs) != 1 || string(b.inputs["note"]) != "before\n" {
		t.Fatal("unexpected inputs")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "note")
	if err := os.WriteFile(path, b.inputs["note"], 0600); err != nil {
		t.Fatal(err)
	}
	var attempts uint64
	return &session{scriptLimit: 1234, execute: func(ctx context.Context, req toolgateway.ShellRequest) toolgateway.ToolResult {
		attempts++
		res := toolgateway.ToolResult{Decision: toolgateway.Allow, RequestID: fmt.Sprintf("req-%d", attempts), WorkloadID: fmt.Sprintf("work-%d", attempts), Outcome: toolgateway.Succeeded, Execution: &toolgateway.Execution{GuestExited: true}}
		if f.timeout != "" {
			if f.expire {
				<-ctx.Done()
			}
			res.Outcome, res.Reason = toolgateway.TimedOut, f.timeout
			res.Execution = &toolgateway.Execution{TimedOut: true, RuntimeReason: f.timeout}
		} else if attempts == 1 {
			res.Execution.ExitCode, res.Execution.Stderr, res.Outcome = 1, "private_test_marker", toolgateway.CommandFailed
		} else if err := os.WriteFile(path, []byte("after\n"), 0600); err != nil {
			t.Fatal(err)
		}
		b.sink.Record(audit.Event{Gateway: "tool", Type: audit.EventToolCompleted, RequestID: res.RequestID, WorkloadID: res.WorkloadID, Detail: "private_test_marker"})
		return res
	}, drain: func(cancel bool) (toolgateway.TaskOutput, error) {
		f.drained = true
		if f.fail == "drain" {
			return toolgateway.TaskOutput{}, errors.New("drain failed")
		}
		if f.fail == "export" {
			if err := os.Symlink(path, filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
		}
		return toolgateway.TaskOutput{Path: dir, Attempts: attempts, Admitted: attempts, Partial: true}, nil
	}, cleanup: func() error {
		if !f.drained {
			t.Fatal("cleanup before drain")
		}
		absent(t, filepath.Join(f.output, "result"))
		f.cleaned = true
		if f.fail == "audit" {
			// The candidate is staged. Make the real audit writer fail its
			// final flush with a timestamp outside the JSON year range.
			b.sink.Record(audit.Event{Type: audit.EventCleanupStarted, Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)})
		}
		if f.fail == "cleanup" {
			return errors.New("volume failed")
		}
		if f.cancel != nil {
			f.cancel()
		}
		return nil
	}}, nil
}

func TestNativeProfileCeilings(t *testing.T) {
	low := agruntime.Baseline{MaxMemoryBytes: 1 << 30, MaxCPUMilliCores: 1000, MaxTasks: 128}
	high := agruntime.Baseline{MaxMemoryBytes: 4 << 30, MaxCPUMilliCores: 4000, MaxTasks: 1024}
	tight := agruntime.Baseline{MaxMemoryBytes: 512 << 20, MaxCPUMilliCores: 400, MaxTasks: 64}
	for _, tc := range []struct {
		profile string
		limits  agruntime.Baseline
		want    workload.ResourceSpec
	}{
		{Shell, low, workload.ResourceSpec{MemoryBytes: 128 << 20, MaxTasks: 128, CPUMilliCores: 500}},
		{Shell, tight, workload.ResourceSpec{MemoryBytes: 128 << 20, MaxTasks: 64, CPUMilliCores: 400}},
		{Go, high, workload.ResourceSpec{MemoryBytes: 2 << 30, MinMemoryBytes: 512 << 20, MaxTasks: 256, CPUMilliCores: 2000}},
		{Go, low, workload.ResourceSpec{MemoryBytes: 1 << 30, MinMemoryBytes: 512 << 20, MaxTasks: 128, CPUMilliCores: 1000}},
		{Go, tight, workload.ResourceSpec{MemoryBytes: 512 << 20, MinMemoryBytes: 512 << 20, MaxTasks: 64, CPUMilliCores: 400}},
	} {
		r, err := ProfileResources(tc.profile, tc.limits)
		if err != nil || r != tc.want {
			t.Errorf("%s limits %+v: got %+v, %v", tc.profile, tc.limits, r, err)
		}
	}
}

func TestNativeCommandCeiling(t *testing.T) {
	for _, limit := range []time.Duration{0, 2 * time.Minute, 2 * time.Hour} {
		c := fixture(t)
		c.Baseline.MaxTimeout = limit
		f := &fakeSession{t: t, output: c.Output}
		_, err := run(t.Context(), c, func(ctx context.Context, b binding) (*session, error) {
			want := time.Hour
			if limit != 0 {
				want = min(want, limit)
			}
			if b.task.maxShellTimeout() != want || b.task.ShellTimeout != min(10*time.Minute, want) {
				t.Fatalf("incorrect native timeout policy: %+v", b.task)
			}
			return f.bind(ctx, b)
		})
		if err != nil || !f.cleaned {
			t.Fatal(err)
		}
	}
}

func TestScriptTimeoutStopsSequence(t *testing.T) {
	for _, tc := range []struct {
		detail, status, reason string
		expire                 bool
		fault                  string
	}{
		{"startup_timeout", agent.Failed, "script_timeout", false, ""},
		{"timeout", agent.Failed, "script_timeout", false, ""},
		{"drain_timeout", agent.Failed, "script_timeout", false, ""},
		{"timeout", agent.Timeout, "task_deadline", true, ""},
		{"timeout", agent.Failed, "cleanup_failed", true, "cleanup"},
	} {
		t.Run(tc.detail+"/"+tc.reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := fixture(t)
				f := &fakeSession{t: t, output: c.Output, timeout: tc.detail, expire: tc.expire, fail: tc.fault}
				r, err := run(t.Context(), c, f.bind)
				if tc.fault == "cleanup" {
					if !errors.Is(err, errCleanup) || r.Cleanup != "failed" {
						t.Fatal(r, err)
					}
				} else if err != nil || r.Cleanup != "complete" {
					t.Fatal(r, err)
				}
				if r.Status != tc.status || r.Reason != tc.reason || !r.HadCommandFailures ||
					r.Attempts != 1 || r.Meter.ShellCalls != 1 || !f.cleaned {
					t.Fatalf("script timeout lost: %+v, %v", r, err)
				}
				var saved Report
				if err := json.Unmarshal([]byte(read(t, c.Output, "result/report.json")), &saved); err != nil ||
					saved.Reason != r.Reason || saved.LastTool == nil || saved.LastTool.Reason != tc.detail ||
					!strings.Contains(read(t, c.Output, "audit.jsonl"), `"reason":"`+tc.reason+`"`) {
					t.Fatalf("lost timeout evidence: %+v, %v", saved, err)
				}
				absent(t, filepath.Join(c.Output, "result/changes.patch"))
			})
		})
	}
}

func TestScriptedCleanupAndPublication(t *testing.T) {
	for _, fault := range []string{"", "cancel", "drain", "cleanup", "export", "audit"} {
		t.Run("fault_"+fault, func(t *testing.T) {
			c := fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &fakeSession{t: t, fail: fault, output: c.Output}
			if fault == "cancel" {
				f.cancel = cancel
			}
			r, err := run(ctx, c, f.bind)
			if !f.cleaned || !f.drained || !r.HadCommandFailures || r.Meter.ShellCalls != 2 || r.Independent != "not_run" {
				t.Fatal(r, err)
			}
			if read(t, c.Project, "note") != "before\n" {
				t.Fatal("modified host")
			}
			absent(t, filepath.Join(c.Output, ".pending"))
			if !strings.Contains(read(t, c.Output, "observations.jsonl"), "private_test_marker") || strings.Contains(read(t, c.Output, "audit.jsonl"), "private_test_marker") {
				t.Fatal("observation/audit mixup")
			}
			report := read(t, c.Output, "result/report.json")
			if !strings.Contains(report, r.Status) {
				t.Fatal(report)
			}
			switch fault {
			case "":
				if err != nil || r.Status != agent.Completed || r.Partial || r.Meter.Turns != 0 || r.Cleanup != "complete" {
					t.Fatal(r, err)
				}
				diff := read(t, c.Output, "result/changes.patch")
				if !strings.Contains(diff, "-before\n+after\n") {
					t.Fatal(diff)
				}
				if _, err := run(ctx, c, f.bind); err == nil {
					t.Fatal("overwrote output")
				}
			case "cancel":
				if r.Status != agent.Canceled {
					t.Fatal(r, err)
				}
			case "drain", "cleanup":
				if r.Reason != "cleanup_failed" || r.Cleanup != "failed" || err == nil {
					t.Fatal(r, err)
				}
			case "audit":
				if r.Reason != "audit_failed" || r.Cleanup != "complete" || !errors.Is(err, audit.ErrUnavailable) {
					t.Fatal(r, err)
				}
			case "export":
				if r.Reason != "export_failed" || err == nil {
					t.Fatal(r, err)
				}
			}
			if fault != "" {
				absent(t, filepath.Join(c.Output, "result/changes.patch"))
			}
		})
	}
}

func TestSetupCleanupFailure(t *testing.T) {
	c := fixture(t)
	r, err := run(t.Context(), c, func(context.Context, binding) (*session, error) {
		return nil, errors.Join(errors.New("setup failed"), errCleanup)
	})
	if !errors.Is(err, errCleanup) || r.Status != agent.Failed || r.Cleanup != "failed" || r.Reason != "cleanup_failed" {
		t.Fatal(r, err)
	}
	absent(t, filepath.Join(c.Output, "result/changes.patch"))
}

func TestTaskWithScriptedProvider(t *testing.T) {
	for _, final := range []bool{false, true} {
		t.Run(fmt.Sprintf("answer_%t", final), func(t *testing.T) {
			c := fixture(t)
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				data, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(data), "Default command timeout: 43s. Maximum command timeout: 1m15s.") {
					t.Error("missing host command timeout")
				}
				if strings.Contains(string(data), "credential_marker") || strings.Contains(string(data), c.Project) || r.Header.Get("Authorization") != "Bearer credential_marker" {
					t.Error("bad disclosure")
				}
				if n == 2 && !strings.Contains(string(data), "private_test_marker") {
					t.Error("lost prior failure")
				}
				item := fmt.Sprintf(`{"type":"function_call","name":"shell","call_id":"provider_%d","arguments":"{\"script\":\"untrusted_script\",\"timeout_s\":null,\"workspace_access\":null}"}`, n)
				if n == 2 && final {
					item = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"owner_message"}]}`
				}
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[%s]}}\n\n", item)
			}))
			defer srv.Close()
			c.Scripts = nil
			c.ShellTimeout = 43 * time.Second
			c.Baseline.MaxTimeout = 75 * time.Second
			c.Model, c.Endpoint, c.Goal, c.MaxTurns = "trial", srv.URL+"/responses", "private_goal", 2
			c.Credential = func(context.Context) (string, error) { return "credential_marker", nil }
			f := &fakeSession{t: t, output: c.Output}
			r, err := run(t.Context(), c, f.bind)
			if err != nil || !r.CanPublish() || r.Answered != final || r.Partial == final || !f.cleaned || calls.Load() != 2 || r.Cleanup != "complete" || r.Meter.Turns != 2 {
				t.Fatalf("%+v err %v", r, err)
			}
			if !final && (r.Reason != "max_turns" || r.LastTool == nil || r.LastTool.Outcome != toolgateway.Succeeded || !strings.Contains(read(t, c.Output, "result/changes.patch"), "+after")) {
				t.Fatal("lost partial repair")
			}
			log := read(t, c.Output, "audit.jsonl")
			for _, token := range []string{"credential_marker", "provider_", "private_", "owner_message", "untrusted_script", c.Project} {
				if strings.Contains(log, token) {
					t.Error("unsafe audit", token)
				}
			}
			for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
				var e audit.Event
				if json.Unmarshal([]byte(line), &e) != nil || e.SubjectID != r.SubjectID || e.TaskID != r.TaskID || e.PolicyVersion == "" {
					t.Fatal("unbound event", line)
				}
			}
			if strings.Count(log, "model_tool_link") != int(r.Attempts) {
				t.Error("missing attempt link")
			}
			for _, file := range []string{"observations.jsonl", "result/report.json", "result/changes.patch", "manifest.json"} {
				if strings.Contains(read(t, c.Output, file), "credential_marker") {
					t.Fatal("token leak", file)
				}
			}
		})
	}
}

func TestAmbiguousTurnCannotReachShell(t *testing.T) {
	const call = `{"type":"function_call","name":"shell","call_id":"c","arguments":"{\"script\":\"echo untrusted\",\"timeout_s\":null,\"workspace_access\":null}"}`
	const done = `{"type":"response.output_item.done","output_index":0,"item":{"type":"message","id":"msg","phase":"final_answer","role":"assistant","content":[{"type":"output_text","text":"done"}]}}`
	for _, conflict := range []string{"item", "status"} {
		t.Run(conflict, func(t *testing.T) {
			c := fixture(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				status := `"status":"completed"`
				if conflict == "item" {
					fmt.Fprintf(w, "data: %s\n\n", done)
				} else {
					status = `"status":"failed","ſtatus":"completed"`
				}
				fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{%s,\"output\":[%s]}}\n\n", status, call)
			}))
			defer srv.Close()
			c.Scripts = nil
			c.Model, c.Endpoint, c.Goal, c.MaxTurns = "trial", srv.URL+"/responses", "fixture", 2
			c.Credential = func(context.Context) (string, error) { return "synthetic", nil }
			f := &fakeSession{t: t, output: c.Output}
			r, err := run(t.Context(), c, f.bind)
			if err != nil || !f.cleaned || r.Status != agent.Failed || r.Meter.Turns != 1 || r.Attempts != 0 ||
				r.LastTool != nil || r.CanPublish() || read(t, c.Output, "observations.jsonl") != "" {
				t.Fatalf("ambiguous turn led to dispatch or publication: %+v, %v", r, err)
			}
			absent(t, filepath.Join(c.Output, "result/changes.patch"))
		})
	}
}

func TestRejectedTaskNeverAsksForCredential(t *testing.T) {
	for _, fault := range []string{"selection", "shell_bytes", "pressure", "overlap", "storage", "go_release", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			c := fixture(t)
			c.Scripts = nil
			c.Goal, c.Model, c.MaxTurns = "test", "trial", 2
			c.Credential = func(context.Context) (string, error) {
				t.Fatal("credential requested before task ready")
				return "", nil
			}
			switch fault {
			case "selection":
				c.Selections = []string{".git"}
			case "pressure":
				c.Host = fixtureHost{384 << 20} // Room for the command alone.
			case "overlap":
				c.Output = filepath.Join(c.Project, "out")
			case "shell_bytes":
				if err := os.Truncate(filepath.Join(c.Project, "note"), project.ShellImportBytes+1); err != nil {
					t.Fatal(err)
				}
			case "go_release":
				c.Profile, c.GoRoot, c.GoVersion = Go, t.TempDir(), "go1.25.0"
			case "symlink":
				link := filepath.Join(t.TempDir(), "alias")
				if err := os.Symlink(t.TempDir(), link); err != nil {
					t.Fatal(err)
				}
				c.Output = filepath.Join(link, "out")
			}
			r, err := run(t.Context(), c, func(context.Context, binding) (*session, error) {
				if fault != "storage" {
					t.Fatal("admitted invalid inputs")
				}
				return nil, errors.New("low storage")
			})
			if err == nil || r.Meter.Turns != 0 || r.CanPublish() {
				t.Fatal(r, err)
			}
			if fault == "pressure" {
				if !r.AdmissionRejected(err) || r.Attempts != 0 || r.LastTool != nil || r.Cleanup != "not_started" {
					t.Fatal(r, err)
				}
				absent(t, filepath.Join(c.Output, "manifest.json"))
			}
			absent(t, filepath.Join(c.Output, "result/changes.patch"))
		})
	}
}

func TestCommitNoReplaceOrLateCancellation(t *testing.T) {
	for _, cancelTask := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		root := filepath.Join(owner(t), "owner")
		o, err := newOutput(root)
		if err != nil {
			t.Fatal(err)
		}
		if cancelTask {
			cancel()
		} else if err := os.Mkdir(filepath.Join(root, "result"), 0700); err != nil {
			t.Fatal(err)
		}
		r := Report{Report: agent.Report{Status: agent.Completed}}
		if err := o.commit(ctx, &r); err == nil {
			t.Fatal("unexpected publication")
		}
		cancel()
		o.close()
		absent(t, filepath.Join(root, "result/report.json"))
		absent(t, filepath.Join(root, ".pending"))
	}
}

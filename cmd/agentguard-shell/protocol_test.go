package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
)

func noAudit() error { return nil }

func TestDecode(t *testing.T) {
	req, op, err := decode([]byte(`{"op":"shell","script":"sh test.sh","workspace_access":"none","timeout_s":86400}`))
	if err != nil || op != "shell" || req.Script != "sh test.sh" || req.WorkspaceAccess != "none" || req.Timeout == nil || *req.Timeout != 24*time.Hour {
		t.Fatalf("%+v op=%s err=%v", req, op, err)
	}
	for _, line := range []string{
		`null`, `{}`, `{"op":"shell"}`, `{"op":"shell","script":null}`, `{"op":"finish","script":"x"}`,
		`{"op":"cancel","op":"finish"}`, `{"op":"shell","script":"x","script":"y"}`,
		`{"op":"shell","script":"x","workspace_access":null}`, `{"op":"shell","script":"x","cwd":"/"}`,
		`{"op":"shell","script":"x","timeout_s":0}`, `{"op":"shell","script":"x","timeout_s":86401}`,
		`{"op":"shell","script":"x","timeout_s":"1"}`, `{"op":"finish"}{}`, "\xff",
	} {
		if _, _, err := decode([]byte(line)); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestServeRejectsTruncatedFrame(t *testing.T) {
	for _, frame := range []string{`{"op":"finish"}`, `{"op":"shell","script":":"}`} {
		err := serve(t.Context(), strings.NewReader(frame), io.Discard, noAudit, func(context.Context, toolgateway.ShellRequest) toolgateway.ToolResult {
			t.Error("executed an unterminated frame")
			return toolgateway.ToolResult{}
		})
		if err == nil {
			t.Fatal("accepted an unterminated frame")
		}
	}
}

func TestServeDrain(t *testing.T) {
	const call = `{"op":"shell","script":"wait"}` + "\n"
	for _, tail := range []string{"", "invalid\n", call, "{\"op\":\"finish\"}\n", strings.Repeat("x", 129<<10)} {
		drained := make(chan struct{})
		var out bytes.Buffer
		err := serve(t.Context(), strings.NewReader(call+tail), &out, noAudit, func(ctx context.Context, _ toolgateway.ShellRequest) toolgateway.ToolResult {
			<-ctx.Done()
			close(drained)
			return toolgateway.ToolResult{Outcome: toolgateway.Canceled}
		})
		if err == nil || out.Len() != 0 {
			t.Fatal("unexpected successful finish or reply")
		}
		select {
		case <-drained:
		default:
			t.Fatal("did not wait for execution cleanup")
		}
	}
}

func TestServeCancelThenFinish(t *testing.T) {
	in, send := io.Pipe()
	read, out := io.Pipe()
	defer send.Close()
	defer read.Close()
	done := make(chan error, 1)
	go func() {
		done <- serve(t.Context(), in, out, noAudit, func(ctx context.Context, _ toolgateway.ShellRequest) toolgateway.ToolResult {
			<-ctx.Done()
			return toolgateway.ToolResult{Outcome: toolgateway.Canceled}
		})
	}()
	io.WriteString(send, `{"op":"shell","script":"wait"}
{"op":"cancel"}
`)
	var result toolgateway.ToolResult
	if err := json.NewDecoder(read).Decode(&result); err != nil || result.Outcome != toolgateway.Canceled {
		t.Fatalf("%+v: %v", result, err)
	}
	io.WriteString(send, "{\"op\":\"finish\"}\n")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestStalledSessionOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		defer r.Close()
		defer w.Close()
		start := time.Now()
		if err := writeFrame(t.Context(), w, readyFrame{}); err == nil || time.Since(start) != pipeTimeout {
			t.Fatal("stalled write not bounded", err, time.Since(start))
		}
		r, w = io.Pipe()
		defer r.Close()
		defer w.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if err := writeFrame(ctx, w, readyFrame{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("session deadline not observed", err)
		}
	})
}

func TestAuditFailureStopsReplies(t *testing.T) {
	in, writer := io.Pipe()
	defer writer.Close()
	var out bytes.Buffer
	go io.WriteString(writer, "{\"op\":\"shell\",\"script\":\"x\"}\n")
	err := serve(t.Context(), in, &out, func() error { return audit.ErrUnavailable },
		func(context.Context, toolgateway.ShellRequest) toolgateway.ToolResult {
			return toolgateway.ToolResult{Outcome: toolgateway.Succeeded}
		})
	if !errors.Is(err, audit.ErrUnavailable) || out.Len() != 0 {
		t.Fatal("replied before confirming audit delivery", err, out.String())
	}
}

func TestPrivateStartupErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--deadline", "/private/token"},
		{"--workspace-root", "/private/task", "--cgroup-root", "/private/group", "--source-dir", "/private/missing"},
	} {
		var out, log bytes.Buffer
		if run(t.Context(), args, strings.NewReader(""), &out, &log) == 0 || out.Len() != 0 {
			t.Fatal("invalid startup reported ready")
		}
		var e audit.Event
		if json.Unmarshal(log.Bytes(), &e) != nil || e.Type != "session_failed" || e.Reason == "" || strings.Contains(log.String(), "private") {
			t.Fatal("unexpected failure diagnostic", log.String())
		}
	}
}

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode/utf8"

	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/toolgateway"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

type readyFrame struct {
	Op              string                   `json:"op"`
	WorkspaceAccess workload.WorkspaceAccess `json:"workspace_access"`
	DefaultTimeout  float64                  `json:"default_timeout_s"`
	MaxTimeout      float64                  `json:"max_timeout_s"`
	MaxScriptBytes  int                      `json:"max_script_bytes"`
}

// An open pipe with a stalled reader must not hold the session forever.
// All write failures are terminal. Only one frame can be in flight.
func writeFrame(ctx context.Context, w io.Writer, value any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- json.NewEncoder(w).Encode(value) }()
	timer := time.NewTimer(pipeTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	case <-timer.C:
		return errors.New("session output stalled")
	}
}

// decode accepts the small Pi adapter protocol and rejects unknown, duplicate
// or ambiguous fields before they reach the Gateway.
func decode(line []byte) (toolgateway.ShellRequest, string, error) {
	var req toolgateway.ShellRequest
	if !utf8.Valid(line) {
		return req, "", errors.New("invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(line))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return req, "", errors.New("request must be an object")
	}
	seen := make(map[string]bool)
	op := ""
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return req, "", errors.New("duplicate or invalid field")
		}
		seen[key] = true
		switch key {
		case "op":
			if err := d.Decode(&op); err != nil {
				return req, "", err
			}
		case "script":
			if err := d.Decode(&req.Script); err != nil {
				return req, "", err
			}
		case "workspace_access":
			if err := d.Decode(&req.WorkspaceAccess); err != nil {
				return req, "", err
			}
		case "timeout_s":
			var seconds int64
			if err := d.Decode(&seconds); err != nil || seconds <= 0 || seconds > int64(agruntime.MaxTimeoutCeiling/time.Second) {
				return req, "", errors.New("invalid timeout")
			}
			duration := time.Duration(seconds) * time.Second
			req.Timeout = &duration
		default:
			return req, "", errors.New("unknown field")
		}
	}
	if tok, err = d.Token(); err != nil || tok != json.Delim('}') {
		return req, "", errors.New("unterminated request")
	}
	if _, err = d.Token(); err != io.EOF {
		return req, "", errors.New("trailing request data")
	}
	if (op == "cancel" || op == "finish") && len(seen) == 1 {
		return req, op, nil
	}
	if op != "shell" || !seen["script"] || req.Script == "" || (seen["workspace_access"] && !req.WorkspaceAccess.Valid()) {
		return req, "", errors.New("invalid shell request")
	}
	return req, op, nil
}

type executeFunc func(context.Context, toolgateway.ShellRequest) toolgateway.ToolResult

// serve is sequential. While a command is running, only {"op":"cancel"}
// is accepted. EOF or a malformed transport cancels the command and waits for
// cleanup before returning.
func serve(ctx context.Context, in io.Reader, out io.Writer, flush func() error, execute executeFunc) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	lines := make(chan []byte)
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 128<<10)
	// A disconnect cannot complete a frame, even if the prefix happens to
	// be valid JSON. In particular, require a newline to commit a finish.
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, nil
	})
	go func() {
		defer close(lines)
		for scanner.Scan() {
			select {
			case lines <- bytes.Clone(scanner.Bytes()):
			case <-ctx.Done():
				return
			}
		}
	}()

	var pending chan toolgateway.ToolResult
	var cancel context.CancelFunc
	defer func() {
		if pending != nil {
			cancel()
			<-pending
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case line, ok := <-lines:
			if !ok {
				if pending != nil {
					return errors.New("session disconnected during command")
				}
				return errors.Join(io.ErrUnexpectedEOF, scanner.Err())
			}
			req, op, err := decode(line)
			if err != nil {
				if pending != nil {
					return errors.New("invalid request during command")
				}
				return err
			}
			if op == "cancel" {
				if pending != nil {
					cancel()
				}
				continue
			}
			if pending != nil {
				return errors.New("overlapping requests")
			}
			if op == "finish" {
				return nil
			}
			callCtx, callCancel := context.WithCancel(ctx)
			cancel = callCancel
			pending = make(chan toolgateway.ToolResult, 1)
			go func(reply chan<- toolgateway.ToolResult) { reply <- execute(callCtx, req) }(pending)
		case result := <-pending:
			cancel()
			pending = nil
			if err := flush(); err != nil {
				return err
			}
			if err := writeFrame(ctx, out, result); err != nil {
				return err
			}
		}
	}
}

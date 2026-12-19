// Package toolgateway implements the single-host static Tool Gateway. Only a
// trusted host integration may construct a Gateway or bind caller/task context.
// Agent data enters through ToolRequest, never through those trusted APIs.
package toolgateway

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

type Capability string

// CommandExecution is the only supported capability. Task file access is
// authorized separately for each exact command.
const CommandExecution Capability = "command.execute"

type Command struct {
	Executable string   `json:"executable"`
	Args       []string `json:"args,omitempty"`
	WorkingDir string   `json:"working_dir"`
	Env        []string `json:"env,omitempty"`
}

// ToolRequest contains no caller, task, policy, approval, host mount, runtime or
// isolation selector. Activity is an untrusted label, ignored for authorization.
// Do not mutate request slices concurrently with a Gateway call.
type ToolRequest struct {
	Command         Command                  `json:"command"`
	Capabilities    []Capability             `json:"capabilities"`
	WorkspaceAccess workload.WorkspaceAccess `json:"workspace_access,omitempty"`
	Activity        string                   `json:"activity,omitempty"`
}

// Limits are supplied by trusted static configuration, not by the request.
// Runtime baseline and admission checks remain authoritative.
type Limits struct {
	Timeout   time.Duration
	Resources workload.ResourceSpec
}

func (l Limits) valid() bool {
	return l.Timeout > 0 && l.Timeout <= agruntime.MaxTimeoutCeiling && l.Resources.MemoryBytes > 0 &&
		l.Resources.MaxTasks >= agruntime.MinTasks && l.Resources.MaxTasks <= agruntime.MaxTasksCeiling &&
		l.Resources.CPUMilliCores >= agruntime.MinCPUMilliCores
}

const (
	maxRequestBytes = 16 * 1024
	maxEntries      = 128
)

func validID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("._:-", c)) {
			return false
		}
	}
	return true
}

func cleanPath(s string) bool {
	return len(s) < 4096 && strings.HasPrefix(s, "/") && path.Clean(s) == s &&
		utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

func validEnvKey(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// snapshot validates without host filesystem access or execution. Environment
// order is normalized, but command, argument and environment bytes are not
// rewritten. Both policy matching and spec construction use this exact copy.
func snapshot(req ToolRequest) (ToolRequest, error) {
	if req.WorkspaceAccess != "" && !req.WorkspaceAccess.Valid() {
		return ToolRequest{}, fmt.Errorf("unsupported workspace access")
	}
	c := req.Command
	if !cleanPath(c.Executable) || c.Executable == "/" || !cleanPath(c.WorkingDir) ||
		len(c.Args) > maxEntries || len(c.Env) > maxEntries || len(req.Activity) > 128 ||
		!utf8.ValidString(req.Activity) || strings.ContainsRune(req.Activity, 0) {
		return ToolRequest{}, fmt.Errorf("invalid command request")
	}
	if len(req.Capabilities) != 1 || req.Capabilities[0] != CommandExecution {
		return ToolRequest{}, fmt.Errorf("unsupported capabilities")
	}
	total := len(c.Executable) + len(c.WorkingDir) + len(req.Activity)
	for _, arg := range c.Args {
		total += len(arg) + 1
		if total > maxRequestBytes || !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) {
			return ToolRequest{}, fmt.Errorf("invalid arguments")
		}
	}
	seen := make(map[string]bool, len(c.Env))
	for _, value := range c.Env {
		key, _, ok := strings.Cut(value, "=")
		total += len(value) + 1
		if !ok || !validEnvKey(key) || seen[key] || total > maxRequestBytes ||
			!utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return ToolRequest{}, fmt.Errorf("invalid environment")
		}
		seen[key] = true
	}
	if total > maxRequestBytes {
		return ToolRequest{}, fmt.Errorf("request too large")
	}
	req.Command.Args = slices.Clone(c.Args)
	req.Command.Env = slices.Clone(c.Env)
	slices.Sort(req.Command.Env)
	req.Capabilities = slices.Clone(req.Capabilities)
	return req, nil
}

func sameCommand(a, b Command) bool {
	return a.Executable == b.Executable && a.WorkingDir == b.WorkingDir &&
		slices.Equal(a.Args, b.Args) && slices.Equal(a.Env, b.Env)
}

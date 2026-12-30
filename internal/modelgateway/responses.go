package modelgateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

type Prompt struct {
	Instructions, Goal, Meter string
	History                   History
}

type Turn struct {
	RequestID    string
	RequestBytes int
	Answer       string
	Call         *Call
	Usage        *Usage
	output       []json.RawMessage
}

type Call struct {
	ID, Script, WorkspaceAccess string
	Timeout                     *time.Duration
}

// History preserves the provider's replayable output, including reasoning
// items and message phase. The goal and latest meter are rendered separately.
type History struct {
	items []json.RawMessage
	size  int
}

func (h *History) Append(turn Turn, result string) {
	for _, item := range turn.output {
		h.items = append(h.items, item)
		h.size += len(item)
	}
	out, _ := json.Marshal(map[string]string{"type": "function_call_output", "call_id": turn.Call.ID, "output": result})
	h.items = append(h.items, out)
	h.size += len(out)
}

const shellNamespace = "agentguard"

var shellTool = json.RawMessage(`{
  "type":"function","name":"shell","strict":true,
  "description":"Run one script in a fresh restricted /bin/sh. Use null for the host default timeout or workspace access. none provides a temporary workspace.",
  "parameters":{"type":"object","additionalProperties":false,
    "properties":{
      "script":{"type":"string"},
      "workspace_access":{"type":["string","null"],"enum":["none","read_only","read_write",null]},
      "timeout_s":{"type":["integer","null"],"minimum":1}
    },
    "required":["script","workspace_access","timeout_s"]
  }
}`)

func (g *Gateway) render(p Prompt) ([]byte, error) {
	if p.History.size+len(p.Goal)+len(p.Instructions)+len(p.Meter) > g.config.MaxRequestBytes {
		return nil, errRequestSize
	}
	if !utf8.ValidString(p.Goal) || strings.TrimSpace(p.Goal) == "" || !utf8.ValidString(p.Instructions) || !utf8.ValidString(p.Meter) {
		return nil, errors.New("invalid_prompt")
	}
	input := make([]json.RawMessage, 0, len(p.History.items)+2)
	message := func(role, content string) {
		item, _ := json.Marshal(map[string]string{"role": role, "content": content})
		input = append(input, item)
	}
	message("user", p.Goal)
	input = append(input, p.History.items...)
	if p.Meter != "" {
		message("developer", p.Meter)
	}
	body := map[string]any{"model": g.config.Model, "stream": true, "store": false, "input": input}
	if p.Instructions != "" {
		body["instructions"] = p.Instructions
	}
	if g.config.EnableShell {
		var tool any = shellTool
		if g.config.SIWC {
			tool = map[string]any{
				"type": "namespace", "name": shellNamespace, "description": "AgentGuard sandbox",
				"tools": []json.RawMessage{shellTool},
			}
		}
		body["tools"] = []any{tool}
		body["parallel_tool_calls"] = false
	}
	data, err := json.Marshal(body)
	if err != nil || len(data) > g.config.MaxRequestBytes {
		return nil, errRequestSize
	}
	return data, nil
}

var (
	errRequestSize = errors.New("request_too_large")
	errTurn        = errors.New("invalid_model_turn")
	errArguments   = errors.New("invalid_tool_arguments")
)

// Estimate returns a rough token count for display only. The byte limit is
// checked against the complete encoded request, including the updated meter.
func (g *Gateway) Estimate(p Prompt) int {
	data, _ := g.render(p)
	return (len(data) + 3) / 4
}

// Struct decoding in encoding/json uses Unicode simple folding, not just
// lowercasing. Require the exact spelling of fields we interpret, including
// when an alias is the only occurrence. Leave provider extensions opaque.
func fieldAlias(key string) bool {
	for _, r := range key {
		if r >= 'A' && r <= 'Z' || r >= utf8.RuneSelf {
			for _, field := range [...]string{
				"type", "response", "item", "item_id", "output_index", "delta", "arguments", "name",
				"id", "status", "error", "output", "usage", "input_tokens", "output_tokens",
				"role", "phase", "content", "text", "namespace", "call_id", "async", "caller",
			} {
				if strings.EqualFold(key, field) {
					return true
				}
			}
			break
		}
	}
	return false
}

// Reject duplicate keys at every level before interpreting an event.
func uniqueJSON(data []byte) bool {
	if !utf8.Valid(data) || !json.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 64 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := make(map[string]bool)
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return false
				}
				name := k.(string)
				key := strings.ToLower(name)
				if seen[key] || fieldAlias(name) {
					return false
				}
				seen[key] = true
				if !value(depth + 1) {
					return false
				}
			}
		case json.Delim('['):
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
		default:
			return true
		}
		_, err = d.Token()
		return err == nil
	}
	return value(0)
}

func parseArguments(raw string) (*Call, error) {
	data := []byte(raw)
	var fields map[string]json.RawMessage
	if !uniqueJSON(data) || json.Unmarshal(data, &fields) != nil {
		return nil, errArguments
	}
	// RawMessage preserves an explicit null. An absent key cannot opt in
	// to the host defaults declared by the strict shell tool.
	if fields["script"] == nil || fields["workspace_access"] == nil || fields["timeout_s"] == nil {
		return nil, errArguments
	}
	call := new(Call)
	for name, v := range fields {
		switch name {
		case "script":
			if json.Unmarshal(v, &call.Script) != nil {
				return nil, errArguments
			}
		case "workspace_access":
			if string(v) == "null" {
				continue
			}
			if json.Unmarshal(v, &call.WorkspaceAccess) != nil {
				return nil, errArguments
			}
			switch call.WorkspaceAccess {
			case "none", "read_only", "read_write":
			default:
				return nil, errArguments
			}
		case "timeout_s":
			if string(v) == "null" {
				continue
			}
			var s int64
			if json.Unmarshal(v, &s) != nil || s <= 0 || s > math.MaxInt64/int64(time.Second) {
				return nil, errArguments
			}
			timeout := time.Duration(s) * time.Second
			call.Timeout = &timeout
		default:
			return nil, errArguments
		}
	}
	if strings.TrimSpace(call.Script) == "" || strings.ContainsRune(call.Script, 0) {
		return nil, errArguments
	}
	return call, nil
}

type contentPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type outputItem struct {
	Type      string        `json:"type"`
	ID        string        `json:"id"`
	Status    string        `json:"status"`
	Role      string        `json:"role"`
	Phase     string        `json:"phase"`
	Content   []contentPart `json:"content"`
	Name      string        `json:"name"`
	Namespace string        `json:"namespace"`
	CallID    string        `json:"call_id"`
	Arguments string        `json:"arguments"`
	Async     bool          `json:"async"`
	Caller    *struct {
		Type string `json:"type"`
	} `json:"caller"`
}

type response struct {
	ID     string            `json:"id"`
	Status string            `json:"status"`
	Error  any               `json:"error"`
	Output []json.RawMessage `json:"output"`
	Usage  *struct {
		Input  *int64 `json:"input_tokens"`
		Output *int64 `json:"output_tokens"`
	} `json:"usage"`
}

func (s *stream) complete(r *response) (Turn, error) {
	if r == nil || r.ID != s.responseID || r.Status != "completed" || r.Error != nil || len(r.Output) == 0 {
		return Turn{}, errTurn
	}
	t := Turn{output: r.Output}
	if u := r.Usage; u != nil && u.Input != nil && u.Output != nil {
		if *u.Input < 0 || *u.Output < 0 {
			return Turn{}, errTurn
		}
		t.Usage = &Usage{InputTokens: *u.Input, OutputTokens: *u.Output}
	}
	ids := make(map[string]bool)
	for idx, data := range r.Output {
		var item outputItem
		if json.Unmarshal(data, &item) != nil || item.Status != "" && item.Status != "completed" ||
			ids[item.ID] || !s.matchesOutput(idx, item) {
			return Turn{}, errTurn
		}
		if item.ID != "" {
			ids[item.ID] = true
		}
		switch item.Type {
		case "reasoning": // opaque on replay
		case "message":
			if item.Role != "assistant" || t.Call != nil || len(item.Content) == 0 || t.Answer != "" {
				return Turn{}, errTurn
			}
			var msg strings.Builder
			for _, part := range item.Content {
				if part.Type != "output_text" {
					return Turn{}, errTurn
				}
				msg.WriteString(part.Text)
			}
			switch item.Phase {
			case "", "final_answer":
				t.Answer = msg.String()
				if strings.TrimSpace(t.Answer) == "" {
					return Turn{}, errTurn
				}
			case "commentary": // preserve but do not mistake a progress update for a final answer
			default:
				return Turn{}, errTurn
			}
		case "function_call":
			if t.Answer != "" || t.Call != nil || !s.matchCall(item, &idx, true) {
				return Turn{}, errTurn
			}
			call, err := parseArguments(item.Arguments)
			if err != nil {
				return Turn{}, err
			}
			call.ID = item.CallID
			t.Call = call
		default:
			return Turn{}, errTurn
		}
	}
	if len(s.observed) != 0 || t.Call == nil && (s.hasCall || t.Answer == "") {
		return Turn{}, errTurn
	}
	return t, nil
}

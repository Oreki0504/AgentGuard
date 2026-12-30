package modelgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testArgs = `{"script":"echo hi","workspace_access":null,"timeout_s":3}`

func frame(payload string) string { return "data: " + payload + "\n\n" }
func callFrame(args string) string {
	item := fmt.Sprintf(`{"type":"function_call","status":"completed","id":"fn","name":"shell","call_id":"c1","arguments":%q}`, args)
	return frame(fmt.Sprintf(`{"type":"response.completed","response":{"id":"r1","status":"completed","output":[%s]}}`, item))
}

func fragments() string {
	added := frame(`{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fn","call_id":"c1","name":"shell","arguments":"","status":"in_progress"}}`)
	for _, p := range []string{testArgs[:9], testArgs[9:]} {
		added += frame(fmt.Sprintf(`{"type":"response.function_call_arguments.delta","item_id":"fn","output_index":0,"delta":%q}`, p))
	}
	return added + frame(fmt.Sprintf(`{"type":"response.function_call_arguments.done","item_id":"fn","output_index":0,"arguments":%q}`, testArgs))
}

func TestCompleteBeforeToolAndReuse(t *testing.T) {
	first := make(chan struct{})
	release := make(chan struct{})
	var served atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, fragments())
		w.(http.Flusher).Flush()
		if !served.Swap(true) {
			close(first)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		io.WriteString(w, callFrame(testArgs))
	}))
	defer s.Close()
	c := config(s.URL + "/responses")
	c.EnableShell = true
	g := newTestGateway(t, c)
	turns := make(chan Turn, 1)
	go func() { v, _ := g.Generate(t.Context(), Prompt{Goal: "fix"}); turns <- v }()
	<-first
	select {
	case <-turns:
		close(release)
		t.Fatal("released an incomplete call")
	case <-time.After(25 * time.Millisecond):
		close(release)
	}
	v := <-turns
	if v.Call == nil || v.Call.Script != "echo hi" || v.Call.ID != "c1" || v.Call.Timeout == nil || *v.Call.Timeout != 3*time.Second {
		t.Fatalf("bad turn %+v", v)
	}
	if _, err := g.Generate(t.Context(), Prompt{Goal: "fix"}); err == nil || err.Error() != "reused_call_id" {
		t.Fatal(err)
	}
}

func TestStreamBoundaries(t *testing.T) {
	f := callFrame(testArgs)
	input := ": ping\n\n" + f
	cfg := Config{MaxEventBytes: len(f), MaxResponseBytes: len(input), MaxArgumentBytes: len(testArgs), EnableShell: true}
	if _, err := readStream(strings.NewReader(input), cfg); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.MaxEventBytes-- },
		func(c *Config) { c.MaxResponseBytes-- },
		func(c *Config) { c.MaxArgumentBytes-- },
		func(c *Config) { c.EnableShell = false },
	} {
		c := cfg
		change(&c)
		if v, err := readStream(strings.NewReader(input), c); err == nil || v.Call != nil {
			t.Fatal("bound not enforced", c)
		}
	}
	cfg.MaxResponseBytes, cfg.MaxEventBytes, cfg.MaxArgumentBytes = 1<<20, 32<<10, 8192
	for _, s := range []string{
		fragments(), fragments() + answerFrame, fragments() + callFrame(strings.Replace(testArgs, "echo hi", "different", 1)),
		fragments() + strings.Replace(f, "c1", "c2", 1), fragments() + strings.Replace(f, `"fn"`, `"fn2"`, 1),
		frame(`{"type":"response.created","response":{"id":"r1"}}`) + strings.Replace(f, `"id":"r1",`, "", 1),
		fragments() + strings.Replace(f, `"id":"fn",`, "", 1),
		strings.Replace(fragments(), `"output_index":0`, `"output_index":1`, 1) + f,
		strings.Replace(f, `"completed"`, `"incomplete"`, 1), strings.Replace(f, `"shell"`, `"edit"`, 1),
		strings.Replace(f, `"output":[`, `"output":[{"type":"function_call","call_id":"c2","name":"shell","arguments":"{}"},`, 1),
		frame(`{"type":"response.failed"}`) + f, frame(`{"type":"response.incomplete"}`) + f,
		frame(`{"type":"response.unknown"}`) + f, frame(`{"type":"error","type":"response.created"}`) + f,
		"event: error\n" + f, "data: [DONE]\n\n" + f, "data: {bad}\n\n", strings.TrimSpace(f),
	} {
		if v, err := readStream(strings.NewReader(s), cfg); err == nil || v.Call != nil {
			t.Fatalf("accepted %q", s)
		}
	}
	longArgs := strings.Replace(testArgs, "echo hi", strings.Repeat("a", 6000), 1)
	for _, s := range []string{strings.ReplaceAll(f, "\n", "\r\n"), fragments() + f, callFrame(longArgs)} {
		if v, err := readStream(strings.NewReader(s), cfg); err != nil || v.Call == nil {
			t.Fatal(err)
		}
	}
}

func TestStreamOutputAgreement(t *testing.T) {
	cfg := Config{EnableShell: true, MaxEventBytes: 4096, MaxResponseBytes: 8192, MaxArgumentBytes: 1024}
	const message = `{"type":"message","role":"assistant","id":"msg","phase":"final_answer","content":[{"type":"output_text","text":"done"}]}`
	comment := strings.Replace(message, "final_answer", "commentary", 1)
	const reasoning = `{"type":"reasoning","id":"rs"}`
	event := func(idx int, stage, item string) string {
		return frame(fmt.Sprintf(`{"type":"response.output_item.%s","output_index":%d,"item":%s}`, stage, idx, item))
	}
	call := callFrame(testArgs)
	beforeCall := func(item string) string {
		return strings.Replace(call, `"output":[`, `"output":[`+item+",", 1)
	}
	done := event(0, "done", message)
	progress := event(0, "done", comment)
	for name, input := range map[string]string{
		"final replaced by tool":      done + call,
		"tool and message share slot": fragments() + done + call,
		"missing item":                event(1, "added", reasoning) + call,
		"negative index":              event(-1, "done", reasoning) + beforeCall(reasoning),
		"reused ID":                   beforeCall(strings.Replace(comment, `"msg"`, `"fn"`, 1)),
		"ID changed":                  progress + beforeCall(strings.Replace(comment, `"msg"`, `"other"`, 1)),
		"ID lost":                     progress + beforeCall(strings.Replace(comment, `"id":"msg",`, "", 1)),
		"phase changed":               done + beforeCall(comment),
		"content changed":             progress + beforeCall(strings.Replace(comment, "done", "other", 1)),
		"bad status":                  event(0, "done", strings.Replace(comment, `"id":`, `"status":"failed","id":`, 1)) + beforeCall(comment),
		"added after done":            progress + event(0, "added", comment) + beforeCall(comment),
		"duplicate done":              progress + progress + beforeCall(comment),
		"text in call slot":           frame(`{"type":"response.output_text.delta","output_index":0,"item_id":"fn","delta":"x"}`) + call,
		"reasoning in call slot":      frame(`{"type":"response.reasoning_text.done","output_index":0}`) + call,
		"empty final with call":       beforeCall(strings.Replace(message, `"done"`, `""`, 1)),
		"empty final with answer":     strings.Replace(answerFrame, `"output":[`, `"output":[`+strings.Replace(message, `"done"`, `""`, 1)+",", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if turn, err := readStream(strings.NewReader(input), cfg); err == nil || turn.Call != nil || turn.Answer != "" {
				t.Fatalf("accepted conflicting output: %+v, %v", turn, err)
			}
		})
	}
	stream := event(0, "added", reasoning) + event(0, "done", reasoning) +
		event(1, "added", `{"type":"message","id":"msg","role":"assistant","status":"in_progress"}`) +
		frame(`{"type":"response.output_text.delta","output_index":1,"item_id":"msg","delta":"done"}`) +
		event(1, "done", comment) + strings.ReplaceAll(fragments(), `"output_index":0`, `"output_index":2`) +
		beforeCall(reasoning+","+comment)
	if turn, err := readStream(strings.NewReader(stream), cfg); err != nil || turn.Call == nil || len(turn.output) != 3 {
		t.Fatalf("lost consistent stream: %+v, %v", turn, err)
	}
}

func TestStreamRejectsFieldAliases(t *testing.T) {
	cfg := Config{EnableShell: true, MaxEventBytes: 4096, MaxResponseBytes: 4096, MaxArgumentBytes: 1024}
	for _, tc := range []struct{ original, ambiguous string }{
		{`"status":"completed"`, `"status":"failed","ſtatus":"completed"`},
		{`"status":"completed"`, `"\u017ftatus":"failed","status":"completed"`},
		{`"status"`, `"Status"`},
		{`"response"`, `"reſponse"`},
		{`"name"`, `"name":"other","NAME"`},
		{`"arguments"`, `"argumentſ"`},
		{`"name"`, `"aſync":true,"async":false,"name"`},
	} {
		input := strings.Replace(callFrame(testArgs), tc.original, tc.ambiguous, 1)
		if turn, err := readStream(strings.NewReader(input), cfg); err == nil || turn.Call != nil {
			t.Errorf("accepted ambiguous %s", tc.ambiguous)
		}
	}
}

func TestStrictShellArguments(t *testing.T) {
	cfg := Config{EnableShell: true, MaxEventBytes: 4096, MaxResponseBytes: 4096, MaxArgumentBytes: 1024}
	for _, s := range []string{
		`null`, `[]`, `{}`, `{"script":"x"}`,
		`{"script":"x","workspace_access":null}`, `{"script":"x","timeout_s":null}`,
		`{"workspace_access":null,"timeout_s":null}`,
		`{"script":"x","workspace_access":null,"TIMEOUT_S":null}`,
		`{"script":"x","workspace_access":null,"timeout_s":null,"model":"m"}`,
		`{"script":"x","script":"y","workspace_access":null,"timeout_s":null}`,
		`{"script":null,"workspace_access":null,"timeout_s":null}`,
		`{"script":" ","workspace_access":null,"timeout_s":null}`,
		`{"script":"\u0000","workspace_access":null,"timeout_s":null}`,
		`{"script":"x","workspace_access":"all","timeout_s":null}`,
		`{"script":"x","workspace_access":"","timeout_s":null}`,
		`{"script":"x","workspace_access":null,"timeout_s":0}`,
		`{"script":"x","workspace_access":null,"timeout_s":1.1}`,
		`{"script":"x","workspace_access":null,"timeout_s":999999999999}`,
	} {
		if v, err := readStream(strings.NewReader(callFrame(s)), cfg); !errors.Is(err, errArguments) || v.Call != nil {
			t.Errorf("unexpected tool proposal for %s: %v, %v", s, v.Call, err)
		}
	}
	call, err := parseArguments(`{"script":"x","workspace_access":null,"timeout_s":null}`)
	if err != nil || call.Script != "x" || call.WorkspaceAccess != "" || call.Timeout != nil {
		t.Fatal("explicit null did not select host defaults", call, err)
	}
	for _, access := range []string{"none", "read_only", "read_write"} {
		call, err := parseArguments(fmt.Sprintf(`{"timeout_s":1,"workspace_access":%q,"script":"x"}`, access))
		if err != nil || call.WorkspaceAccess != access || call.Timeout == nil || *call.Timeout != time.Second {
			t.Fatal("lost explicit shell options", call, err)
		}
	}
}

func TestArgumentsAndHistory(t *testing.T) {
	c := config("")
	c.EnableShell, c.SIWC = true, true
	g := newTestGateway(t, c)
	f := strings.Replace(callFrame(testArgs), `"output":[`, `"output":[{"type":"reasoning","encrypted_content":"opaque"},{"type":"message","role":"assistant","phase":"commentary","content":[{"type":"output_text","text":"progress"}]},`, 1)
	f = strings.Replace(f, `"name":"shell"`, `"name":"shell","namespace":"agentguard"`, 1)
	turn, err := readStream(strings.NewReader(f), g.config)
	if err != nil {
		t.Fatal(err)
	}
	p := Prompt{Goal: "task"}
	p.History.Append(turn, "receipt")
	body, err := g.render(p)
	if err != nil || !json.Valid(body) {
		t.Fatal(err)
	}
	for _, item := range []string{`"encrypted_content":"opaque"`, `"phase":"commentary"`, `"type":"function_call_output"`, `"call_id":"c1"`, `"output":"receipt"`} {
		if !strings.Contains(string(body), item) {
			t.Error("lost history item", item)
		}
	}
}

func TestUpstreamTimeoutHasOneDispatch(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, fragments())
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("did not close stalled stream")
		}
	}))
	defer s.Close()
	c := config(s.URL + "/responses")
	c.EnableShell, c.RequestTimeout = true, 150*time.Millisecond
	g := newTestGateway(t, c)
	v, err := g.Generate(context.Background(), Prompt{Goal: "fix"})
	if err == nil || err.Error() != "model_timeout" || g.Turns() != 1 || v.Call != nil {
		t.Fatal(err, g.Turns(), v)
	}
}

func TestSubscriptionMetadataHasNoAuthority(t *testing.T) {
	c := config("")
	c.SIWC, c.EnableShell = true, true
	cfg := newTestGateway(t, c).config
	meta := "\xef\xbb\xbfevent: message\n" + frame(`{"type":"codex.rate_limits","usage":{"input_tokens":999},"turns":99}`) +
		frame(`{"type":"codex.response.metadata","delta":{"ignored":true},"item":{"type":"function_call","call_id":"ignored"}}`)
	prefix := meta + frame(`{"type":"response.created","response":{"id":"r1"}}`) +
		frame(`{"type":"response.reasoning_summary_text.delta","delta":{"display_only":true}}`)
	turn, err := readStream(strings.NewReader(prefix+answerFrame), cfg)
	if err != nil || turn.Call != nil || turn.Answer == "" || len(turn.output) != 1 {
		t.Fatalf("wrong answer after informational events: %v", err)
	}
	if turn.Usage == nil || *turn.Usage != (Usage{InputTokens: 12, OutputTokens: 4}) {
		t.Fatal("metadata replaced usage")
	}
	tool := strings.ReplaceAll(fragments()+callFrame(testArgs), `"name":"shell"`, `"name":"shell","namespace":"agentguard"`)
	turn, err = readStream(strings.NewReader(meta+tool), cfg)
	if err != nil || turn.Call == nil || turn.Call.ID != "c1" || turn.Call.Script != "echo hi" || len(turn.output) != 1 {
		t.Fatal("incorrect tool dispatch after metadata", err)
	}
	for _, partial := range []string{meta, prefix, meta + fragments()} {
		if v, err := readStream(strings.NewReader(partial), cfg); err == nil || v.Call != nil {
			t.Fatal("metadata completed a turn")
		}
	}
	cfg.SIWC = false
	if _, err := readStream(strings.NewReader(meta+answerFrame), cfg); err == nil {
		t.Fatal("subscription extension on another route")
	}
}

func TestChatGPTMetadataBeforeCompletion(t *testing.T) {
	c := config("")
	c.SIWC, c.EnableShell = true, true
	// The plan endpoint can omit Content-Type and send a metadata event
	// between a finished tool item and the response that commits the turn.
	prefix := frame(`{"type":"response.created","response":{"id":"r1"}}`) +
		frame(`{"type":"response.in_progress","response":{"id":"r1"}}`) + fragments() +
		frame(fmt.Sprintf(`{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","name":"shell","call_id":"c1","id":"fn","status":"completed","arguments":%q}}`, testArgs))
	meta := frame(`{"type":"response.metadata","usage":{"input_tokens":999},"model":"ignored","arguments":"ignored"}`)
	for _, tc := range []struct{ name, suffix, reason string }{
		{"complete", meta + callFrame(testArgs), ""},
		{"metadata_only", meta, "stream_incomplete"},
		{"incomplete", meta + frame(`{"type":"response.incomplete"}`), "provider_incomplete"},
		{"conflict", meta + strings.Replace(callFrame(testArgs), "c1", "other", 1), "invalid_model_turn"},
		{"unsupported", meta + frame(`{"type":"response.unknown"}`) + callFrame(testArgs), "unsupported_stream_event"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newTestGateway(t, c)
			body := strings.ReplaceAll(prefix+tc.suffix, `"name":"shell"`, `"name":"shell","namespace":"agentguard"`)
			g.client.Transport = responsesTransport(func(r *http.Request) (*http.Response, error) {
				r.Body.Close()
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			v, err := g.Generate(t.Context(), Prompt{Goal: "test"})
			if g.Turns() != 1 || v.Usage != nil {
				t.Fatal("metadata changed the meter")
			}
			if tc.reason != "" {
				if err == nil || err.Error() != tc.reason || v.Call != nil || v.Answer != "" {
					t.Fatal("accepted invalid stream", err)
				}
			} else if err != nil || v.Call == nil || v.Call.Script != "echo hi" || v.Call.ID != "c1" || len(v.output) != 1 {
				t.Fatal("wrong turn or metadata leaked into history", err)
			}
		})
	}
}

func TestStreamDiagnosticsAreBoundedAndRedacted(t *testing.T) {
	const marker = "private_value"
	for _, tc := range []struct{ kind, body, reason string }{
		{"application/json", marker, "unexpected_stream_content_type"},
		{"", fragments(), "stream_incomplete"},
		{"", frame("[DONE]") + answerFrame, "stream_incomplete"},
		{"", frame(`{"type":"private_value","type":"response.created"}`), "invalid_event_json"},
		{"", frame(`{"type":"response.created","response":"private_value"}`), "invalid_event_envelope"},
		{"", frame(`{"text":"private_value"}`), "invalid_event_type"},
		{"", "event: private_value\n" + answerFrame, "conflicting_event_type"},
		{"", frame(`{"type":"response.output_item.added","item":"private_value"}`), "invalid_item_event"},
		{"", frame(`{"type":"response.function_call_arguments.delta","delta":{"private_value":1}}`), "invalid_argument_event"},
		{"", frame(`{"type":"response.refusal.done","refusal":"private_value"}`) + callFrame(testArgs), "provider_refusal"},
		{"", frame(`{"type":"response.created","response":{"id":"private_value"}}`) + callFrame(testArgs), "conflicting_response_id"},
		{"", frame(`{"type":"private_value"}`) + callFrame(testArgs), "unsupported_stream_event"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			var audit []Event
			c := config("")
			c.EnableShell = true
			c.Audit = func(e Event) error { audit = append(audit, e); return nil }
			g := newTestGateway(t, c)
			calls := 0
			g.client.Transport = responsesTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				req.Body.Close()
				kind := tc.kind
				if kind == "" {
					kind = "text/event-stream; charset=utf-8"
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {kind}},
					Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			turn, err := g.Generate(t.Context(), Prompt{Goal: "test"})
			if err == nil || err.Error() != tc.reason || turn.Call != nil || turn.Answer != "" || calls != 1 || g.Turns() != 1 ||
				len(audit) != 2 || audit[1].Reason != tc.reason || strings.Contains(fmt.Sprint(audit), marker) {
				t.Fatalf("wrong diagnostic or unsafe turn: %v", err)
			}
		})
	}
}

func TestSubscriptionRequiresFramedEventsEvenWithGenericMediaType(t *testing.T) {
	valid := ": heartbeat\r\nid: 1\r\nretry: 20\r\n\r\n" +
		strings.ReplaceAll(fragments()+callFrame(testArgs), `"name":"shell"`, `"name":"shell","namespace":"agentguard"`)
	document := strings.TrimSpace(strings.TrimPrefix(callFrame(testArgs), "data: "))
	tests := []struct {
		label  string
		media  []string
		body   string
		reason string
	}{
		{"event-stream", []string{"text/event-stream; charset=UTF-8"}, valid, ""},
		{"plain", []string{"text/plain; charset=utf-8"}, valid, ""},
		{"missing", nil, valid, ""},
		{"generic", []string{"application/octet-stream"}, valid, ""},
		{"json-label", []string{"application/json"}, valid, ""},
		{"single-json", []string{"application/json"}, document, "unframed_completed_event"},
		{"document", []string{"application/json"}, `{"object":"response","status":"completed","error":null,"output":[]}`, "nonstream_response_document"},
		{"provider-error", []string{"application/json"}, `{"error":{"message":"private"}}`, "nonstream_error_document"},
		{"other-json", nil, `{"message":"private"}`, "nonstream_json"},
		{"wrong-media", []string{"text/html"}, valid, "unexpected_stream_content_type"},
		{"ambiguous", []string{"application/json", "text/event-stream"}, valid, "unexpected_stream_content_type"},
		{"charset", []string{"text/plain; charset=ascii"}, valid, "unexpected_stream_content_type"},
		{"html", []string{"text/plain"}, "<html>\n\n" + valid, "nonstream_markup"},
		{"mixed", []string{"text/plain"}, ": metadata\n\nprivate: bad\n" + valid, "invalid_stream_field"},
		{"broken", []string{"text/plain"}, ": heartbeat\n\n" + strings.TrimSpace(valid), "stream_incomplete"},
	}
	for _, tc := range tests {
		t.Run(tc.label, func(t *testing.T) {
			c := config("")
			c.EnableShell, c.SIWC = true, true
			g := newTestGateway(t, c)
			g.client.Transport = responsesTransport(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				if req.URL.String() != OfficialEndpoint || req.Header.Get("Accept") != "text/event-stream" || req.Header.Get("Accept-Encoding") != "identity" {
					t.Fatal("wrong request")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": tc.media}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			turn, err := g.Generate(t.Context(), Prompt{Goal: "test"})
			if tc.reason == "" {
				if err != nil || turn.Call == nil || turn.Call.ID != "c1" {
					t.Fatal("valid stream rejected", err)
				}
			} else if err == nil || err.Error() != tc.reason || turn.Call != nil || turn.Answer != "" {
				t.Fatalf("invalid response accepted or unexpected diagnostic: %v", err)
			}
			if g.Turns() != 1 {
				t.Fatal("unexpected dispatch count")
			}
		})
	}
	for _, label := range [][]string{nil, {"application/json"}, {"text/plain"}, {"application/octet-stream"}} {
		if streamMediaType(label, false) {
			t.Fatal("generic media type allowed on API key route")
		}
	}
}

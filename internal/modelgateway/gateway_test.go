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

const answerFrame = "data: " + `{"type":"response.completed","response":{"id":"r1","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello"}]}],"usage":{"input_tokens":12,"output_tokens":4}}}` + "\n\n"
const tokenMarker = "credential_marker"

func config(endpoint string) Config {
	return Config{
		Endpoint: endpoint, TaskID: "job", SubjectID: "owner", Model: "test", MaxTurns: 2, Deadline: time.Now().Add(time.Minute),
		Audit:      func(Event) error { return nil },
		Credential: func(context.Context) (string, error) { return tokenMarker, nil },
	}
}

func newTestGateway(t *testing.T, c Config) *Gateway {
	t.Helper()
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g
}

type responsesTransport func(*http.Request) (*http.Response, error)

func (fn responsesTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestPlanCredentialOnStatelessTurns(t *testing.T) {
	c := config("")
	c.SIWC, c.EnableShell = true, true
	var credentials, requests int
	c.Credential = func(context.Context) (string, error) {
		credentials++
		return fmt.Sprintf("%s%d", tokenMarker, credentials), nil
	}
	g := newTestGateway(t, c)
	// Only the transport is synthetic. Exercise the complete dispatch path
	// without making a connection to the production endpoint.
	g.client.Transport = responsesTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.String() != OfficialEndpoint || req.Method != http.MethodPost ||
			req.Header.Get("Authorization") != fmt.Sprintf("Bearer %s%d", tokenMarker, requests) {
			t.Fatal("incorrect subscription route or stale credential")
		}
		b, err := io.ReadAll(req.Body)
		req.Body.Close()
		var body map[string]json.RawMessage
		if err != nil || json.Unmarshal(b, &body) != nil || string(body["store"]) != "false" ||
			string(body["stream"]) != "true" || body["max_output_tokens"] != nil ||
			body["previous_response_id"] != nil || strings.Contains(string(b), tokenMarker) {
			t.Fatal("unsafe or unsupported request")
		}
		if !strings.Contains(string(body["tools"]), `"type":"namespace"`) {
			t.Fatal("missing namespaced shell tool")
		}
		frame := answerFrame
		if requests == 1 {
			frame = strings.ReplaceAll(fragments()+callFrame(testArgs), `"name":"shell"`, `"name":"shell","namespace":"agentguard"`)
		} else {
			for _, part := range []string{`"call_id":"c1"`, `"namespace":"agentguard"`, `"type":"function_call_output"`, `"output":"observation"`} {
				if !strings.Contains(string(body["input"]), part) {
					t.Error("missing history item", part)
				}
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}},
			Body: io.NopCloser(strings.NewReader(frame))}, nil
	})
	p := Prompt{Goal: "test"}
	first, err := g.Generate(t.Context(), p)
	if err != nil || first.Call == nil {
		t.Fatal(err)
	}
	p.History.Append(first, "observation")
	last, err := g.Generate(t.Context(), p)
	if err != nil || last.Answer != "hello" || requests != 2 || g.Turns() != 2 || credentials != 2 {
		t.Fatal("unexpected completion or billing switch", err)
	}
}

func TestModelOnlyAndDenials(t *testing.T) {
	var events []Event
	var requests, creds atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+tokenMarker || r.URL.Path != "/responses" {
			t.Error("invalid route or credential")
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), tokenMarker) || strings.Contains(string(body), "tools") {
			t.Error("unexpected request fields")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, answerFrame)
	}))
	defer s.Close()
	c := config(s.URL + "/responses")
	c.MaxTurns = 1
	c.Audit = func(e Event) error { events = append(events, e); return nil }
	c.Credential = func(context.Context) (string, error) { creds.Add(1); return tokenMarker, nil }
	p := Prompt{Goal: "private_goal"}
	size, err := newTestGateway(t, c).render(p)
	if err != nil {
		t.Fatal(err)
	}
	c.MaxRequestBytes = len(size)
	g := newTestGateway(t, c)
	if _, err := g.Generate(t.Context(), Prompt{Goal: p.Goal + "x"}); err != errRequestSize || g.Turns() != 0 || creds.Load() != 0 {
		t.Fatal("oversize request reached credential or dispatch", err)
	}
	turn, err := g.Generate(t.Context(), p)
	if err != nil || turn.Answer != "hello" || *turn.Usage != (Usage{12, 4}) || turn.RequestBytes != len(size) {
		t.Fatal(turn, err)
	}
	if _, err := g.Generate(t.Context(), p); err == nil {
		t.Fatal("turn beyond limit accepted")
	}
	g.Close()
	if _, err := g.Generate(t.Context(), p); err == nil {
		t.Fatal("closed binding accepted")
	}
	if requests.Load() != 1 || creds.Load() != 1 || g.Turns() != 1 {
		t.Fatal("unmetered dispatch or incorrect denial")
	}
	if len(events) != 5 || events[0].Decision != "DENY" || events[1].Decision != "ALLOW" || events[2].Outcome != "completed" || events[1].RequestID != events[2].RequestID || events[3].Reason != "max_turns" || events[4].Reason != "model_closed" {
		t.Fatal(events)
	}
	data, _ := json.Marshal(events)
	for _, marker := range []string{tokenMarker, p.Goal, "hello", s.URL} {
		if strings.Contains(string(data), marker) {
			t.Error("credential or model data in audit")
		}
	}
}

func TestStaticPolicyAndSubscriptionRequest(t *testing.T) {
	for _, invalid := range []func(*Config){
		func(c *Config) { c.Endpoint = "https://example.org/responses"; c.SIWC = true },
		func(c *Config) { c.Endpoint = "http://example.org/responses" },
		func(c *Config) { c.Endpoint = "https://user@example.org/responses" },
		func(c *Config) { c.TaskID = "" }, func(c *Config) { c.SubjectID = "" }, func(c *Config) { c.Model = "m\n" },
		func(c *Config) { c.Deadline = time.Now() }, func(c *Config) { c.MaxTurns = 0 },
		func(c *Config) { c.RequestTimeout = -1 },
		func(c *Config) { c.RequestTimeout = 2*time.Minute + time.Nanosecond },
		func(c *Config) { c.Audit = nil }, func(c *Config) { c.Credential = nil }, func(c *Config) { c.MaxEventBytes = -1 },
	} {
		c := config("")
		invalid(&c)
		if _, err := New(c); err == nil {
			t.Error("accepted invalid binding")
		}
	}
	c := config("")
	c.SIWC, c.EnableShell = true, true
	c.RequestTimeout = 2 * time.Minute
	g := newTestGateway(t, c)
	body, err := g.render(Prompt{Goal: "fix", Instructions: "policy"})
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Tools []struct {
			Type, Name string
			Tools      []struct{ Name string }
		}
	}
	if json.Unmarshal(body, &parsed) != nil || len(parsed.Tools) != 1 || parsed.Tools[0].Type != "namespace" || parsed.Tools[0].Name != shellNamespace || len(parsed.Tools[0].Tools) != 1 || parsed.Tools[0].Tools[0].Name != "shell" {
		t.Fatal("missing SIWC function namespace")
	}
	for _, key := range []string{"previous_response_id", "max_output_tokens", "max_tool_calls", `"role":"system"`} {
		if strings.Contains(string(body), key) {
			t.Error("unexpected field", key)
		}
	}
}

func TestNoRedirectRetryOrLeakedDiagnostics(t *testing.T) {
	for _, code := range []int{302, 307, 401, 429, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var requests atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Location", "/leak")
				w.WriteHeader(code)
				fmt.Fprint(w, tokenMarker)
			}))
			defer s.Close()
			c := config(s.URL + "/responses")
			c.Audit = func(e Event) error {
				if strings.Contains(e.Reason, tokenMarker) {
					t.Error("sensitive audit")
				}
				return nil
			}
			g := newTestGateway(t, c)
			if _, err := g.Generate(t.Context(), Prompt{Goal: "test"}); err == nil || strings.Contains(err.Error(), tokenMarker) || requests.Load() != 1 || g.Turns() != 1 {
				t.Fatal(err, requests.Load(), g.Turns())
			}
		})
	}
}

func TestBusyAndCancellation(t *testing.T) {
	for _, mode := range []string{"close", "cancel", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan struct{})
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				w.(http.Flusher).Flush()
				close(started)
				<-r.Context().Done()
			}))
			defer s.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := config(s.URL + "/responses")
			if mode == "timeout" {
				c.RequestTimeout = 250 * time.Millisecond
			}
			g := newTestGateway(t, c)
			done := make(chan error, 1)
			p := Prompt{Goal: "wait"}
			go func() { _, err := g.Generate(ctx, p); done <- err }()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("provider never reached")
			}
			if _, err := g.Generate(t.Context(), p); err == nil || err.Error() != "model_busy" {
				t.Fatal("overlap", err)
			}
			switch mode {
			case "cancel":
				cancel()
			case "close":
				g.Close()
			}
			select {
			case err := <-done:
				if err == nil || g.Turns() != 1 {
					t.Fatal("cancellation ignored")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("stalled provider")
			}
		})
	}
}

func TestFailClosedBeforeAndAfterDispatch(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, answerFrame)
	}))
	defer s.Close()
	for _, failure := range []string{"credential", "model_decision", "model_completed"} {
		c := config(s.URL + "/responses")
		if failure == "credential" {
			c.Credential = func(context.Context) (string, error) { return "", errors.New(tokenMarker) }
		}
		c.Audit = func(e Event) error {
			if e.Type == failure {
				return errors.New(tokenMarker)
			}
			return nil
		}
		g := newTestGateway(t, c)
		turn, err := g.Generate(t.Context(), Prompt{Goal: "test"})
		if err == nil || strings.Contains(err.Error(), tokenMarker) || turn.Answer != "" {
			t.Fatal(failure, turn, err)
		}
		var want int32
		if failure == "model_completed" {
			want = 1
		}
		if calls.Load() != want || g.Turns() != uint64(want) {
			t.Fatal("dispatch count", failure, calls.Load(), g.Turns())
		}
	}
}

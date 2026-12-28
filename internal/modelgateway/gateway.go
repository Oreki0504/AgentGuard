// Package modelgateway binds one trusted task to one Responses API route.
// Only the trusted host constructs a Gateway. Model-controlled data has no
// endpoint, authorization, tool declaration or model override channel.
package modelgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const OfficialEndpoint = "https://api.openai.com/v1/responses"
const maxRequestTime = 2 * time.Minute

type Config struct {
	TaskID, SubjectID string
	Model, Endpoint   string // Full Responses URL. Empty selects OfficialEndpoint.
	SIWC, EnableShell bool
	Credential        func(context.Context) (string, error)
	// Audit must be concurrency-safe, bounded, and report any write failure.
	Audit    func(Event) error
	MaxTurns uint64
	Deadline time.Time
	// Zero selects the built-in ceiling. Positive settings can narrow it.
	MaxRequestBytes, MaxResponseBytes, MaxEventBytes, MaxArgumentBytes int
	RequestTimeout                                                     time.Duration
}

type Usage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

// Event contains host-generated identifiers, static policy fields and bounded
// codes only. In particular, never include provider call IDs or provider errors.
type Event struct {
	Time          time.Time     `json:"time"`
	Type          string        `json:"type"`
	Gateway       string        `json:"gateway"`
	PolicyVersion string        `json:"policy_version"`
	TaskID        string        `json:"task_id"`
	SubjectID     string        `json:"subject_id"`
	Model         string        `json:"model"`
	RequestID     string        `json:"request_id"`
	ToolRequestID string        `json:"tool_request_id,omitempty"`
	Decision      string        `json:"decision,omitempty"`
	Reason        string        `json:"reason,omitempty"`
	Outcome       string        `json:"outcome,omitempty"`
	Turns         uint64        `json:"turns"`
	Duration      time.Duration `json:"duration_ns,omitempty"`
	Usage         *Usage        `json:"usage,omitempty"`
}

type Gateway struct {
	config Config
	client http.Client
	mu     sync.Mutex
	closed bool
	active context.CancelFunc
	turns  uint64
	seen   map[string]bool
}

var safeID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var safeModel = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)

func validEndpoint(endpoint string, siwc bool) bool {
	if siwc {
		return endpoint == OfficialEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()
}

func New(c Config) (*Gateway, error) {
	if c.Endpoint == "" {
		c.Endpoint = OfficialEndpoint
	}
	if !safeID.MatchString(c.TaskID) || !safeID.MatchString(c.SubjectID) || !safeModel.MatchString(c.Model) ||
		!validEndpoint(c.Endpoint, c.SIWC) || c.Credential == nil || c.Audit == nil || c.MaxTurns == 0 ||
		!c.Deadline.After(time.Now()) || c.RequestTimeout < 0 || c.RequestTimeout > maxRequestTime {
		return nil, errors.New("invalid model binding")
	}
	if c.RequestTimeout == 0 {
		c.RequestTimeout = maxRequestTime
	}
	for limit, ceiling := range map[*int]int{&c.MaxRequestBytes: 4 << 20, &c.MaxResponseBytes: 8 << 20, &c.MaxEventBytes: 2 << 20, &c.MaxArgumentBytes: 128 << 10} {
		if *limit < 0 || *limit > ceiling {
			return nil, errors.New("invalid model limit")
		}
		if *limit == 0 {
			*limit = ceiling
		}
	}
	return &Gateway{config: c, client: providerClient(), seen: make(map[string]bool)}, nil
}

func providerClient() http.Client {
	// No environment proxy, automatic decompression, redirect, or retry on
	// a reused connection. This applies to the account catalog too.
	return http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (g *Gateway) MaxTurns() uint64    { return g.config.MaxTurns }
func (g *Gateway) Deadline() time.Time { return g.config.Deadline }
func (g *Gateway) ShellEnabled() bool  { return g.config.EnableShell }
func (g *Gateway) Turns() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.turns
}

func (g *Gateway) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	if g.active != nil {
		g.active()
	}
}

var errAudit = errors.New("audit_failed")

func (g *Gateway) record(e Event) error {
	e.Time, e.Turns = time.Now().UTC(), g.Turns()
	e.SubjectID, e.TaskID, e.Model = g.config.SubjectID, g.config.TaskID, g.config.Model
	e.Gateway, e.PolicyVersion = "model", "1"
	if g.config.Audit(e) != nil {
		g.Close()
		return errAudit
	}
	return nil
}

// LinkTool correlates host-generated request IDs. Provider call IDs stay in history.
func (g *Gateway) LinkTool(requestID, toolRequestID string) error {
	if !safeID.MatchString(requestID) || !safeID.MatchString(toolRequestID) {
		return errAudit
	}
	return g.record(Event{Type: "model_tool_link", RequestID: requestID, ToolRequestID: toolRequestID})
}

func (g *Gateway) reserve(ctx context.Context, cancel context.CancelFunc) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.closed:
		return errors.New("model_closed")
	case g.active != nil:
		return errors.New("model_busy")
	case g.turns >= g.config.MaxTurns:
		return errors.New("max_turns")
	case ctx.Err() != nil:
		return errors.New("model_canceled")
	default:
		g.active = cancel
		return nil
	}
}

func (g *Gateway) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active = nil
}

func (g *Gateway) dispatch(ctx context.Context) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || ctx.Err() != nil || !time.Now().Before(g.config.Deadline) {
		return false
	}
	g.turns++
	return true
}

// Generate returns only complete validated turns. The request slot stays
// reserved from preflight through the final audit write.
func (g *Gateway) Generate(ctx context.Context, p Prompt) (Turn, error) {
	cfg := g.config
	e := Event{Type: "model_decision", RequestID: "model-" + rand.Text(), Decision: "DENY"}
	deny := func(err error) (Turn, error) {
		e.Reason = err.Error()
		if g.record(e) != nil {
			return Turn{}, errAudit
		}
		return Turn{}, err
	}
	if ctx == nil {
		return deny(errors.New("invalid_context"))
	}
	ctx, cancel := context.WithDeadline(ctx, cfg.Deadline)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, cfg.RequestTimeout)
	defer stop()
	if err := g.reserve(ctx, stop); err != nil {
		return deny(err)
	}
	defer g.release()
	body, err := g.render(p)
	if err != nil {
		return deny(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return deny(errors.New("invalid_route"))
	}
	token, err := cfg.Credential(ctx)
	if err != nil || !validCredential(token) {
		return deny(errors.New("credential_unavailable"))
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Authorization", "Bearer "+token)
	if ctx.Err() != nil {
		return deny(errors.New("model_canceled"))
	}
	e.Decision = "ALLOW"
	if g.record(e) != nil {
		return Turn{}, errAudit
	}
	start := time.Now()
	var turn Turn
	if !g.dispatch(ctx) {
		err = errors.New("model_canceled")
	} else {
		turn, err = g.send(req)
		if ctx.Err() == context.DeadlineExceeded {
			err = errors.New("model_timeout")
		} else if ctx.Err() != nil {
			err = errors.New("model_canceled")
		}
	}
	e.Type, e.Duration, e.Outcome, e.Usage = "model_completed", time.Since(start), "completed", turn.Usage
	if err != nil {
		e.Outcome, e.Reason = "failed", err.Error()
	}
	if g.record(e) != nil {
		return Turn{}, errAudit
	}
	if err != nil {
		return Turn{}, err
	}
	if ctx.Err() != nil {
		return Turn{}, errors.New("model_canceled")
	}
	turn.RequestID, turn.RequestBytes = e.RequestID, len(body)
	return turn, nil
}

func validCredential(token string) bool {
	return len(token) > 0 && len(token) <= 32<<10 && strings.IndexFunc(token, func(c rune) bool { return c < 33 || c > 126 }) < 0
}

func (g *Gateway) send(req *http.Request) (Turn, error) {
	resp, err := g.client.Do(req)
	if err != nil {
		return Turn{}, errors.New("provider_unavailable")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return Turn{}, errors.New("rate_limit")
	case http.StatusUnauthorized, http.StatusForbidden:
		return Turn{}, errors.New("provider_denied")
	default:
		return Turn{}, errors.New("provider_error")
	}
	if !streamMediaType(resp.Header.Values("Content-Type"), g.config.SIWC) {
		return Turn{}, errors.New("unexpected_stream_content_type")
	}
	if enc := resp.Header.Values("Content-Encoding"); len(enc) > 1 || len(enc) == 1 && !strings.EqualFold(enc[0], "identity") {
		return Turn{}, errors.New("unexpected_stream_encoding")
	}
	if resp.ContentLength > int64(g.config.MaxResponseBytes) {
		return Turn{}, errSize
	}
	turn, err := readStream(resp.Body, g.config)
	if err != nil {
		return Turn{}, err
	}
	if turn.Call != nil {
		if g.seen[turn.Call.ID] {
			return Turn{}, errors.New("reused_call_id")
		}
		g.seen[turn.Call.ID] = true
	}
	return turn, nil
}

// A label never establishes that a body contains a Responses stream.
// Only the fixed ChatGPT route may have an absent or generic label. Its
// decoder checks every line and never promotes a JSON document to a turn.
func streamMediaType(values []string, siwc bool) bool {
	if len(values) == 0 {
		return siwc
	}
	if len(values) != 1 {
		return false
	}
	media, params, err := mime.ParseMediaType(values[0])
	if err != nil || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
		return false
	}
	switch media {
	case "text/event-stream":
		return true
	case "application/json", "application/octet-stream", "text/plain":
		return siwc
	default:
		return false
	}
}

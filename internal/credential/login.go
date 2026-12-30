package credential

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const (
	issuer                = "https://auth.openai.com"
	dynamicClient         = "dynamic_agent_client"
	resource              = "https://api.openai.com/v1"
	callbackPath          = "/auth/callback"
	authorizationEndpoint = issuer + "/api/accounts/authorize"
	tokenEndpoint         = issuer + "/api/accounts/oauth/token"
	scopes                = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
)

var (
	errAuthorization    = errors.New("ChatGPT authorization failed or missing plan permission")
	errDelegationDenied = errors.New("ChatGPT policy denied delegated access. Check the selected workspace and its external application permissions before trying again")
	errAccessDenied     = errors.New("ChatGPT authorization denied. No code was exchanged")
)

const delegationDenied = "3p_delegated_access_policy_denied"

type callback struct {
	code, client string
	err          error
}

func validField(s string) bool {
	return len(s) > 0 && len(s) <= 32<<10 && strings.IndexFunc(s, func(c rune) bool { return c < 33 || c > 126 }) < 0
}

func parseCallback(r *http.Request, host, state, client string) (callback, bool) {
	if r.Method != http.MethodGet || r.Host != host || r.URL.IsAbs() || r.URL.EscapedPath() != callbackPath {
		return callback{}, false
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || q.Get("state") != state {
		return callback{}, false
	}
	for _, values := range q {
		if len(values) != 1 {
			return callback{}, false
		}
	}
	denied := callback{err: errAuthorization}
	if q.Has("iss") && q.Get("iss") != issuer {
		return denied, true
	}
	// Authentication may also stop on the issuer's page without a callback.
	// Never echo an untrusted description, request identifier or code.
	if q.Has("error") || q.Has("error_code") {
		switch {
		case q.Get("error") == delegationDenied || q.Get("error_code") == delegationDenied:
			denied.err = errDelegationDenied
		case q.Get("error") == "access_denied":
			denied.err = errAccessDenied
		}
		return denied, true
	}
	if !validField(q.Get("code")) {
		return denied, true
	}
	issued := q.Get("client_id")
	if client != "" {
		if q.Has("client_id") && issued != client {
			return denied, true
		}
		issued = client
	}
	if !validField(issued) || issued == dynamicClient || len(issued) > 512 {
		return denied, true
	}
	return callback{client: issued, code: q.Get("code")}, true
}

func authorize(ctx context.Context, a account, openBrowser func(string) error) (url.Values, string, string, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", "", errors.New("cannot listen on loopback for sign-in")
	}
	defer listener.Close()
	host := listener.Addr().String()
	redirect := "http://" + host + callbackPath
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	params := url.Values{
		"client_id": {a.Client}, "response_type": {"code"}, "resource": {resource}, "scope": {scopes},
		"state": {state}, "nonce": {nonce}, "redirect_uri": {redirect}, "ext_agent_host_id": {a.Host},
		"code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)},
	}
	if a.Client == "" {
		params.Set("client_id", dynamicClient)
		params.Set("agent_name_hint", "AgentGuard")
	}
	// No token hints in the URL passed to the browser process.
	done := make(chan callback, 1)
	server := &http.Server{
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			result, ok := parseCallback(r, host, state, a.Client)
			if !ok {
				http.Error(w, "Invalid sign-in response.", http.StatusBadRequest)
				return
			}
			if result.err != nil {
				io.WriteString(w, "AgentGuard did not receive authorization. Return to your terminal.")
			} else {
				io.WriteString(w, "Return to AgentGuard in your terminal. You can close this tab.")
			}
			http.NewResponseController(w).Flush()
			select {
			case done <- result:
			default:
			}
		}),
	}
	defer server.Close()
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case done <- callback{err: errAuthorization}:
			default:
			}
		}
	}()
	if openBrowser == nil || openBrowser(authorizationEndpoint+"?"+params.Encode()) != nil {
		return nil, "", "", errors.New("could not open the system browser")
	}
	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, "", "", errors.Join(ctx.Err(), errors.New("No valid ChatGPT callback received. Check the browser for policy errors and verify the loopback address is reachable. Never share the callback URL"))
		}
		return nil, "", "", ctx.Err()
	case res := <-done:
		if res.err != nil {
			return nil, "", "", res.err
		}
		return url.Values{"grant_type": {"authorization_code"}, "code": {res.code}, "code_verifier": {verifier},
			"redirect_uri": {redirect}, "client_id": {res.client}, "resource": {resource}}, nonce, res.client, nil
	}
}

// Login keeps the current grant active until a fresh registration or
// reauthorization has passed identity checks. The registration is single-account.
func Login(ctx context.Context, openBrowser func(string) error) error {
	return login(ctx, authClient(), openBrowser)
}

func login(ctx context.Context, client *http.Client, openBrowser func(string) error) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	path, err := Dir()
	if err != nil {
		return err
	}
	var initial account
	if err := locked(ctx, path, func(fd int, a account) error {
		if a.Host == "" {
			a.Host = newHostID()
			if err := save(fd, a); err != nil {
				return err
			}
		}
		initial = a
		return nil
	}); err != nil {
		return err
	}
	form, nonce, issued, err := authorize(ctx, initial, openBrowser)
	if err != nil {
		return err
	}
	return locked(ctx, path, func(fd int, a account) error {
		if initial.registration() != a.registration() || initial.Session != a.Session {
			return errAuthorization
		}
		a.Client = issued
		t, err := exchange(ctx, client, form)
		if err != nil {
			return err
		}
		if err := a.accept(t, true); err != nil {
			return err
		}
		if err := a.verify(ctx, client, nonce); err != nil {
			return err
		}
		a.Session = rand.Text()
		return save(fd, a)
	})
}

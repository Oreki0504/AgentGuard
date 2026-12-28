package credential

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func reply(s string, code int) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(s)), Header: http.Header{"Content-Type": {"application/json"}}}
}

func privateStore(t *testing.T) string {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoginWithLocalIssuerKeysAndRealCallback(t *testing.T) {
	path := privateStore(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", Algorithm: "RS256"}}})
	var params url.Values
	var differentSubject bool
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case keySetURL:
			return reply(string(keys), 200), nil
		case tokenEndpoint:
			if r.Method != "POST" || r.ParseForm() != nil || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != "issued" ||
				r.Form.Get("code") != "local-code" || r.Form.Get("resource") != resource || r.Form.Get("redirect_uri") != params.Get("redirect_uri") ||
				oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != params.Get("code_challenge") {
				t.Error("incorrect exchange")
			}
			sub := "local-account"
			if differentSubject {
				sub = "another-account"
			}
			claims, _ := json.Marshal(map[string]any{"sub": sub, "iss": issuer, "aud": "issued", "nonce": params.Get("nonce"), "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()})
			sig, err := signer.Sign(claims)
			if err != nil {
				return nil, err
			}
			id, err := sig.CompactSerialize()
			if err != nil {
				return nil, err
			}
			data, _ := json.Marshal(map[string]any{"access_token": "mock-access", "refresh_token": "mock-refresh", "id_token": id, "token_type": "Bearer", "expires_in": 3600, "scope": scopes})
			return reply(string(data), 200), nil
		default:
			t.Errorf("unexpected request to %s", r.URL.Host)
			return reply("", 400), nil
		}
	})}
	var hostID string
	browser := func(link string) error {
		u, err := url.Parse(link)
		if err != nil {
			return err
		}
		params = u.Query()
		host := params.Get("ext_agent_host_id")
		if !strings.HasPrefix(link, authorizationEndpoint+"?") || !strings.HasPrefix(host, "urn:uuid:") || params.Get("state") == "" ||
			params.Get("nonce") == "" || params.Get("code_challenge_method") != "S256" || strings.Contains(link, "mock-") {
			t.Error("unsafe authorization request")
		}
		cb := url.Values{"code": {"local-code"}, "state": {params.Get("state")}, "iss": {issuer}}
		if hostID == "" {
			if params.Get("agent_name_hint") != "AgentGuard" || params.Get("client_id") != dynamicClient {
				t.Error("not a new registration")
			}
			hostID = host
			cb.Set("client_id", "issued")
		} else if params.Get("client_id") != "issued" || params.Has("agent_name_hint") || hostID != host {
			t.Error("lost registration")
		}
		response, err := authClient().Get(params.Get("redirect_uri") + "?" + cb.Encode())
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return errors.New("callback rejected")
		}
		return nil
	}
	if err := login(t.Context(), client, browser); err != nil {
		t.Fatal(err)
	}
	old, err := bind(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := old(t.Context()); err != nil || got != "mock-access" {
		t.Fatal("restart did not load grant", err)
	}
	differentSubject = true
	if err := login(t.Context(), client, browser); !errors.Is(err, errAuthorization) {
		t.Fatal("switched identity", err)
	}
	if _, err := old(t.Context()); err != nil {
		t.Error("unsuccessful login changed existing account")
	}
	differentSubject = false
	if err := login(t.Context(), client, browser); err != nil {
		t.Fatal(err)
	}
	if _, err := old(t.Context()); !errors.Is(err, errLogin) {
		t.Fatal("old task followed new login")
	}
	st, err := os.Stat(filepath.Join(path, accountFile))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("credentials not protected")
	}
}

func TestCallbackValidation(t *testing.T) {
	for _, bad := range []string{
		"?code=x&state=wrong&client_id=y", "?state=ok&state=ok&client_id=y&code=x",
		"?state=ok&code=x", "?state=ok&client_id=dynamic_agent_client&code=x",
		"?state=ok&code=x&client_id=y&iss=https%3A%2F%2Fother.invalid",
		"?state=ok&error=access_denied&code=x&client_id=y", "?state=ok&code=x&client_id=y&code=x",
	} {
		req, _ := http.NewRequest("GET", callbackPath+bad, nil)
		req.Host = "loopback"
		if c, ok := parseCallback(req, "loopback", "ok", ""); ok && c.err == nil {
			t.Error("invalid callback accepted", bad)
		}
	}
	req, _ := http.NewRequest("GET", callbackPath+"?state=ok&code=x&client_id=different", nil)
	req.Host = "loopback"
	if c, ok := parseCallback(req, "loopback", "ok", "expected"); !ok || c.err == nil {
		t.Fatal("client substitution")
	}
	if _, ok := parseCallback(req, "another", "ok", ""); ok {
		t.Fatal("invalid host")
	}
}

func TestPolicyDenialStopsBeforeCodeExchange(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("exchanged code despite an authorization denial")
		return nil, errAuthorization
	})}
	for _, tc := range []struct {
		query string
		want  error
	}{
		{"error=access_denied", errAccessDenied},
		{"error=access_denied&error_code=3p_delegated_access_policy_denied", errDelegationDenied},
		{"error=3p_delegated_access_policy_denied", errDelegationDenied},
		{"error_code=unknown", errAuthorization},
	} {
		t.Run(tc.query, func(t *testing.T) {
			err := login(t.Context(), client, func(link string) error {
				u, err := url.Parse(link)
				if err != nil {
					return err
				}
				q := u.Query()
				resp, err := authClient().Get(q.Get("redirect_uri") + "?state=" + q.Get("state") + "&" + tc.query +
					"&code=secret_marker&client_id=issued&error_description=secret_marker")
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil || !strings.Contains(string(body), "did not receive authorization") ||
					strings.Contains(string(body), "secret_marker") {
					t.Error("unsafe callback response")
				}
				return nil
			})
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "secret_marker") {
				t.Fatal("unexpected error after policy denial")
			}
			if _, err := bind(t.Context(), client); !errors.Is(err, errLogin) {
				t.Fatal("denied account could be bound")
			}
		})
	}
}

func createGrant(t *testing.T, path string) {
	t.Helper()
	err := locked(t.Context(), path, func(fd int, _ account) error {
		return save(fd, account{Host: newHostID(), Client: "issued", Subject: "local", Session: "one", Access: "expired-marker", Refresh: "rotate-marker", ID: "id-marker", Scope: scopes, Expiry: time.Now().Add(-time.Hour)})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSerializedRefreshAndLogout(t *testing.T) {
	path := privateStore(t)
	createGrant(t, path)
	var refresh, revoke atomic.Int32
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.ParseForm() != nil || r.Form.Get("client_id") != "issued" || r.Form.Has("scope") {
			t.Error("invalid token form")
		}
		switch r.URL.String() {
		case tokenEndpoint:
			refresh.Add(1)
			if r.Form.Get("refresh_token") != "rotate-marker" || r.Form.Get("resource") != resource {
				t.Error("wrong refresh grant")
			}
			return reply(`{"access_token":"new-marker","refresh_token":"rotated-marker","expires_in":3600,"token_type":"Bearer"}`, 200), nil
		case revokeEndpoint:
			revoke.Add(1)
			if r.Form.Get("token") != "rotated-marker" || r.Form.Get("token_type_hint") != "refresh_token" {
				t.Error("not revoking latest grant")
			}
			return reply("", 200), nil
		}
		return reply("", 400), nil
	})}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			source, err := bind(t.Context(), client)
			if err != nil {
				t.Error(err)
				return
			}
			token, err := source(t.Context())
			if err != nil || token != "new-marker" {
				t.Error("refresh failed", err)
			}
		})
	}
	wg.Wait()
	if refresh.Load() != 1 {
		t.Fatalf("refreshed %d times", refresh.Load())
	}
	if err := logout(t.Context(), client); err != nil || revoke.Load() != 1 {
		t.Fatal(err)
	}
	if _, err := bind(t.Context(), client); !errors.Is(err, errLogin) {
		t.Fatal("still signed in")
	}
	data, err := os.ReadFile(filepath.Join(path, accountFile))
	if err != nil || strings.Contains(string(data), "marker") || !strings.Contains(string(data), "issued") {
		t.Fatal("wrong registration retention")
	}
}

func TestInvalidRefreshAndLocalLogout(t *testing.T) {
	for _, test := range []struct {
		body   string
		code   int
		logout bool
	}{
		{`{"error":"invalid_grant","details":"marker"}`, 400, false},
		{`{"access_token":"new","refresh_token":"newer","expires_in":1000,"token_type":"Bearer","scope":"openid"}`, 200, false},
		{"marker", 400, true},
	} {
		path := privateStore(t)
		createGrant(t, path)
		client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) { return reply(test.body, test.code), nil })}
		source, err := bind(t.Context(), client)
		if err != nil {
			t.Fatal(err)
		}
		if test.logout {
			err = logout(t.Context(), client)
		} else {
			_, err = source(t.Context())
		}
		if err == nil || strings.Contains(err.Error(), "marker") {
			t.Fatal("invalid grant accepted or diagnostics leaked", err)
		}
		if _, err = source(t.Context()); !errors.Is(err, errLogin) {
			t.Fatal("stale local access")
		}
	}
}

func TestPrivateStoreAndLock(t *testing.T) {
	path := privateStore(t)
	createGrant(t, path)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := locked(t.Context(), path, func(fd int, _ account) error { return locked(ctx, path, func(int, account) error { return nil }) }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("missed lock timeout", err)
	}
	p := filepath.Join(path, accountFile)
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Bind(t.Context()); !errors.Is(err, errStore) {
		t.Fatal("accepted readable credentials")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p, p+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := Bind(t.Context()); !errors.Is(err, errStore) {
		t.Fatal("accepted hardlinked credentials")
	}
	other := t.TempDir()
	if err := os.Symlink(path, filepath.Join(other, "alias")); err != nil {
		t.Fatal(err)
	}
	if fd, err := openStore(filepath.Join(other, "alias")); err == nil {
		t.Fatal(fmt.Sprint("accepted link ", fd))
	}
}

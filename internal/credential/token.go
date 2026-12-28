package credential

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Pinned production endpoints from the issuer's OpenID discovery document.
// Neither model endpoint configuration nor a callback can redirect these.
const (
	keySetURL      = issuer + "/.well-known/jwks.json"
	revokeEndpoint = issuer + "/api/accounts/oauth/revoke"
)

func authClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       15 * time.Second,
	}
}

func post(ctx context.Context, c *http.Client, endpoint string, v url.Values) (int, []byte) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(v.Encode()))
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil || len(data) >= 128<<10 {
		return 0, nil
	}
	return resp.StatusCode, data
}

type tokens struct {
	ID      string  `json:"id_token"`
	Access  string  `json:"access_token"`
	Refresh string  `json:"refresh_token"`
	Type    string  `json:"token_type"`
	Scope   *string `json:"scope"`
	Expires int64   `json:"expires_in"`
	Error   string  `json:"error"`
}

var errGrant = errors.New("ChatGPT authorization expired, sign in again")

func exchange(ctx context.Context, c *http.Client, v url.Values) (tokens, error) {
	status, data := post(ctx, c, tokenEndpoint, v)
	var t tokens
	if json.Unmarshal(data, &t) != nil {
		return tokens{}, errAuthorization
	}
	if t.Error == "invalid_grant" {
		return tokens{}, errGrant
	}
	if status != http.StatusOK || t.Error != "" || !strings.EqualFold(t.Type, "Bearer") || !validField(t.Access) || t.Expires <= 0 || t.Expires > 365*24*60*60 {
		return tokens{}, errAuthorization
	}
	return t, nil
}

func permitted(scope string) bool {
	fields := strings.Fields(scope)
	return slices.Contains(fields, "resource.invoke") && slices.Contains(fields, "chatgpt.tokens.use.direct")
}

func validate(ctx context.Context, c *http.Client, a account, t tokens, nonce string) (account, error) {
	login := nonce != ""
	if login && (t.Scope == nil || t.ID == "" || t.Refresh == "") {
		return account{}, errAuthorization
	}
	if t.Scope != nil {
		a.Scope = *t.Scope
	}
	if !permitted(a.Scope) {
		return account{}, errAuthorization
	}
	if t.ID != "" {
		if !validField(t.ID) {
			return account{}, errAuthorization
		}
		keys := oidc.NewRemoteKeySet(oidc.ClientContext(ctx, c), keySetURL)
		v := oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: a.Client})
		id, err := v.Verify(ctx, t.ID)
		if err != nil || id.Subject == "" || (login && id.Nonce != nonce) || (a.Subject != "" && a.Subject != id.Subject) {
			return account{}, errAuthorization
		}
		a.Subject, a.ID = id.Subject, t.ID
	}
	if t.Refresh != "" {
		a.Refresh = t.Refresh
	}
	if a.Subject == "" || !validField(a.Refresh) {
		return account{}, errAuthorization
	}
	a.Access = t.Access
	a.Expiry = time.Now().UTC().Add(time.Duration(t.Expires) * time.Second)
	return a, nil
}

// Bind snapshots identity and login generation, never the access token itself.
// Read the latest rotating grant under the directory lock at every dispatch.
func Bind(ctx context.Context) (func(context.Context) (string, error), error) {
	return bind(ctx, authClient())
}

func bind(ctx context.Context, c *http.Client) (func(context.Context) (string, error), error) {
	path, err := Dir()
	if err != nil {
		return nil, err
	}
	var identity account
	var session string
	err = locked(ctx, path, func(fd int, a account) error {
		if a.Session == "" || a.Client == "" || !validField(a.Access) || !validField(a.Refresh) || !permitted(a.Scope) {
			return errLogin
		}
		identity, session = a.registration(), a.Session
		return nil
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (string, error) {
		var token string
		err := locked(ctx, path, func(fd int, a account) error {
			if a.registration() != identity || a.Session != session || !permitted(a.Scope) {
				return errLogin
			}
			if time.Until(a.Expiry) < time.Minute {
				t, err := exchange(ctx, c, url.Values{"grant_type": {"refresh_token"}, "client_id": {a.Client}, "resource": {resource}, "refresh_token": {a.Refresh}})
				if err != nil {
					if errors.Is(err, errGrant) {
						return errors.Join(err, save(fd, a.registration()))
					}
					return err
				}
				next, err := validate(ctx, c, a, t, "")
				if err != nil {
					return errors.Join(err, save(fd, a.registration()))
				}
				if err := save(fd, next); err != nil {
					return err
				}
				a = next
			}
			token = a.Access
			return nil
		})
		return token, err
	}, nil
}

var errRemote = errors.New("signed out locally, remote revocation unconfirmed. Disconnect AgentGuard in ChatGPT settings")

func Logout(ctx context.Context) error {
	return logout(ctx, authClient())
}

func logout(ctx context.Context, c *http.Client) error {
	path, err := Dir()
	if err != nil {
		return err
	}
	return locked(ctx, path, func(fd int, a account) error {
		if a.Host == "" {
			return nil
		}
		var remote error
		if a.Refresh != "" {
			form := url.Values{"client_id": {a.Client}, "token": {a.Refresh}, "token_type_hint": {"refresh_token"}}
			status, _ := post(ctx, c, revokeEndpoint, form)
			if status == 0 || status >= 500 {
				select {
				case <-ctx.Done():
				case <-time.After(300 * time.Millisecond):
					status, _ = post(ctx, c, revokeEndpoint, form)
				}
			}
			if status != http.StatusOK {
				remote = errRemote
			}
		}
		if err := save(fd, a.registration()); err != nil {
			return err
		}
		return remote
	})
}

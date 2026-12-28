package modelgateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestChatGPTModels(t *testing.T) {
	const listed = `{"models":[{"slug":"first","display_name":"First","visibility":"list","extra":"ignored"},
		{"slug":"hidden","display_name":"Unavailable","visibility":"hide"},
		{"slug":"second","display_name":"Second","visibility":"list"}]}`
	c := providerClient()
	var calls int
	var status int
	var payload string
	c.Transport = responsesTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != chatGPTCatalog || r.Method != http.MethodGet || r.Body != nil ||
			r.Header.Get("Authorization") != "Bearer "+tokenMarker {
			t.Fatal("unexpected catalog route or credential")
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"},
			"Location": {"https://invalid.example/"}}, Body: io.NopCloser(strings.NewReader(payload))}, nil
	})
	source := config("").Credential
	status, payload = http.StatusOK, listed
	got, err := chatGPTModels(t.Context(), &c, source)
	if err != nil || !slices.Equal(got, []Model{{"first", "First"}, {"second", "Second"}}) || calls != 1 {
		t.Fatal("wrong model catalog", err)
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusUnauthorized, tokenMarker},
		{http.StatusTemporaryRedirect, listed},
		{http.StatusOK, `{"data":[]}`},
		{http.StatusOK, strings.Replace(listed, "First", `First\u001b`, 1)},
		{http.StatusOK, strings.Replace(listed, "first", "bad slug", 1)},
		{http.StatusOK, listed + strings.Repeat(" ", 4<<20)},
	} {
		status, payload = tc.status, tc.body
		prev := calls
		if got, err := chatGPTModels(t.Context(), &c, source); got != nil || err == nil ||
			strings.Contains(err.Error(), tokenMarker) || calls != prev+1 {
			t.Fatal("unsafe catalog response")
		}
	}
	prev := calls
	_, err = chatGPTModels(t.Context(), &c, func(context.Context) (string, error) { return "", errors.New(tokenMarker) })
	if err == nil || strings.Contains(err.Error(), tokenMarker) || calls != prev {
		t.Fatal("request with missing credentials")
	}
}

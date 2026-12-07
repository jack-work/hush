package oauth

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type redirectingEndpoint struct {
	mu    sync.Mutex
	hosts []string
}

func (e *redirectingEndpoint) Do(r *http.Request) (*http.Response, error) {
	e.mu.Lock()
	e.hosts = append(e.hosts, r.URL.Host)
	e.mu.Unlock()
	io.Copy(io.Discard, r.Body)
	return &http.Response{
		StatusCode: http.StatusTemporaryRedirect,
		Header:     http.Header{"Location": {"https://elsewhere.invalid/token"}},
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    r,
	}, nil
}

type oversizedEndpoint struct{}

func (oversizedEndpoint) Do(r *http.Request) (*http.Response, error) {
	io.Copy(io.Discard, r.Body)
	body := `{"access_token":"access-fixture","refresh_token":"refresh-fixture","expires_in":3600,"pad":"` + strings.Repeat("x", maxTokenAnswer) + `"}`
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func secretPostingConfigs() map[string]Config {
	return map[string]Config{
		"entra":              entraConfig(),
		"client_credentials": {Name: "cc", Grant: GrantClientCredentials, TokenURL: "https://token.invalid/oauth/token", ClientID: "client-fixture"},
	}
}

func TestSecretPostingGrantsNeverFollowARedirect(t *testing.T) {
	for name, cfg := range secretPostingConfigs() {
		m := newGrantManager(t)
		endpoint := &redirectingEndpoint{}
		m.httpClient = clientOver(endpoint)
		_, err := m.mint(&configState{cfg: cfg}, "durable-fixture")
		if err == nil {
			t.Errorf("%s: a 307 was taken for an answer", name)
		}
		if len(endpoint.hosts) != 1 {
			t.Errorf("%s: the durable secret was posted to %v", name, endpoint.hosts)
		}
	}
}

func TestSecretPostingGrantsRefuseAnOversizedAnswer(t *testing.T) {
	for name, cfg := range secretPostingConfigs() {
		m := newGrantManager(t)
		m.httpClient = clientOver(oversizedEndpoint{})
		tok, err := m.mint(&configState{cfg: cfg}, "durable-fixture")
		if err == nil || !errors.Is(err, ErrRefreshTransient) {
			t.Errorf("%s: an answer over %d bytes was accepted: %q %v", name, maxTokenAnswer, tok.AccessToken, err)
		}
	}
}

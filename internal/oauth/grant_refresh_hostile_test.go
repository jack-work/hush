package oauth

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func registeredGenericManager(t *testing.T, cfg Config) *Manager {
	t.Helper()
	m := newTestManager(t, t.TempDir(), newTestKey(t))
	m.logger = log.New(io.Discard, "", 0)
	if err := m.Register(cfg, Tokens{AccessToken: "A1-fixture", RefreshToken: "R1-fixture", ExpiresIn: 3600}); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestTheGenericRefreshRefusesAHostileAnswerAndKeepsTheOldPair(t *testing.T) {
	for name, body := range map[string]string{
		"header injection":     `{"access_token":"A2\r\nX-Injected: 1","refresh_token":"R2-fixture","expires_in":3600}`,
		"already expired":      `{"access_token":"A2-fixture","refresh_token":"R2-fixture","expires_in":-60}`,
		"overflowing lifetime": `{"access_token":"A2-fixture","refresh_token":"R2-fixture","expires_in":18446744074}`,
		"not a bearer token":   `{"access_token":"A2-fixture","refresh_token":"R2-fixture","token_type":"mac","expires_in":3600}`,
		"oversize":             `{"access_token":"A2-fixture","refresh_token":"R2-fixture","expires_in":3600,"pad":"` + strings.Repeat("x", maxTokenAnswer) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			m := registeredGenericManager(t, testCfg)
			m.httpClient = fakeDoer{status: 200, body: body}.client()
			if _, err := m.Refresh(testCfg.Name); err == nil {
				t.Fatal("a hostile answer was published")
			}
			if got := m.lookup(testCfg.Name).tokens.Load(); got.access != "A1-fixture" || got.refresh != "R1-fixture" {
				t.Fatalf("the old pair was replaced by %q", got.access)
			}
		})
	}
}

func TestTheGenericRefreshNeverFollowsTheEndpointElsewhere(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		io.Copy(io.Discard, r.Body)
		json.NewEncoder(w).Encode(map[string]any{"access_token": "A2-elsewhere", "refresh_token": "R2-elsewhere", "expires_in": 3600})
	}))
	defer other.Close()
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/token", http.StatusTemporaryRedirect)
	}))
	defer issuer.Close()
	cfg := testCfg
	cfg.TokenURL = issuer.URL + "/token"
	m := registeredGenericManager(t, cfg)
	m.httpClient = issuer.Client()
	if _, err := m.Refresh(cfg.Name); err == nil {
		t.Fatal("a redirected refresh succeeded")
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("the refresh token was posted to another host %d times", n)
	}
	if got := m.lookup(cfg.Name).tokens.Load(); got.access != "A1-fixture" {
		t.Fatalf("the old pair was replaced by %q", got.access)
	}
}

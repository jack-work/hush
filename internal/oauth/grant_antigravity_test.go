package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func antigravityConfig() Config {
	return Config{Name: "gemini", Grant: GrantAntigravity, TokenURL: AntigravityTokenURL, AuthorizeURL: AntigravityAuthorizeURL, ClientID: AntigravityClientID, RedirectURI: AntigravityRedirectURI, Scopes: AntigravityScopes}
}

func antigravitySeed() Tokens {
	return Tokens{AccessToken: "ya29.access-seed", RefreshToken: "1//refresh-seed", ExpiresIn: 3599}
}

type antigravityRouting struct {
	target *url.URL
	next   http.RoundTripper
	t      *testing.T
}

func (r antigravityRouting) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != AntigravityTokenURL {
		r.t.Errorf("token request left the pinned URL: %s", req.URL)
	}
	clone := req.Clone(req.Context())
	u := *req.URL
	u.Scheme, u.Host = r.target.Scheme, r.target.Host
	clone.URL = &u
	return r.next.RoundTrip(clone)
}

func antigravityEndpoint(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	target, _ := url.Parse(server.URL)
	client := server.Client()
	client.Transport = antigravityRouting{target, client.Transport, t}
	return client
}

func TestAntigravityGrantRefusesAnythingButThePinnedSignIn(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"token url":     func(c *Config) { c.TokenURL = "https://attacker.invalid/token" },
		"authorize url": func(c *Config) { c.AuthorizeURL = "https://attacker.invalid/authorize" },
		"client":        func(c *Config) { c.ClientID = "681255809395-other.apps.googleusercontent.com" },
		"redirect":      func(c *Config) { c.RedirectURI = "http://127.0.0.1:8085/oauth2callback" },
		"scopes":        func(c *Config) { c.Scopes = "https://www.googleapis.com/auth/cloud-platform" },
		"more scopes":   func(c *Config) { c.Scopes = AntigravityScopes + " https://mail.google.com/" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := antigravityConfig()
			change(&cfg)
			if grants[GrantAntigravity].Validate(cfg, antigravitySeed()) == nil {
				t.Fatal("unpinned registration accepted")
			}
			doer := &unreachableDoer{}
			if _, err := grants[GrantAntigravity].Mint(context.Background(), doer, cfg, "1//refresh-seed"); err == nil || doer.calls != 0 {
				t.Fatalf("unpinned mint reached the network: calls %d err %v", doer.calls, err)
			}
		})
	}
	for name, tok := range map[string]Tokens{
		"no access":     {RefreshToken: "r", ExpiresIn: 60},
		"no refresh":    {AccessToken: "a", ExpiresIn: 60},
		"no lifetime":   {AccessToken: "a", RefreshToken: "r"},
		"header split":  {AccessToken: "a\r\nX: y", RefreshToken: "r", ExpiresIn: 60},
		"huge lifetime": {AccessToken: "a", RefreshToken: "r", ExpiresIn: 1 << 30},
	} {
		if grants[GrantAntigravity].Validate(antigravityConfig(), tok) == nil {
			t.Fatalf("%s: unsafe token pair accepted", name)
		}
	}
	if grants[GrantAntigravity].Validate(antigravityConfig(), antigravitySeed()) != nil {
		t.Fatal("pinned registration refused")
	}
}

func TestAntigravityRefreshIsAPublicClientFormAndRunsOncePerBurst(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	cfg := antigravityConfig()
	if err := m.Register(cfg, antigravitySeed()); err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	client := antigravityEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		n := posts.Add(1)
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("content type %q", r.Header.Get("Content-Type"))
		}
		r.ParseForm()
		if len(r.Form) != 3 || r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("client_id") != AntigravityClientID || r.Form.Get("refresh_token") != "1//refresh-seed" {
			t.Errorf("refresh request is not the public client form: %v", r.Form)
		}
		if n == 1 {
			close(entered)
			<-release
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("ya29.access-%d", n), "expires_in": 3599, "scope": AntigravityScopes, "token_type": "Bearer"})
	})
	m.SetHTTPClient(client)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := m.Refresh(cfg.Name); err != nil {
				t.Error(err)
			}
		})
	}
	<-entered
	close(release)
	wg.Wait()
	if posts.Load() != 1 {
		t.Fatalf("refresh raced %d times", posts.Load())
	}
	m.Stop()
	next := newTestManager(t, dir, key)
	next.SetHTTPClient(client)
	if err := next.Adopt(cfg.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := next.Refresh(cfg.Name); err != nil {
		t.Fatal(err)
	}
	lease, err := next.Lease(cfg.Name)
	if err != nil || posts.Load() != 2 || lease.AccessToken != "ya29.access-2" {
		t.Fatalf("the restarted owner did not keep the refresh token Google never rotated: posts %d err %v", posts.Load(), err)
	}
}

func TestAntigravityRefreshTakesARotatedRefreshToken(t *testing.T) {
	tok, err := grants[GrantAntigravity].Mint(context.Background(), fakeDoer{status: 200, body: `{"access_token":"ya29.new","refresh_token":"1//rotated","expires_in":3599}`}.client(), antigravityConfig(), "1//refresh-seed")
	if err != nil || tok.RefreshToken != "1//rotated" || tok.AccessToken != "ya29.new" || tok.ExpiresIn != 3599 {
		t.Fatalf("got %+v %v", tok, err)
	}
	tok, err = grants[GrantAntigravity].Mint(context.Background(), fakeDoer{status: 200, body: `{"access_token":"ya29.new","expires_in":3599}`}.client(), antigravityConfig(), "1//refresh-seed")
	if err != nil || tok.RefreshToken != "1//refresh-seed" {
		t.Fatalf("omitted refresh token not kept: %+v %v", tok, err)
	}
}

func TestAntigravityCodeExchangeIsTheFormGoogleDocumentsAndNeedsARefreshToken(t *testing.T) {
	var form url.Values
	client := antigravityEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		form = r.Form
		if form.Get("code") == "no-refresh" {
			fmt.Fprint(w, `{"access_token":"ya29.only","expires_in":3599}`)
			return
		}
		fmt.Fprint(w, `{"access_token":"ya29.first","refresh_token":"1//first","expires_in":3599,"id_token":"ID_TOKEN_CANARY"}`)
	})
	tok, err := pinned(GrantAntigravity).Endpoint(0, "").ExchangeCode(context.Background(), client, "the-code", "", "the-verifier")
	if err != nil || tok.AccessToken != "ya29.first" || tok.RefreshToken != "1//first" {
		t.Fatalf("got %+v %v", tok, err)
	}
	want := url.Values{"grant_type": {"authorization_code"}, "client_id": {AntigravityClientID}, "code": {"the-code"}, "code_verifier": {"the-verifier"}, "redirect_uri": {AntigravityRedirectURI}}
	if form.Encode() != want.Encode() {
		t.Fatalf("exchange form %v", form)
	}
	if _, err := pinned(GrantAntigravity).Endpoint(0, "").ExchangeCode(context.Background(), client, "no-refresh", "", "v"); err == nil || !errors.Is(err, ErrRefreshPermanent) {
		t.Fatalf("an exchange without a refresh token was accepted: %v", err)
	}
}

func TestAntigravityTokenFailuresAreClassifiedAndNeverEchoSecrets(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body      string
		permanent bool
		secret    bool
	}{
		{400, `{"error":"invalid_grant","error_description":"Token has been expired or revoked. TOKEN_CANARY 1//refresh-seed"}`, true, false},
		{400, `{"error":"invalid_request","error_description":"client_secret is missing."}`, true, true},
		{401, `{"error":"invalid_client","error_description":"client_secret is missing. TOKEN_CANARY"}`, true, true},
		{401, `{"error":"invalid_client","error_description":"The OAuth client was not found."}`, true, false},
		{401, `<html>TOKEN_CANARY</html>`, false, false},
		{400, `{"error":"TOKEN_CANARY_LOOKING_CODE","error_description":"x"}`, true, false},
		{429, `{"error":"rate_limit_exceeded","error_description":"TOKEN_CANARY"}`, false, false},
		{503, `TOKEN_CANARY`, false, false},
		{400, `{"error":"temporarily_unavailable","error_description":"TOKEN_CANARY"}`, false, false},
		{400, `{"error":"slow_down"}`, false, false},
		{200, `{"access_token":"","refresh_token":"TOKEN_CANARY"}`, true, false},
		{200, `TOKEN_CANARY`, false, false},
		{200, `{"access_token":"TOKEN_CANARY","expires_in":0}`, false, false},
	} {
		_, err := grants[GrantAntigravity].Mint(context.Background(), fakeDoer{status: tc.status, body: tc.body}.client(), antigravityConfig(), "1//refresh-seed")
		if err == nil || strings.Contains(err.Error(), "TOKEN_CANARY") || strings.Contains(err.Error(), "refresh-seed") {
			t.Fatalf("%d: unsafe or missing error %v", tc.status, err)
		}
		if got := errors.Is(err, ErrRefreshPermanent); got != tc.permanent {
			t.Fatalf("%d %q: permanent=%v want %v", tc.status, tc.body, got, tc.permanent)
		}
		if got := errors.Is(err, ErrClientSecretRequired); got != tc.secret {
			t.Fatalf("%d %q: secret required=%v want %v", tc.status, tc.body, got, tc.secret)
		}
	}
}

func TestAntigravityTokenRedirectDoesNotSpendRefreshAgain(t *testing.T) {
	var followed atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1) }))
	defer foreign.Close()
	client := antigravityEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", foreign.URL+"/TOKEN_CANARY")
		w.WriteHeader(307)
	})
	_, err := grants[GrantAntigravity].Mint(context.Background(), client, antigravityConfig(), "REFRESH_CANARY")
	if err == nil || followed.Load() != 0 || strings.Contains(err.Error(), "TOKEN_CANARY") || strings.Contains(err.Error(), "REFRESH_CANARY") {
		t.Fatalf("redirect not contained: followed %d err %v", followed.Load(), err)
	}
}

func TestAntigravityRefusedRefreshLatchesTheCredCommandAndLeaksNothing(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	var logs strings.Builder
	m.logger.SetOutput(&logs)
	cfg := antigravityConfig()
	if err := m.Register(cfg, antigravitySeed()); err != nil {
		t.Fatal(err)
	}
	m.SetHTTPClient(antigravityEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":"invalid_grant","error_description":"1//refresh-seed ya29.access-seed"}`)
	}))
	_, err := m.Refresh(cfg.Name)
	if err == nil || !strings.Contains(err.Error(), "hush cred login gemini") {
		t.Fatalf("relogin command not named: %v", err)
	}
	lease, _ := m.Lease(cfg.Name)
	if !lease.SignInNeeded {
		t.Fatal("refused refresh did not latch sign-in")
	}
	for _, secret := range []string{"refresh-seed", "access-seed"} {
		if strings.Contains(logs.String(), secret) || strings.Contains(err.Error(), secret) {
			t.Fatalf("%s leaked into log or error", secret)
		}
	}
	raw, _ := os.ReadFile(m.filePath(cfg.Name))
	if strings.Contains(string(raw), "refresh-seed") || strings.Contains(string(raw), "access-seed") {
		t.Fatal("token on disk in the clear")
	}
}

func TestTokenRequestsRefuseADoerWhoseRedirectsTheyCannotRefuse(t *testing.T) {
	for name, mint := range map[string]func(httpDoer) (Tokens, error){
		"generic refresh": func(d httpDoer) (Tokens, error) {
			return refreshTokenGrant{}.Mint(context.Background(), d, testCfg, "refresh-seed")
		},
		"generic code exchange": func(d httpDoer) (Tokens, error) {
			return GenericEndpoint(testCfg.TokenURL, testCfg.ClientID, "https://token.invalid/cb").ExchangeCode(context.Background(), d, "code-seed", "state-seed", "verifier-seed")
		},
		"antigravity": func(d httpDoer) (Tokens, error) {
			return grants[GrantAntigravity].Mint(context.Background(), d, antigravityConfig(), "1//refresh-seed")
		},
		"anthropic": func(d httpDoer) (Tokens, error) {
			return grants[GrantAnthropic].Mint(context.Background(), d, anthropicConfig(), "refresh-seed")
		},
		"chatgpt": func(d httpDoer) (Tokens, error) {
			return grants[GrantChatGPT].Mint(context.Background(), d, chatGPTConfig(), "refresh-seed")
		},
	} {
		doer := &unreachableDoer{}
		if _, err := mint(doer); err == nil || !errors.Is(err, ErrRefreshTransient) || doer.calls != 0 {
			t.Fatalf("%s: a doer that may follow redirects was used: calls %d err %v", name, doer.calls, err)
		}
	}
}

func TestAntigravityTransientRefusalsSayWhoAnswered(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{429, `{"error":"rate_limit_exceeded"}`, "Google token service busy (HTTP 429)"},
		{503, `busy`, "Google token service busy (HTTP 503)"},
		{400, `{"error":"slow_down"}`, "Google token service busy (HTTP 400)"},
		{401, `<html>TOKEN_CANARY</html>`, "not answered by Google's authorization server (HTTP 401)"},
		{307, ``, "not answered by Google's authorization server (HTTP 307)"},
	} {
		_, err := grants[GrantAntigravity].Mint(context.Background(), fakeDoer{status: tc.status, body: tc.body}.client(), antigravityConfig(), "1//refresh-seed")
		if err == nil || !errors.Is(err, ErrRefreshTransient) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%d: err %v, want transient %q", tc.status, err, tc.want)
		}
	}
}

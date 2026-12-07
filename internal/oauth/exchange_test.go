package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	hostileCode     = "code-5e0d1c2b3a49f8e7d6c5"
	hostileVerifier = "verifier-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f"
	hostileState    = "state-1f2e3d4c5b6a7980"
	hostileAccount  = "account_fixture_7"
)

func fixtureJWT(account string, exp time.Time) string {
	raw, _ := json.Marshal(map[string]any{"iss": "https://issuer.invalid", "exp": exp.Unix(), "https://api.openai.com/auth": map[string]string{"chatgpt_account_id": account}})
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(raw) + ".c2lnbmF0dXJl"
}

type hostileEndpoint struct {
	name     string
	endpoint TokenEndpoint
	answer   func() map[string]any
}

func hostileEndpoints() []hostileEndpoint {
	plain := func() map[string]any {
		return map[string]any{"access_token": "at-fixture-7f3a9c", "refresh_token": "rt-fixture-2b8e41", "token_type": "Bearer", "expires_in": 3600}
	}
	return []hostileEndpoint{
		{"generic", GenericEndpoint("https://issuer.invalid/token", "client-fixture", "https://issuer.invalid/cb"), plain},
		{"anthropic", pinned(GrantAnthropic).Endpoint(0, ""), plain},
		{"antigravity", pinned(GrantAntigravity).Endpoint(0, ""), plain},
		{"chatgpt", pinned(GrantChatGPT).Endpoint(0, ""), func() map[string]any {
			return map[string]any{"access_token": fixtureJWT(hostileAccount, time.Now().Add(time.Hour)), "id_token": fixtureJWT(hostileAccount, time.Now().Add(time.Hour)), "refresh_token": "rt-fixture-2b8e41", "token_type": "Bearer", "expires_in": 3600}
		}},
	}
}

func answerWith(answer map[string]any) *http.Client {
	raw, _ := json.Marshal(answer)
	return fakeDoer{status: 200, body: string(raw)}.client()
}

func TestEveryEndpointAcceptsAnHonestAnswer(t *testing.T) {
	for _, e := range hostileEndpoints() {
		tok, err := e.endpoint.ExchangeCode(context.Background(), answerWith(e.answer()), hostileCode, hostileState, hostileVerifier)
		if err != nil || tok.AccessToken == "" || tok.RefreshToken != "rt-fixture-2b8e41" || tok.ExpiresIn <= 0 || tok.ExpiresIn > 3600 {
			t.Fatalf("%s: honest answer gave %+v %v", e.name, tok, err)
		}
	}
}

func TestAHostileIssuerCannotLandABadAnswer(t *testing.T) {
	expired := fixtureJWT(hostileAccount, time.Now().Add(-time.Minute))
	for _, tc := range []struct {
		name   string
		only   string
		mutate func(map[string]any)
	}{
		{"mac token type", "", func(a map[string]any) { a["token_type"] = "mac" }},
		{"DPoP token type", "", func(a map[string]any) { a["token_type"] = "DPoP" }},
		{"no access token", "", func(a map[string]any) { delete(a, "access_token") }},
		{"empty access token", "", func(a map[string]any) { a["access_token"] = "" }},
		{"no refresh token", "", func(a map[string]any) { delete(a, "refresh_token") }},
		{"no expiry", "anthropic", func(a map[string]any) { delete(a, "expires_in") }},
		{"no expiry", "antigravity", func(a map[string]any) { delete(a, "expires_in") }},
		{"already expired", "", func(a map[string]any) { a["expires_in"] = -60 }},
		{"zero lifetime", "", func(a map[string]any) { a["expires_in"] = 0 }},
		{"lifetime that overflows", "", func(a map[string]any) { a["expires_in"] = 18446744074 }},
		{"lifetime past the provider's", "generic", func(a map[string]any) { a["expires_in"] = 400 * 24 * 3600 }},
		{"lifetime past the provider's", "anthropic", func(a map[string]any) { a["expires_in"] = 400 * 24 * 3600 }},
		{"lifetime past the provider's", "antigravity", func(a map[string]any) { a["expires_in"] = 2 * 24 * 3600 }},
		{"claims past the provider's lifetime", "chatgpt", func(a map[string]any) {
			a["access_token"] = fixtureJWT(hostileAccount, time.Now().Add(400*24*time.Hour))
			delete(a, "expires_in")
		}},
		{"expiry as a string", "", func(a map[string]any) { a["expires_in"] = "3600" }},
		{"header injection in the access token", "", func(a map[string]any) { a["access_token"] = "at-fixture\r\nX-Injected: 1" }},
		{"space in the refresh token", "", func(a map[string]any) { a["refresh_token"] = "rt fixture" }},
		{"oversize access token", "", func(a map[string]any) { a["access_token"] = strings.Repeat("a", 16385) }},
		{"non-ASCII refresh token", "", func(a map[string]any) { a["refresh_token"] = "rt-fixtüre" }},
		{"expired access token claims", "chatgpt", func(a map[string]any) { a["access_token"] = expired }},
		{"opaque access token", "chatgpt", func(a map[string]any) { a["access_token"] = "at-fixture-opaque" }},
		{"id token for another account", "chatgpt", func(a map[string]any) {
			a["id_token"] = fixtureJWT("account_fixture_other", time.Now().Add(time.Hour))
		}},
	} {
		for _, e := range hostileEndpoints() {
			if tc.only != "" && tc.only != e.name {
				continue
			}
			answer := e.answer()
			tc.mutate(answer)
			tok, err := e.endpoint.ExchangeCode(context.Background(), answerWith(answer), hostileCode, hostileState, hostileVerifier)
			if err == nil {
				t.Errorf("%s: %s was accepted as %+v", e.name, tc.name, tok)
				continue
			}
			if !errors.Is(err, ErrRefreshPermanent) && !errors.Is(err, ErrRefreshTransient) {
				t.Errorf("%s: %s gave an unclassified error %v", e.name, tc.name, err)
			}
		}
	}
}

func TestAHostileIssuerCannotSendAnOversizeOrMalformedBody(t *testing.T) {
	for _, body := range []string{
		`{"access_token":"at-fixture-7f3a9c","refresh_token":"rt-fixture-2b8e41","expires_in":3600,"pad":"` + strings.Repeat("x", maxTokenAnswer) + `"}`,
		`<html>at-fixture-7f3a9c</html>`,
		`["at-fixture-7f3a9c"]`,
		``,
	} {
		for _, e := range hostileEndpoints() {
			if _, err := e.endpoint.ExchangeCode(context.Background(), fakeDoer{status: 200, body: body}.client(), hostileCode, hostileState, hostileVerifier); err == nil || !errors.Is(err, ErrRefreshTransient) {
				t.Errorf("%s: body of %d bytes gave %v", e.name, len(body), err)
			}
		}
	}
}

func TestARefusingIssuerNeverHearsItsSecretsEchoed(t *testing.T) {
	body := `{"error":"invalid_grant","error_description":"rejected ` + hostileCode + ` ` + hostileVerifier + ` ` + hostileState + `"}`
	for _, e := range hostileEndpoints() {
		_, err := e.endpoint.ExchangeCode(context.Background(), fakeDoer{status: 400, body: body}.client(), hostileCode, hostileState, hostileVerifier)
		if err == nil || !errors.Is(err, ErrRefreshPermanent) {
			t.Fatalf("%s: refusal gave %v", e.name, err)
		}
		for _, secret := range []string{hostileCode, hostileVerifier, hostileState} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error echoes %q: %v", e.name, secret, err)
			}
		}
	}
	_, err := GenericEndpoint("https://issuer.invalid/token", "client-fixture", "https://issuer.invalid/cb").ExchangeCode(context.Background(), fakeDoer{status: 400, body: body}.client(), hostileCode, hostileState, hostileVerifier)
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("the generic endpoint lost the RFC 6749 code: %v", err)
	}
}

type pinnedToIssuer struct{ issuer *url.URL }

func (p pinnedToIssuer) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if req.URL.Host != "127.0.0.1" && !strings.HasPrefix(req.URL.Host, "127.0.0.1:") {
		u := *req.URL
		u.Scheme, u.Host = p.issuer.Scheme, p.issuer.Host
		clone.URL = &u
	}
	return http.DefaultTransport.RoundTrip(clone)
}

func TestAnAnswerFromAnotherIssuerIsNeverFetched(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		io.Copy(io.Discard, r.Body)
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at-fixture-elsewhere", "refresh_token": "rt-fixture-elsewhere", "expires_in": 3600})
	}))
	defer other.Close()
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/token", http.StatusTemporaryRedirect)
	}))
	defer issuer.Close()
	target, _ := url.Parse(issuer.URL)
	client := &http.Client{Transport: pinnedToIssuer{issuer: target}}
	for _, e := range hostileEndpoints() {
		if e.name == "generic" {
			e.endpoint = GenericEndpoint(issuer.URL+"/token", "client-fixture", "https://issuer.invalid/cb")
		}
		if _, err := e.endpoint.ExchangeCode(context.Background(), client, hostileCode, hostileState, hostileVerifier); err == nil {
			t.Errorf("%s: an answer from another issuer was accepted", e.name)
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("the code went to another issuer %d times", n)
	}
}

func TestAForeignStateFromTheIssuerNeverReachesTheTokenEndpoint(t *testing.T) {
	var posts atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/authorize" {
			http.Redirect(w, r, "https://issuer.invalid/cb?code="+hostileCode+"&state=state-chosen-by-the-issuer", http.StatusFound)
			return
		}
		posts.Add(1)
	}))
	defer issuer.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(issuer.URL + "/authorize?state=" + hostileState)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	pasted := callback.Query().Get("code") + "#" + callback.Query().Get("state")
	if _, err := PastedCode(pasted, hostileState); !errors.Is(err, ErrPastedForeignState) {
		t.Fatalf("the issuer's state gave %v", err)
	}
	if posts.Load() != 0 {
		t.Fatal("the token endpoint was reached")
	}
}

func TestEachEndpointSpeaksItsProvidersCodeRequest(t *testing.T) {
	for _, tc := range []struct {
		endpoint    TokenEndpoint
		contentType string
		wantState   bool
	}{
		{GenericEndpoint("https://issuer.invalid/token", "client-fixture", "https://issuer.invalid/cb"), "application/json", true},
		{pinned(GrantAnthropic).Endpoint(0, ""), "application/json", true},
		{pinned(GrantChatGPT).Endpoint(0, ""), "application/x-www-form-urlencoded", false},
		{pinned(GrantAntigravity).Endpoint(0, ""), "application/x-www-form-urlencoded", false},
	} {
		var seen *http.Request
		var body []byte
		doer := doerFunc(func(r *http.Request) (*http.Response, error) {
			seen = r
			body, _ = io.ReadAll(r.Body)
			return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`))}, nil
		})
		tc.endpoint.ExchangeCode(context.Background(), &http.Client{Transport: doer}, hostileCode, hostileState, hostileVerifier)
		if seen == nil || seen.URL.String() != tc.endpoint.url || seen.Header.Get("Content-Type") != tc.contentType {
			t.Fatalf("%s: request %v", tc.endpoint.url, seen)
		}
		fields := map[string]string{}
		if tc.contentType == "application/json" {
			json.Unmarshal(body, &fields)
		} else {
			form, _ := url.ParseQuery(string(body))
			for k := range form {
				fields[k] = form.Get(k)
			}
		}
		if fields["grant_type"] != "authorization_code" || fields["code"] != hostileCode || fields["code_verifier"] != hostileVerifier || fields["client_id"] != tc.endpoint.clientID || fields["redirect_uri"] != tc.endpoint.redirectURI {
			t.Fatalf("%s: sent %v", tc.endpoint.url, fields)
		}
		if _, has := fields["state"]; has != tc.wantState || tc.wantState && fields["state"] != hostileState {
			t.Fatalf("%s: state in %v", tc.endpoint.url, fields)
		}
	}
}

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

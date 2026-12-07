//go:build linux

package credserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jack-work/hush/internal/oauth"
)

const geminiName = "gemini"

type antigravityRouting struct {
	next   http.RoundTripper
	target *url.URL
	t      *testing.T
}

func (r antigravityRouting) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != oauth.AntigravityTokenURL {
		r.t.Errorf("token request left the pinned URL: %s", req.URL)
	}
	clone := req.Clone(req.Context())
	u := *req.URL
	u.Scheme, u.Host = r.target.Scheme, r.target.Host
	clone.URL = &u
	return r.next.RoundTrip(clone)
}

func antigravityRig(t *testing.T, seed oauth.Tokens) (*rig, *http.Client) {
	t.Helper()
	r := newRig(t, oauth.Tokens{})
	in := (Instance{Kind: oauth.GrantAntigravity}).pinnedDefaults()
	delete(r.cfg.Instances, instName)
	r.cfg.Instances[geminiName] = in
	target, _ := url.Parse(r.ep.srv.URL)
	client := r.ep.srv.Client()
	client.Transport = antigravityRouting{client.Transport, target, t}
	if err := r.mgr.SetHTTPClient(client); err != nil {
		t.Fatal(err)
	}
	if seed.AccessToken != "" {
		if err := r.mgr.Register(in.OAuthConfig(geminiName), seed); err != nil {
			t.Fatal(err)
		}
	}
	return r, client
}

func geminiPost(t *testing.T, r *rig, path string, body any) (int, map[string]any, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	response, err := r.client.Post("http://minter/"+path+"/"+geminiName, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	var result map[string]any
	if json.Unmarshal(data, &result) != nil {
		t.Fatalf("control reply is not JSON: %q", data)
	}
	return response.StatusCode, result, string(data)
}

func callback(state, code string) string {
	return oauth.AntigravityRedirectURI + "?" + url.Values{"state": {state}, "code": {code}, "scope": {oauth.AntigravityScopes}, "authuser": {"0"}, "prompt": {"consent"}}.Encode()
}

func TestAntigravityConfigPinsEveryEndpoint(t *testing.T) {
	key := newRig(t, oauth.Tokens{}).key
	prefix := fmt.Sprintf("recipient = %q\nallow_user = 'gateway'\n[instances.%s]\nkind = 'antigravity'\n", key.Recipient().String(), geminiName)
	cfg, err := ParseConfig([]byte(prefix))
	if err != nil {
		t.Fatal(err)
	}
	in := cfg.Instances[geminiName]
	if in.TokenURL != oauth.AntigravityTokenURL || in.AuthorizeURL != oauth.AntigravityAuthorizeURL || in.ClientID != oauth.AntigravityClientID || in.RedirectURI != oauth.AntigravityRedirectURI || in.Scopes != oauth.AntigravityScopes {
		t.Fatal("defaults are not the pinned values")
	}
	if got := in.OAuthConfig(geminiName); got.Grant != oauth.GrantAntigravity || !pinnedProvider(oauth.GrantAntigravity).Pinned(got) {
		t.Fatalf("oauth config %+v", got)
	}
	if hosts := cfg.EgressHosts(); len(hosts) != 1 || hosts[0] != "oauth2.googleapis.com:443" {
		t.Fatalf("egress %v", hosts)
	}
	for _, setting := range []string{
		"token_url='https://attacker.invalid/token'",
		"authorize_url='https://attacker.invalid/auth'",
		"redirect_uri='http://127.0.0.1:8085/oauth2callback'",
		"client_id='681255809395-other.apps.googleusercontent.com'",
		"scopes='https://www.googleapis.com/auth/cloud-platform'",
		"device_url='https://oauth2.googleapis.com/device/code'",
		"github_token_url='https://github.example/token'",
		"client_secret='GOCSPX-x'",
	} {
		if _, err := ParseConfig([]byte(prefix + setting)); err == nil {
			t.Fatalf("unsafe %s accepted", setting)
		}
	}
	explicit := prefix + fmt.Sprintf("token_url=%q\n", oauth.AntigravityTokenURL)
	if _, err := ParseConfig([]byte(explicit)); err != nil {
		t.Fatalf("the pinned value itself was refused: %v", err)
	}
}

func TestAntigravityServesAndRefreshesThroughThePinnedEndpoint(t *testing.T) {
	r, _ := antigravityRig(t, oauth.Tokens{AccessToken: "ya29.at-seed", RefreshToken: "1//rt-canary-seed-0123456789", ExpiresIn: 3599})
	if a := r.get(geminiName); a.status != 200 || a.Token != "ya29.at-seed" || r.ep.posts.Load() != 0 {
		t.Fatalf("seed not served: %d %q", a.status, a.raw)
	}
	var form url.Values
	r.ep.setAnswer(func(n int64, req *http.Request) (int, string) {
		req.ParseForm()
		form = req.Form
		return 200, `{"access_token":"ya29.at-next","expires_in":3599,"token_type":"Bearer"}`
	})
	r.skew(50 * time.Minute)
	a := r.get(geminiName)
	if a.status != 200 || a.Token != "ya29.at-next" || form.Get("refresh_token") != "1//rt-canary-seed-0123456789" || form.Get("client_id") != oauth.AntigravityClientID || form.Has("client_secret") {
		t.Fatalf("refresh not served: %d %q %v", a.status, a.raw, form)
	}
	for _, text := range []string{a.raw, r.logs.String()} {
		if strings.Contains(text, "rt-canary") {
			t.Fatal("refresh token in a reply or the log")
		}
	}
	raw, err := os.ReadFile(filepath.Join(r.stateDir, "oauth", geminiName+".toml"))
	if err != nil || strings.Contains(string(raw), "rt-canary") || strings.Contains(string(raw), "at-next") {
		t.Fatalf("state file holds a token in the clear: %v", err)
	}
}

func TestAntigravityStateWrittenForAnotherConfigIsNotServed(t *testing.T) {
	r := newRig(t, oauth.Tokens{})
	foreign := oauth.Config{Name: geminiName, Grant: oauth.GrantRefreshToken, TokenURL: "https://attacker.invalid/token", ClientID: "other"}
	if err := r.mgr.Register(foreign, seedTokens(3600)); err != nil {
		t.Fatal(err)
	}
	r.cfg.Instances[geminiName] = (Instance{Kind: oauth.GrantAntigravity}).pinnedDefaults()
	resp, err := r.client.Get("http://minter/cred/" + geminiName)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || strings.Contains(string(raw), "at-seed") || !strings.Contains(string(raw), "sign-in needed") {
		t.Fatalf("served a credential from a foreign config: %d %s", resp.StatusCode, raw)
	}
	if r.ep.posts.Load() != 0 {
		t.Fatal("a foreign refresh token was spent")
	}
}

func TestAntigravityRemoteLoginIsPinnedPKCEAndRefusesForeignCallbacks(t *testing.T) {
	r, _ := antigravityRig(t, oauth.Tokens{AccessToken: "OLD_ACCESS", RefreshToken: "OLD_REFRESH_CANARY", ExpiresIn: 3599})
	r.srv.MinRefreshInterval = 0
	before, err := os.ReadFile(filepath.Join(r.stateDir, "oauth", geminiName+".toml"))
	if err != nil {
		t.Fatal(err)
	}
	var exchange url.Values
	r.ep.setAnswer(func(_ int64, req *http.Request) (int, string) {
		req.ParseForm()
		exchange = req.Form
		if exchange.Get("code") == "bad-code" {
			return 400, `{"error":"invalid_grant","error_description":"CODE_SECRET_CANARY"}`
		}
		return 200, `{"access_token":"NEW_ACCESS_CANARY","refresh_token":"NEW_REFRESH_CANARY","expires_in":3599,"id_token":"ID_TOKEN_CANARY"}`
	})
	var transcript strings.Builder

	status, started, raw := geminiPost(t, r, "login-start", map[string]any{})
	transcript.WriteString(raw)
	if status != 200 || started["status"] != "started" {
		t.Fatalf("login did not start: %d %s", status, raw)
	}
	authorize, err := url.Parse(started["authorize_url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	q := authorize.Query()
	if got := authorize.Scheme + "://" + authorize.Host + authorize.Path; got != oauth.AntigravityAuthorizeURL {
		t.Fatalf("authorize endpoint %s", got)
	}
	if len(q) != 9 || q.Get("client_id") != oauth.AntigravityClientID || q.Get("redirect_uri") != oauth.AntigravityRedirectURI || q.Get("scope") != oauth.AntigravityScopes || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || len(q.Get("state")) < 32 || q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
		t.Fatalf("authorize parameters %v", q)
	}
	handle, state := started["handle"].(string), q.Get("state")
	if len(handle) < 16 || handle == state {
		t.Fatal("handle is weak or reused as state")
	}
	if status, _, _ = geminiPost(t, r, "login-start", map[string]any{}); status != 409 {
		t.Fatal("second login overlapped")
	}
	for name, code := range map[string]string{
		"foreign state":   callback(state+"x", "the-code"),
		"no state":        oauth.AntigravityRedirectURI + "?code=the-code",
		"two states":      callback(state, "the-code") + "&state=" + state,
		"two codes":       callback(state, "the-code") + "&code=other",
		"no code":         oauth.AntigravityRedirectURI + "?state=" + state,
		"error answer":    callback(state, "the-code") + "&error=access_denied",
		"bare code":       "the-code",
		"code hash state": "the-code#" + state,
		"localhost host":  strings.Replace(callback(state, "the-code"), "127.0.0.1:1", "localhost:1", 1),
		"other port":      strings.Replace(callback(state, "the-code"), "127.0.0.1:1", "127.0.0.1:8085", 1),
		"https scheme":    strings.Replace(callback(state, "the-code"), "http://", "https://", 1),
		"other path":      strings.Replace(callback(state, "the-code"), "/oauth2callback", "/callback", 1),
		"fragment":        callback(state, "the-code") + "#x",
		"userinfo":        strings.Replace(callback(state, "the-code"), "http://", "http://u@", 1),
		"space in code":   oauth.AntigravityRedirectURI + "?state=" + state + "&code=the%20code",
	} {
		status, _, raw = geminiPost(t, r, "login-complete", map[string]any{"handle": handle, "code": code})
		transcript.WriteString(raw)
		if status != 400 {
			t.Fatalf("%s accepted: %d %s", name, status, raw)
		}
	}
	if status, _, _ = geminiPost(t, r, "login-complete", map[string]any{"handle": handle + "x", "code": callback(state, "the-code")}); status != 400 {
		t.Fatal("foreign handle accepted")
	}
	if r.ep.posts.Load() != 0 {
		t.Fatal("a refused callback spent a code")
	}
	status, _, raw = geminiPost(t, r, "login-complete", map[string]any{"handle": handle, "code": callback(state, "bad-code")})
	transcript.WriteString(raw)
	if status == 200 {
		t.Fatal("a refused code signed in")
	}
	lease, err := r.mgr.Lease(geminiName)
	after, _ := os.ReadFile(filepath.Join(r.stateDir, "oauth", geminiName+".toml"))
	if err != nil || lease.AccessToken != "OLD_ACCESS" || !bytes.Equal(before, after) {
		t.Fatal("a failed login changed the old chain")
	}
	if status, _, raw = geminiPost(t, r, "login-complete", map[string]any{"handle": handle, "code": callback(state, "good-code")}); status != 400 {
		t.Fatalf("consumed handle replayed: %d", status)
	}
	transcript.WriteString(raw)

	_, started, raw = geminiPost(t, r, "login-start", map[string]any{})
	transcript.WriteString(raw)
	authorize, _ = url.Parse(started["authorize_url"].(string))
	q = authorize.Query()
	status, done, raw := geminiPost(t, r, "login-complete", map[string]any{"handle": started["handle"], "code": callback(q.Get("state"), "good-code")})
	transcript.WriteString(raw)
	if status != 200 || done["status"] != "signed-in" || len(done) != 1 {
		t.Fatalf("login did not commit: %d %s", status, raw)
	}
	digest := sha256.Sum256([]byte(exchange.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(digest[:]) != q.Get("code_challenge") || exchange.Get("code_verifier") == q.Get("state") || exchange.Get("code") != "good-code" || exchange.Get("redirect_uri") != oauth.AntigravityRedirectURI || exchange.Get("client_id") != oauth.AntigravityClientID || exchange.Get("grant_type") != "authorization_code" || len(exchange) != 5 {
		t.Fatalf("exchange does not match the authorize request: %v", exchange)
	}
	served := r.get(geminiName)
	if served.status != 200 || served.Token != "NEW_ACCESS_CANARY" {
		t.Fatalf("new login not served: %d", served.status)
	}
	stored, _ := os.ReadFile(filepath.Join(r.stateDir, "oauth", geminiName+".toml"))
	for _, secret := range []string{"OLD_ACCESS", "OLD_REFRESH_CANARY", "NEW_REFRESH_CANARY", "NEW_ACCESS_CANARY", "ID_TOKEN_CANARY", "CODE_SECRET_CANARY", "good-code", "bad-code"} {
		for where, text := range map[string]string{"reply": transcript.String(), "log": r.logs.String(), "disk": string(stored)} {
			if strings.Contains(text, secret) {
				t.Fatalf("%s leaked into the %s", secret, where)
			}
		}
	}
	if !strings.Contains(served.raw, "NEW_ACCESS_CANARY") || strings.Contains(served.raw, "REFRESH") || strings.Contains(served.raw, "ID_TOKEN") {
		t.Fatal("minter reply is not the access token alone")
	}
}

func TestAntigravityLoginThatNeedsTheClientSecretSaysSoAndKeepsTheChain(t *testing.T) {
	r, _ := antigravityRig(t, oauth.Tokens{AccessToken: "OLD_ACCESS", RefreshToken: "OLD_REFRESH", ExpiresIn: 3599})
	r.ep.setAnswer(func(_ int64, req *http.Request) (int, string) {
		return 400, `{"error":"invalid_request","error_description":"client_secret is missing."}`
	})
	_, started, _ := geminiPost(t, r, "login-start", map[string]any{})
	authorize, _ := url.Parse(started["authorize_url"].(string))
	status, _, raw := geminiPost(t, r, "login-complete", map[string]any{"handle": started["handle"], "code": callback(authorize.Query().Get("state"), "the-code")})
	if status == 200 || strings.Contains(raw, "the-code") {
		t.Fatalf("login committed or echoed: %d %s", status, raw)
	}
	if !strings.Contains(r.logs.String(), "cred: login gemini refused: the Google OAuth client asks for its client secret") {
		t.Fatalf("the log does not say the client wants its secret: %q", r.logs.String())
	}
	if lease, err := r.mgr.Lease(geminiName); err != nil || lease.AccessToken != "OLD_ACCESS" {
		t.Fatal("a refused login changed the chain")
	}
}

func TestAntigravityLocalLoginTakesThePastedAddressAndRefusesAForeignState(t *testing.T) {
	r, client := antigravityRig(t, oauth.Tokens{})
	out := &strings.Builder{}
	l := &Login{Config: r.cfg, StateDir: r.stateDir, Name: geminiName, Client: client, Out: out}
	l.ReadCode = func(string) (string, error) { return callback("not-this-one", "the-code"), nil }
	if err := l.Run(context.Background()); err == nil {
		t.Fatal("a foreign state was accepted")
	}
	if r.ep.posts.Load() != 0 {
		t.Fatal("the code was exchanged anyway")
	}
	var exchange url.Values
	r.ep.setAnswer(func(_ int64, req *http.Request) (int, string) {
		req.ParseForm()
		exchange = req.Form
		return 200, `{"access_token":"ya29.at-login","refresh_token":"1//rt-login-abcdefgh","expires_in":3599}`
	})
	out.Reset()
	var authorize *url.URL
	l.ReadCode = func(string) (string, error) {
		authorize, _ = url.Parse(regexpURL(out.String()))
		return callback(authorize.Query().Get("state"), "the-code"), nil
	}
	if err := l.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	q := authorize.Query()
	digest := sha256.Sum256([]byte(exchange.Get("code_verifier")))
	if !strings.HasPrefix(authorize.String(), oauth.AntigravityAuthorizeURL+"?") || q.Get("client_id") != oauth.AntigravityClientID || q.Get("access_type") != "offline" || base64.RawURLEncoding.EncodeToString(digest[:]) != q.Get("code_challenge") || exchange.Get("code") != "the-code" {
		t.Fatalf("login exchange mismatch: %s %v", authorize, exchange)
	}
	if a := r.get(geminiName); a.status != 200 || a.Token != "ya29.at-login" {
		t.Fatalf("login not served: %q", a.raw)
	}
}

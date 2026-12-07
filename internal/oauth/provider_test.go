package oauth

import (
	"context"
	"net/url"
	"testing"
)

func pinned(grant string) Provider {
	p, ok := PinnedProvider(grant)
	if !ok {
		panic("no pinned provider " + grant)
	}
	return p
}

func pinnedConfig(p Provider) Config {
	return Config{Name: "pinned-fixture", Grant: p.Grant, AuthorizeURL: p.AuthorizeURL, TokenURL: p.TokenURL, ClientID: p.ClientID, RedirectURI: p.RedirectURI, Scopes: p.Scopes}
}

var pinnedSeeds = map[string]func() Tokens{
	GrantAnthropic:   anthropicSeed,
	GrantAntigravity: antigravitySeed,
	GrantChatGPT:     chatGPTSeed,
}

// Every row of the table gets the same refusals, so a provider added later
// cannot be registered, refreshed or signed in under another endpoint.
func TestEveryPinnedProviderRefusesAnythingButItsPinnedSignIn(t *testing.T) {
	for _, p := range PinnedProviders() {
		seed, ok := pinnedSeeds[p.Grant]
		if !ok {
			t.Fatalf("%s has no seed in pinnedSeeds", p.Grant)
		}
		if err := grants[p.Grant].Validate(pinnedConfig(p), seed()); err != nil {
			t.Fatalf("%s: the pinned registration was refused: %v", p.Grant, err)
		}
		for name, change := range map[string]func(*Config){
			"grant":         func(c *Config) { c.Grant = GrantRefreshToken },
			"token url":     func(c *Config) { c.TokenURL = "https://issuer.invalid/token" },
			"authorize url": func(c *Config) { c.AuthorizeURL = "https://issuer.invalid/authorize" },
			"client":        func(c *Config) { c.ClientID = "client-fixture" },
			"redirect":      func(c *Config) { c.RedirectURI = "http://127.0.0.1:9/cb" },
			"scopes":        func(c *Config) { c.Scopes = p.Scopes + " admin" },
		} {
			t.Run(p.Grant+"/"+name, func(t *testing.T) {
				cfg := pinnedConfig(p)
				change(&cfg)
				if p.Pinned(cfg) {
					t.Fatal("an unpinned config counts as pinned")
				}
				if grants[p.Grant].Validate(cfg, seed()) == nil {
					t.Fatal("unpinned registration accepted")
				}
				doer := &unreachableDoer{}
				if _, err := grants[p.Grant].Mint(context.Background(), doer, cfg, "rt-fixture-5d1e"); err == nil || doer.calls != 0 {
					t.Fatalf("unpinned mint reached the network: calls %d err %v", doer.calls, err)
				}
				m := newTestManager(t, t.TempDir(), newTestKey(t))
				m.httpClient = clientOver(doer)
				if err := m.BeginLogin(cfg.Name); err != nil {
					t.Fatal(err)
				}
				if err := m.CompleteLogin(context.Background(), cfg, "code-fixture", "state-fixture", "verifier-fixture", 0); err != ErrOperationBusy || doer.calls != 0 {
					t.Fatalf("unpinned login spent the code: calls %d err %v", doer.calls, err)
				}
			})
		}
	}
}

func TestEachPinnedProviderAuthorizesWithItsOwnParameters(t *testing.T) {
	pkce := PKCE{Verifier: "verifier-fixture", Challenge: "challenge-fixture-0123456789abcdefghijklmnopq"}
	base := func(p Provider, redirect string, extra map[string]string) url.Values {
		q := url.Values{"client_id": {p.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {p.Scopes}, "code_challenge": {pkce.Challenge}, "code_challenge_method": {"S256"}, "state": {"state-fixture"}}
		for k, v := range extra {
			q.Set(k, v)
		}
		return q
	}
	want := map[string]url.Values{
		GrantAnthropic:   base(pinned(GrantAnthropic), AnthropicRedirectURI, map[string]string{"code": "true"}),
		GrantAntigravity: base(pinned(GrantAntigravity), AntigravityRedirectURI, map[string]string{"access_type": "offline", "prompt": "consent"}),
		GrantChatGPT:     base(pinned(GrantChatGPT), ChatGPTRedirectURI, map[string]string{"id_token_add_organizations": "true", "codex_cli_simplified_flow": "true", "originator": "codex_cli_rs", "prompt": "login"}),
	}
	for _, p := range PinnedProviders() {
		q, ok := want[p.Grant]
		if !ok {
			t.Fatalf("%s has no expected authorize request", p.Grant)
		}
		if got, wanted := p.Authorize(pkce, "state-fixture", 0), p.AuthorizeURL+"?"+q.Encode(); got != wanted {
			t.Errorf("%s authorize\n got  %s\n want %s", p.Grant, got, wanted)
		}
	}
	moved := pinned(GrantAntigravity).Authorize(pkce, "state-fixture", 8085)
	if wanted := AntigravityAuthorizeURL + "?" + base(pinned(GrantAntigravity), "http://127.0.0.1:8085/oauth2callback", map[string]string{"access_type": "offline", "prompt": "consent"}).Encode(); moved != wanted {
		t.Errorf("chosen port\n got  %s\n want %s", moved, wanted)
	}
}

func TestOnlyAPortableRedirectTakesAChosenPort(t *testing.T) {
	for _, p := range PinnedProviders() {
		got := p.Redirect(8085)
		if p.PortableRedirect && got == p.RedirectURI || !p.PortableRedirect && got != p.RedirectURI {
			t.Errorf("%s redirect for port 8085: %s", p.Grant, got)
		}
		if p.Redirect(0) != p.RedirectURI {
			t.Errorf("%s redirect without a port: %s", p.Grant, p.Redirect(0))
		}
	}
	if got := pinned(GrantAntigravity).Redirect(8085); got != "http://127.0.0.1:8085/oauth2callback" {
		t.Fatalf("antigravity redirect %s", got)
	}
}

func TestOnlyAProviderThatTakesASecretSendsOne(t *testing.T) {
	for _, p := range PinnedProviders() {
		if got := p.Endpoint(0, "/run/credentials/fixture/client-secret").secretFile; (got != "") != p.ClientSecret {
			t.Errorf("%s endpoint secret file %q", p.Grant, got)
		}
	}
}

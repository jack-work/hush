//go:build linux

package credserve

import (
	"fmt"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/jack-work/hush/internal/oauth"
)

func pinnedProvider(kind string) oauth.Provider {
	p, ok := oauth.PinnedProvider(kind)
	if !ok {
		panic("no pinned provider " + kind)
	}
	return p
}

// Every pinned kind gets the same config rules from the provider table, so a
// provider added later is pinned in the config without a branch of its own.
func TestEveryPinnedKindIsPinnedByItsConfig(t *testing.T) {
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range oauth.PinnedProviders() {
		prefix := fmt.Sprintf("recipient = %q\nallow_user = 'svc-fixture'\n[instances.pinned-fixture]\nkind = %q\n", key.Recipient().String(), p.Grant)
		cfg, err := ParseConfig([]byte(prefix))
		if err != nil {
			t.Fatalf("%s: %v", p.Grant, err)
		}
		in := cfg.Instances["pinned-fixture"]
		got := in.OAuthConfig("pinned-fixture")
		if !p.Pinned(got) || in.TokenURL != p.TokenURL || in.AuthorizeURL != p.AuthorizeURL || in.ClientID != p.ClientID || in.RedirectURI != p.RedirectURI || in.Scopes != p.Scopes {
			t.Fatalf("%s defaults are not the pinned values: %+v", p.Grant, got)
		}
		if in.LoopbackLogin() != (p.Callback == oauth.CallbackLoopback) {
			t.Fatalf("%s loopback login %v", p.Grant, in.LoopbackLogin())
		}
		for _, setting := range []string{
			"token_url='https://issuer.invalid/token'",
			"authorize_url='https://issuer.invalid/authorize'",
			"redirect_uri='http://127.0.0.1:9/cb'",
			"client_id='client-fixture'",
			fmt.Sprintf("scopes=%q", p.Scopes+" admin"),
			"device_url='https://issuer.invalid/device'",
			"github_token_url='https://issuer.invalid/gh-token'",
			"client_secret_file='relative/secret'",
		} {
			if _, err := ParseConfig([]byte(prefix + setting)); err == nil {
				t.Fatalf("%s: unsafe %s accepted", p.Grant, setting)
			}
		}
		_, err = ParseConfig([]byte(prefix + "client_secret_file='/run/credentials/fixture/client-secret'"))
		if (err == nil) != p.ClientSecret {
			t.Fatalf("%s: client_secret_file accepted %v, provider takes a secret %v", p.Grant, err == nil, p.ClientSecret)
		}
	}
}

func TestAnUnknownKindNamesEveryKind(t *testing.T) {
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseConfig([]byte(fmt.Sprintf("recipient = %q\nallow_user = 'svc-fixture'\n[instances.pinned-fixture]\nkind = 'mystery'\nclient_id = 'client-fixture'\n", key.Recipient().String())))
	if err == nil {
		t.Fatal("unknown kind accepted")
	}
	for _, p := range oauth.PinnedProviders() {
		if !strings.Contains(err.Error(), fmt.Sprintf("%q", p.Grant)) {
			t.Errorf("%q missing from %v", p.Grant, err)
		}
	}
	for _, kind := range []string{KindRefreshToken, KindCopilot, KindExec, KindGitHubApp} {
		if !strings.Contains(err.Error(), fmt.Sprintf("%q", kind)) {
			t.Errorf("%q missing from %v", kind, err)
		}
	}
}

package credserve

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/jack-work/hush/internal/oauth"
)

func antigravityAuthorizeURL(pkce oauth.PKCE, state, redirect string) string {
	q := url.Values{
		"client_id":             {oauth.AntigravityClientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"scope":                 {oauth.AntigravityScopes},
		"code_challenge":        {pkce.Challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"access_type":           {"offline"},
		"prompt":                {"consent"},
	}
	return oauth.AntigravityAuthorizeURL + "?" + q.Encode()
}

func antigravityCallbackCode(pasted, state, redirect string) (string, bool) {
	pasted = strings.TrimSpace(pasted)
	if len(pasted) == 0 || len(pasted) > 4096 || strings.ContainsAny(pasted, " \t\r\n\x00") {
		return "", false
	}
	u, err := url.Parse(pasted)
	if err != nil || u.User != nil || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" {
		return "", false
	}
	if u.Scheme+"://"+u.Host+u.Path != redirect {
		return "", false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has("error") || len(q["state"]) != 1 || len(q["code"]) != 1 {
		return "", false
	}
	code := q.Get("code")
	if code == "" || len(code) > 2048 || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		return "", false
	}
	for _, c := range []byte(code) {
		if c <= 32 || c >= 127 {
			return "", false
		}
	}
	return code, true
}

func (l *Login) antigravityLogin(ctx context.Context, in Instance) (oauth.Tokens, error) {
	if err := in.validate(l.Name); err != nil {
		return oauth.Tokens{}, err
	}
	pkce, err := oauth.GeneratePKCE()
	if err != nil {
		return oauth.Tokens{}, err
	}
	state, err := oauth.Nonce()
	if err != nil {
		return oauth.Tokens{}, err
	}
	fmt.Fprintf(l.Out, "Open this URL and sign in. The browser ends on a page that does not load; paste that page's address:\n\n  %s\n\n", antigravityAuthorizeURL(pkce, state, oauth.AntigravityRedirectURI))
	raw, err := l.ReadCode("address: ")
	if err != nil {
		return oauth.Tokens{}, err
	}
	code, ok := antigravityCallbackCode(raw, state, oauth.AntigravityRedirectURI)
	if !ok {
		return oauth.Tokens{}, errors.New("expected this login's " + oauth.AntigravityRedirectURI + " address with its state and code")
	}
	return oauth.AntigravityEndpoint(oauth.AntigravityRedirectURI, in.ClientSecretFile).ExchangeCode(ctx, l.Client, code, "", pkce.Verifier)
}

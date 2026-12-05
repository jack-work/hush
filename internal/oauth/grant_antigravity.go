package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const GrantAntigravity = "antigravity"
const AntigravityAuthorizeURL = "https://accounts.google.com/o/oauth2/v2/auth"
const AntigravityTokenURL = "https://oauth2.googleapis.com/token"
const AntigravityClientID = "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com"
const AntigravityRedirectURI = "http://127.0.0.1:1/oauth2callback"
const AntigravityScopes = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs"

const maxAntigravityLifetime = 24 * 60 * 60

var ErrClientSecretRequired = errors.New("the Google OAuth client asks for its client secret")

var googleErrorCodes = map[string]bool{
	"invalid_grant":          true,
	"invalid_client":         true,
	"invalid_request":        true,
	"invalid_scope":          true,
	"unauthorized_client":    true,
	"unsupported_grant_type": true,
	"access_denied":          true,
}

func AntigravityPinned(cfg Config) bool {
	return cfg.TokenURL == AntigravityTokenURL && cfg.ClientID == AntigravityClientID && cfg.AuthorizeURL == AntigravityAuthorizeURL && cfg.RedirectURI == AntigravityRedirectURI && cfg.Scopes == AntigravityScopes
}

type antigravityGrant struct{}

func init()                                    { registerGrant(antigravityGrant{}) }
func (antigravityGrant) Name() string          { return GrantAntigravity }
func (antigravityGrant) MintsOnRegister() bool { return false }

func (antigravityGrant) Validate(cfg Config, tok Tokens) error {
	if !AntigravityPinned(cfg) {
		return fmt.Errorf("antigravity: OAuth endpoints, client, callback and scopes must be pinned")
	}
	if !validTokenText(tok.AccessToken) || !validTokenText(tok.RefreshToken) || tok.ExpiresIn <= 0 || tok.ExpiresIn > maxAntigravityLifetime {
		return fmt.Errorf("antigravity: complete token pair required")
	}
	return nil
}

func (antigravityGrant) Mint(ctx context.Context, doer httpDoer, cfg Config, durable string) (Tokens, error) {
	if !AntigravityPinned(cfg) || durable == "" {
		return Tokens{}, fmt.Errorf("%w: invalid Antigravity credential configuration", ErrRefreshPermanent)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {AntigravityClientID}, "refresh_token": {durable}}
	if err := withClientSecret(form, cfg.ClientSecretFile); err != nil {
		return Tokens{}, err
	}
	return antigravityTokenRequest(ctx, doer, form, durable)
}

func AntigravityRedirect(port int) string {
	if port == 0 {
		return AntigravityRedirectURI
	}
	return fmt.Sprintf("http://127.0.0.1:%d/oauth2callback", port)
}

func ExchangeAntigravityCode(ctx context.Context, doer httpDoer, code, verifier, redirectURI, clientSecretFile string) (Tokens, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {AntigravityClientID},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {redirectURI},
	}
	if err := withClientSecret(form, clientSecretFile); err != nil {
		return Tokens{}, err
	}
	return antigravityTokenRequest(ctx, doer, form, "")
}

func withClientSecret(form url.Values, path string) error {
	if path == "" {
		return nil
	}
	secret, err := ReadClientSecret(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRefreshTransient, err)
	}
	form.Set("client_secret", secret)
	return nil
}

func antigravityTokenRequest(ctx context.Context, doer httpDoer, form url.Values, previous string) (Tokens, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, AntigravityTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Tokens{}, fmt.Errorf("%w: cannot build Google request", ErrRefreshTransient)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client, ok := refusingRedirects(doer)
	if !ok {
		return Tokens{}, fmt.Errorf("%w: no client that refuses redirects for the Google token request", ErrRefreshTransient)
	}
	resp, err := client.Do(req)
	if err != nil {
		return Tokens{}, fmt.Errorf("%w: Google token service unreachable", ErrRefreshTransient)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return Tokens{}, fmt.Errorf("%w: invalid Google token response", ErrRefreshTransient)
	}
	if resp.StatusCode != http.StatusOK {
		return Tokens{}, googleRefusal(resp.StatusCode, resp.Header, raw)
	}
	var doc struct {
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
		ExpiresIn int    `json:"expires_in"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return Tokens{}, fmt.Errorf("%w: invalid Google token response", ErrRefreshTransient)
	}
	if doc.Access == "" {
		return Tokens{}, fmt.Errorf("%w: incomplete Google token response", ErrRefreshPermanent)
	}
	if doc.Refresh == "" {
		doc.Refresh = previous
	}
	if doc.Refresh == "" {
		return Tokens{}, fmt.Errorf("%w: Google sent no refresh token", ErrRefreshPermanent)
	}
	if !validTokenText(doc.Access) || !validTokenText(doc.Refresh) || doc.ExpiresIn <= 0 || doc.ExpiresIn > maxAntigravityLifetime {
		return Tokens{}, fmt.Errorf("%w: invalid Google token response", ErrRefreshTransient)
	}
	return Tokens{AccessToken: doc.Access, RefreshToken: doc.Refresh, ExpiresIn: doc.ExpiresIn}, nil
}

func googleRefusal(status int, header http.Header, raw []byte) error {
	if class := classifyRefusal(status, header, raw); errors.Is(class, ErrRefreshTransient) {
		return fmt.Errorf("%w: Google token service busy (HTTP %d)", class, status)
	}
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &e)
	if (e.Error == "invalid_client" || e.Error == "invalid_request") && strings.Contains(strings.ToLower(e.Description), "client_secret") {
		return fmt.Errorf("%w: %w (HTTP %d)", ErrRefreshPermanent, ErrClientSecretRequired, status)
	}
	if googleErrorCodes[e.Error] {
		return fmt.Errorf("%w: Google token request refused (HTTP %d, %s)", ErrRefreshPermanent, status, e.Error)
	}
	return fmt.Errorf("%w: Google token request refused (HTTP %d)", ErrRefreshPermanent, status)
}

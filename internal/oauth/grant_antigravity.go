package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	return AntigravityEndpoint(AntigravityRedirectURI, cfg.ClientSecretFile).refresh(ctx, doer, durable)
}

func AntigravityRedirect(port int) string {
	if port == 0 {
		return AntigravityRedirectURI
	}
	return fmt.Sprintf("http://127.0.0.1:%d/oauth2callback", port)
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

func googleRefusal(status int, header http.Header, raw []byte) error {
	class := classifyRefusal(status, header, raw)
	if errors.Is(class, ErrRefreshTransient) {
		return fmt.Errorf("%w: Google token service busy (HTTP %d)", class, status)
	}
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &e)
	if (e.Error == "invalid_client" || e.Error == "invalid_request") && strings.Contains(strings.ToLower(e.Description), "client_secret") {
		return fmt.Errorf("%w: %w (HTTP %d)", class, ErrClientSecretRequired, status)
	}
	if googleErrorCodes[e.Error] {
		return fmt.Errorf("%w: Google token request refused (HTTP %d, %s)", class, status, e.Error)
	}
	return fmt.Errorf("%w: Google token request refused (HTTP %d)", class, status)
}

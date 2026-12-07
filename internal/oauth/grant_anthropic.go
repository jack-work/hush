package oauth

import (
	"context"
	"fmt"
)

const GrantAnthropic = "anthropic"
const AnthropicAuthorizeURL = "https://claude.ai/oauth/authorize"
const AnthropicTokenURL = "https://console.anthropic.com/v1/oauth/token"
const AnthropicClientID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
const AnthropicRedirectURI = "https://console.anthropic.com/oauth/code/callback"
const AnthropicScopes = "user:profile user:inference"

const maxAnthropicLifetime = 366 * 24 * 60 * 60

func AnthropicPinned(cfg Config) bool {
	return cfg.TokenURL == AnthropicTokenURL && cfg.ClientID == AnthropicClientID && cfg.AuthorizeURL == AnthropicAuthorizeURL && cfg.RedirectURI == AnthropicRedirectURI && cfg.Scopes == AnthropicScopes
}

func validTokenText(s string) bool {
	if len(s) == 0 || len(s) > 16384 {
		return false
	}
	for _, c := range []byte(s) {
		if c <= 32 || c >= 127 {
			return false
		}
	}
	return true
}

type anthropicGrant struct{}

func init()                                  { registerGrant(anthropicGrant{}) }
func (anthropicGrant) Name() string          { return GrantAnthropic }
func (anthropicGrant) MintsOnRegister() bool { return false }

func (anthropicGrant) Validate(cfg Config, tok Tokens) error {
	if !AnthropicPinned(cfg) {
		return fmt.Errorf("anthropic: OAuth endpoints, client, callback and scopes must be pinned")
	}
	if !validTokenText(tok.AccessToken) || !validTokenText(tok.RefreshToken) || tok.ExpiresIn <= 0 || tok.ExpiresIn > maxAnthropicLifetime {
		return fmt.Errorf("anthropic: complete token pair required")
	}
	return nil
}

func (anthropicGrant) Mint(ctx context.Context, doer httpDoer, cfg Config, durable string) (Tokens, error) {
	if !AnthropicPinned(cfg) || durable == "" {
		return Tokens{}, fmt.Errorf("%w: invalid Anthropic credential configuration", ErrRefreshPermanent)
	}
	return AnthropicEndpoint().refresh(ctx, doer, durable)
}

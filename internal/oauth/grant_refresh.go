package oauth

import (
	"context"
	"errors"
)

// GrantRefreshToken is the OAuth 2.0 refresh-token grant: the durable secret
// is a refresh token, and using it usually rotates it.
const GrantRefreshToken = "refresh_token"

func init() { registerGrant(refreshTokenGrant{}) }

type refreshTokenGrant struct{}

func (refreshTokenGrant) Name() string { return GrantRefreshToken }

func (refreshTokenGrant) MintsOnRegister() bool { return false }

func (refreshTokenGrant) Validate(cfg Config, tok Tokens) error {
	if cfg.TokenURL == "" {
		return errors.New("oauth: token_url is required")
	}
	if cfg.ClientID == "" {
		return errors.New("oauth: client_id is required")
	}
	if tok.AccessToken == "" || tok.RefreshToken == "" {
		return errors.New("oauth: access and refresh tokens are both required")
	}
	return nil
}

func (refreshTokenGrant) Mint(ctx context.Context, doer httpDoer, cfg Config, durable string) (Tokens, error) {
	if durable == "" {
		return Tokens{}, ErrNotFound
	}
	return GenericEndpoint(cfg.TokenURL, cfg.ClientID, cfg.RedirectURI).refresh(ctx, doer, durable)
}

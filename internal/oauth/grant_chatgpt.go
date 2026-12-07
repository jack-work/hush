package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const GrantChatGPT = "chatgpt"
const ChatGPTTokenURL = "https://auth.openai.com/oauth/token"
const ChatGPTAuthorizeURL = "https://auth.openai.com/oauth/authorize"
const ChatGPTClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
const ChatGPTRedirectURI = "http://localhost:1455/auth/callback"
const ChatGPTScopes = "openid profile email offline_access"

var accountIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func ValidAccountID(s string) bool { return accountIDPattern.MatchString(s) }

type chatGPTGrant struct{}

func init()                                { registerGrant(chatGPTGrant{}) }
func (chatGPTGrant) Name() string          { return GrantChatGPT }
func (chatGPTGrant) MintsOnRegister() bool { return false }
func (chatGPTGrant) Validate(cfg Config, tok Tokens) error {
	if cfg.TokenURL != ChatGPTTokenURL || cfg.ClientID != ChatGPTClientID || cfg.AuthorizeURL != ChatGPTAuthorizeURL || cfg.RedirectURI != ChatGPTRedirectURI {
		return fmt.Errorf("chatgpt: OAuth endpoints and client must be pinned")
	}
	if tok.AccessToken == "" || tok.RefreshToken == "" || !ValidAccountID(tok.Metadata["account_id"]) || tok.ExpiresIn <= 0 {
		return fmt.Errorf("chatgpt: complete token and account tuple required")
	}
	claims, err := chatGPTClaims(tok.AccessToken)
	if err != nil || claims.AccountID != tok.Metadata["account_id"] {
		return fmt.Errorf("chatgpt: token account metadata mismatch")
	}
	return nil
}
func (chatGPTGrant) Mint(ctx context.Context, doer httpDoer, cfg Config, durable string) (Tokens, error) {
	if cfg.TokenURL != ChatGPTTokenURL || cfg.ClientID != ChatGPTClientID || durable == "" {
		return Tokens{}, fmt.Errorf("%w: invalid ChatGPT credential configuration", ErrRefreshPermanent)
	}
	return ChatGPTEndpoint().refresh(ctx, doer, durable)
}

type chatGPTIdentity struct {
	AccountID string
	ExpiresAt int64
}

func chatGPTClaims(token string) (chatGPTIdentity, error) {
	parts := strings.Split(token, ".")
	if len(token) > 16384 || len(parts) != 3 || len(parts[1]) > 64<<10 || strings.IndexFunc(token, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
	}) >= 0 {
		return chatGPTIdentity{}, fmt.Errorf("chatgpt: invalid access token claims")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return chatGPTIdentity{}, fmt.Errorf("chatgpt: invalid access token claims")
	}
	var doc struct {
		Exp  int64 `json:"exp"`
		Auth struct {
			AccountID string `json:"chatgpt_account_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(raw, &doc) != nil || !ValidAccountID(doc.Auth.AccountID) || doc.Exp <= 0 {
		return chatGPTIdentity{}, fmt.Errorf("chatgpt: missing access token account or expiry")
	}
	return chatGPTIdentity{AccountID: doc.Auth.AccountID, ExpiresAt: doc.Exp}, nil
}

func identifyChatGPT(access, id string, tok *Tokens) error {
	claims, err := chatGPTClaims(access)
	if err != nil {
		return fmt.Errorf("%w: invalid ChatGPT access token", ErrRefreshPermanent)
	}
	if id != "" {
		identity, err := chatGPTClaims(id)
		if err != nil || identity.AccountID != claims.AccountID {
			return fmt.Errorf("%w: ChatGPT identity mismatch", ErrRefreshPermanent)
		}
	}
	lifetime := int(time.Until(time.Unix(claims.ExpiresAt, 0)).Seconds())
	if tok.ExpiresIn > 0 && tok.ExpiresIn < lifetime {
		lifetime = tok.ExpiresIn
	}
	if lifetime <= 0 {
		return fmt.Errorf("%w: expired ChatGPT access token", ErrRefreshPermanent)
	}
	tok.ExpiresIn = lifetime
	tok.Metadata = map[string]string{"account_id": claims.AccountID}
	return nil
}

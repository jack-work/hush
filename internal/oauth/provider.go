package oauth

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
)

const (
	GrantAnthropic        = "anthropic"
	AnthropicAuthorizeURL = "https://claude.ai/oauth/authorize"
	AnthropicTokenURL     = "https://console.anthropic.com/v1/oauth/token"
	AnthropicClientID     = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	AnthropicRedirectURI  = "https://console.anthropic.com/oauth/code/callback"
	AnthropicScopes       = "user:profile user:inference"

	GrantAntigravity        = "antigravity"
	AntigravityAuthorizeURL = "https://accounts.google.com/o/oauth2/v2/auth"
	AntigravityTokenURL     = "https://oauth2.googleapis.com/token"
	AntigravityClientID     = "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com"
	AntigravityRedirectURI  = "http://127.0.0.1:1/oauth2callback"
	AntigravityScopes       = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs"

	GrantChatGPT        = "chatgpt"
	ChatGPTAuthorizeURL = "https://auth.openai.com/oauth/authorize"
	ChatGPTTokenURL     = "https://auth.openai.com/oauth/token"
	ChatGPTClientID     = "app_EMoamEEZ73f0CkXaXp7hrann"
	ChatGPTRedirectURI  = "http://localhost:1455/auth/callback"
	ChatGPTScopes       = "openid profile email offline_access"
)

const (
	maxAnthropicLifetime   = 366 * 24 * 60 * 60
	maxAntigravityLifetime = 24 * 60 * 60
)

type Callback int

const (
	CallbackPasteCode Callback = iota
	CallbackPasteAddress
	CallbackLoopback
)

type Provider struct {
	Grant            string
	Label            string
	AuthorizeURL     string
	TokenURL         string
	ClientID         string
	RedirectURI      string
	Scopes           string
	Callback         Callback
	PortableRedirect bool
	ClientSecret     bool

	issuer         string
	authorize      [][2]string
	jsonCode       bool
	expiryRequired bool
	maxLifetime    int
	refused        func(status int, header http.Header, raw []byte) error
	identify       func(access, id string, tok *Tokens) error
	account        func(access string) (string, error)
}

var pinnedProviders = [...]Provider{
	{
		Grant:          GrantAnthropic,
		Label:          "Anthropic",
		AuthorizeURL:   AnthropicAuthorizeURL,
		TokenURL:       AnthropicTokenURL,
		ClientID:       AnthropicClientID,
		RedirectURI:    AnthropicRedirectURI,
		Scopes:         AnthropicScopes,
		Callback:       CallbackPasteCode,
		issuer:         "Anthropic",
		authorize:      [][2]string{{"code", "true"}},
		jsonCode:       true,
		expiryRequired: true,
		maxLifetime:    maxAnthropicLifetime,
	},
	{
		Grant:            GrantAntigravity,
		Label:            "Antigravity",
		AuthorizeURL:     AntigravityAuthorizeURL,
		TokenURL:         AntigravityTokenURL,
		ClientID:         AntigravityClientID,
		RedirectURI:      AntigravityRedirectURI,
		Scopes:           AntigravityScopes,
		Callback:         CallbackPasteAddress,
		PortableRedirect: true,
		ClientSecret:     true,
		issuer:           "Google",
		authorize:        [][2]string{{"access_type", "offline"}, {"prompt", "consent"}},
		expiryRequired:   true,
		maxLifetime:      maxAntigravityLifetime,
		refused:          googleRefusal,
	},
	{
		Grant:        GrantChatGPT,
		Label:        "ChatGPT",
		AuthorizeURL: ChatGPTAuthorizeURL,
		TokenURL:     ChatGPTTokenURL,
		ClientID:     ChatGPTClientID,
		RedirectURI:  ChatGPTRedirectURI,
		Scopes:       ChatGPTScopes,
		Callback:     CallbackLoopback,
		issuer:       "ChatGPT",
		authorize:    [][2]string{{"id_token_add_organizations", "true"}, {"codex_cli_simplified_flow", "true"}, {"originator", "codex_cli_rs"}, {"prompt", "login"}},
		maxLifetime:  maxGenericLifetime,
		identify:     identifyChatGPT,
		account:      chatGPTAccount,
	},
}

func init() {
	for _, p := range pinnedProviders {
		registerGrant(pinnedGrant{p})
	}
}

func PinnedProvider(grant string) (Provider, bool) {
	for _, p := range pinnedProviders {
		if p.Grant == grant {
			return p, true
		}
	}
	return Provider{}, false
}

func PinnedProviders() []Provider {
	return append([]Provider(nil), pinnedProviders[:]...)
}

func (p Provider) Pinned(cfg Config) bool {
	return cfg.Grant == p.Grant && cfg.TokenURL == p.TokenURL && cfg.ClientID == p.ClientID && cfg.AuthorizeURL == p.AuthorizeURL && cfg.RedirectURI == p.RedirectURI && cfg.Scopes == p.Scopes
}

func (p Provider) AccountBound() bool { return p.account != nil }

func (p Provider) Redirect(port int) string {
	if port == 0 || !p.PortableRedirect {
		return p.RedirectURI
	}
	u, err := url.Parse(p.RedirectURI)
	if err != nil {
		return p.RedirectURI
	}
	u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	return u.String()
}

func (p Provider) Authorize(pkce PKCE, state string, port int) string {
	return authorizeURL(p.AuthorizeURL, p.ClientID, p.Redirect(port), p.Scopes, pkce, state, p.authorize)
}

func (p Provider) CallbackCode(returned, state string, port int) (string, error) {
	switch p.Callback {
	case CallbackPasteCode:
		return PastedCode(returned, state)
	case CallbackPasteAddress:
		return AddressCode(returned, state, p.Redirect(port))
	}
	return returned, nil
}

func (p Provider) Endpoint(port int, clientSecretFile string) TokenEndpoint {
	if !p.ClientSecret {
		clientSecretFile = ""
	}
	return TokenEndpoint{name: p.issuer, url: p.TokenURL, clientID: p.ClientID, redirectURI: p.Redirect(port), secretFile: clientSecretFile, jsonCode: p.jsonCode, expiryRequired: p.expiryRequired, maxLifetime: p.maxLifetime, refused: p.refused, identify: p.identify}
}

type pinnedGrant struct{ p Provider }

func (g pinnedGrant) Name() string        { return g.p.Grant }
func (pinnedGrant) MintsOnRegister() bool { return false }

func (g pinnedGrant) Validate(cfg Config, tok Tokens) error {
	p := g.p
	if !p.Pinned(cfg) {
		return fmt.Errorf("%s: OAuth endpoints, client, callback and scopes must be pinned", p.Grant)
	}
	if !validTokenText(tok.AccessToken) || !validTokenText(tok.RefreshToken) || tok.ExpiresIn <= 0 || tok.ExpiresIn > p.maxLifetime {
		return fmt.Errorf("%s: complete token pair required", p.Grant)
	}
	if p.account != nil {
		account, err := p.account(tok.AccessToken)
		if err != nil || !ValidAccountID(tok.Metadata["account_id"]) || account != tok.Metadata["account_id"] {
			return fmt.Errorf("%s: token account metadata mismatch", p.Grant)
		}
	}
	return nil
}

func (g pinnedGrant) Mint(ctx context.Context, doer httpDoer, cfg Config, durable string) (Tokens, error) {
	if !g.p.Pinned(cfg) || durable == "" {
		return Tokens{}, fmt.Errorf("%w: invalid %s credential configuration", ErrRefreshPermanent, g.p.Label)
	}
	return g.p.Endpoint(0, cfg.ClientSecretFile).refresh(ctx, doer, durable)
}

package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const maxTokenAnswer = 1 << 20

const maxGenericLifetime = 366 * 24 * 60 * 60

type TokenEndpoint struct {
	name           string
	url            string
	clientID       string
	redirectURI    string
	secretFile     string
	jsonCode       bool
	expiryRequired bool
	maxLifetime    int
	generic        bool
	refused        func(status int, header http.Header, raw []byte) error
	identify       func(access, id string, tok *Tokens) error
}

func AnthropicEndpoint() TokenEndpoint {
	return TokenEndpoint{name: "Anthropic", url: AnthropicTokenURL, clientID: AnthropicClientID, redirectURI: AnthropicRedirectURI, jsonCode: true, expiryRequired: true, maxLifetime: maxAnthropicLifetime}
}

func AntigravityEndpoint(redirectURI, clientSecretFile string) TokenEndpoint {
	return TokenEndpoint{name: "Google", url: AntigravityTokenURL, clientID: AntigravityClientID, redirectURI: redirectURI, secretFile: clientSecretFile, expiryRequired: true, maxLifetime: maxAntigravityLifetime, refused: googleRefusal}
}

func ChatGPTEndpoint() TokenEndpoint {
	return TokenEndpoint{name: "ChatGPT", url: ChatGPTTokenURL, clientID: ChatGPTClientID, redirectURI: ChatGPTRedirectURI, maxLifetime: maxGenericLifetime, identify: identifyChatGPT}
}

func GenericEndpoint(tokenURL, clientID, redirectURI string) TokenEndpoint {
	return TokenEndpoint{url: tokenURL, clientID: clientID, redirectURI: redirectURI, jsonCode: true, maxLifetime: maxGenericLifetime, generic: true}
}

func (e TokenEndpoint) ExchangeCode(ctx context.Context, doer httpDoer, code, state, verifier string) (Tokens, error) {
	fields := url.Values{"grant_type": {"authorization_code"}, "client_id": {e.clientID}, "code": {code}, "redirect_uri": {e.redirectURI}, "code_verifier": {verifier}}
	if e.jsonCode {
		fields.Set("state", state)
		body := map[string]string{}
		for k := range fields {
			body[k] = fields.Get(k)
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return Tokens{}, fmt.Errorf("%w: cannot build %s request", ErrRefreshTransient, e.what())
		}
		return e.request(ctx, doer, "application/json", raw, "", code, verifier, state)
	}
	if err := withClientSecret(fields, e.secretFile); err != nil {
		return Tokens{}, err
	}
	return e.request(ctx, doer, "application/x-www-form-urlencoded", []byte(fields.Encode()), "", code, verifier, state)
}

func (e TokenEndpoint) refresh(ctx context.Context, doer httpDoer, durable string) (Tokens, error) {
	fields := url.Values{"grant_type": {"refresh_token"}, "client_id": {e.clientID}, "refresh_token": {durable}}
	if err := withClientSecret(fields, e.secretFile); err != nil {
		return Tokens{}, err
	}
	return e.request(ctx, doer, "application/x-www-form-urlencoded", []byte(fields.Encode()), durable, durable)
}

func (e TokenEndpoint) what() string {
	if e.name == "" {
		return "token"
	}
	return e.name + " token"
}

func (e TokenEndpoint) request(ctx context.Context, doer httpDoer, contentType string, body []byte, previous string, secrets ...string) (Tokens, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		return Tokens{}, fmt.Errorf("%w: cannot build %s request", ErrRefreshTransient, e.what())
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	client, err := e.redirectRefusing(doer)
	if err != nil {
		return Tokens{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		if e.generic {
			return Tokens{}, fmt.Errorf("%w: token endpoint unreachable: %v", ErrRefreshTransient, err)
		}
		return Tokens{}, fmt.Errorf("%w: %s service unreachable", ErrRefreshTransient, e.what())
	}
	defer resp.Body.Close()
	raw, err := readTokenAnswer(resp.Body)
	if err != nil {
		return Tokens{}, fmt.Errorf("%w: invalid %s response", ErrRefreshTransient, e.what())
	}
	if resp.StatusCode != http.StatusOK {
		return Tokens{}, e.refusal(resp.StatusCode, resp.Header, raw, secrets)
	}
	return e.accept(raw, previous)
}

func readTokenAnswer(body io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxTokenAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxTokenAnswer {
		return nil, errors.New("token answer over 1 MiB")
	}
	return raw, nil
}

func (e TokenEndpoint) redirectRefusing(doer httpDoer) (httpDoer, error) {
	if client, ok := refusingRedirects(doer); ok {
		return client, nil
	}
	return nil, fmt.Errorf("%w: no client that refuses redirects for the %s request", ErrRefreshTransient, e.what())
}

func (e TokenEndpoint) refusal(status int, header http.Header, raw []byte, secrets []string) error {
	switch {
	case e.refused != nil:
		return e.refused(status, header, raw)
	case e.generic:
		return fmt.Errorf("%w: token endpoint %d: %s", classifyRefusal(status, header, raw), status, EndpointDetail(raw, secrets...))
	}
	return fmt.Errorf("%w: %s request refused (HTTP %d)", classifyRefusal(status, header, raw), e.what(), status)
}

func (e TokenEndpoint) accept(raw []byte, previous string) (Tokens, error) {
	var doc struct {
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
		ID        string `json:"id_token"`
		Type      string `json:"token_type"`
		ExpiresIn *int   `json:"expires_in"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return Tokens{}, fmt.Errorf("%w: invalid %s response", ErrRefreshTransient, e.what())
	}
	if doc.Access == "" {
		return Tokens{}, fmt.Errorf("%w: incomplete %s response", ErrRefreshPermanent, e.what())
	}
	if doc.Type != "" && !strings.EqualFold(doc.Type, "bearer") {
		return Tokens{}, fmt.Errorf("%w: the %s response is not a bearer token", ErrRefreshPermanent, e.what())
	}
	if doc.Refresh == "" {
		doc.Refresh = previous
	}
	if doc.Refresh == "" {
		return Tokens{}, fmt.Errorf("%w: no refresh token in the %s response", ErrRefreshPermanent, e.what())
	}
	if !validTokenText(doc.Access) || !validTokenText(doc.Refresh) {
		return Tokens{}, fmt.Errorf("%w: invalid %s response", ErrRefreshTransient, e.what())
	}
	tok := Tokens{AccessToken: doc.Access, RefreshToken: doc.Refresh}
	if doc.ExpiresIn != nil {
		if *doc.ExpiresIn <= 0 {
			return Tokens{}, fmt.Errorf("%w: the %s response is already expired", ErrRefreshTransient, e.what())
		}
		tok.ExpiresIn = *doc.ExpiresIn
	} else if e.expiryRequired {
		return Tokens{}, fmt.Errorf("%w: invalid %s response", ErrRefreshTransient, e.what())
	}
	if err := e.withinLifetime(tok); err != nil {
		return Tokens{}, err
	}
	if e.identify != nil {
		if err := e.identify(doc.Access, doc.ID, &tok); err != nil {
			return Tokens{}, err
		}
		if err := e.withinLifetime(tok); err != nil {
			return Tokens{}, err
		}
	}
	return tok, nil
}

func (e TokenEndpoint) withinLifetime(tok Tokens) error {
	if tok.ExpiresIn > e.maxLifetime {
		return fmt.Errorf("%w: the %s response outlives any token this provider issues", ErrRefreshTransient, e.what())
	}
	return nil
}

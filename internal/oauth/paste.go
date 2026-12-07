package oauth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

var (
	ErrPastedShape        = errors.New("expected code#state")
	ErrPastedForeignState = errors.New("the pasted state is not this login's")
)

func Nonce() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func PastedCode(pasted, state string) (string, error) {
	code, echoed, found := strings.Cut(strings.TrimSpace(pasted), "#")
	if !found || code == "" || echoed == "" || strings.ContainsAny(code+echoed, " \t\r\n\x00#") {
		return "", ErrPastedShape
	}
	if state == "" || subtle.ConstantTimeCompare([]byte(echoed), []byte(state)) != 1 {
		return "", ErrPastedForeignState
	}
	return code, nil
}

func PasteAuthorizeURL(endpoint, clientID, redirectURI, scopes string, pkce PKCE, state string) string {
	return authorizeURL(endpoint, clientID, redirectURI, scopes, pkce, state, [][2]string{{"code", "true"}})
}

func authorizeURL(endpoint, clientID, redirectURI, scopes string, pkce PKCE, state string, extra [][2]string) string {
	q := url.Values{
		"client_id":             {clientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {scopes},
		"code_challenge":        {pkce.Challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
	}
	for _, kv := range extra {
		q.Set(kv[0], kv[1])
	}
	return endpoint + "?" + q.Encode()
}

func AddressCode(pasted, state, redirect string) (string, error) {
	refused := fmt.Errorf("expected this login's %s address with its state and code", redirect)
	pasted = strings.TrimSpace(pasted)
	if len(pasted) == 0 || len(pasted) > 4096 || strings.ContainsAny(pasted, " \t\r\n\x00") {
		return "", refused
	}
	u, err := url.Parse(pasted)
	if err != nil || u.User != nil || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" {
		return "", refused
	}
	if u.Scheme+"://"+u.Host+u.Path != redirect {
		return "", refused
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has("error") || len(q["state"]) != 1 || len(q["code"]) != 1 {
		return "", refused
	}
	code := q.Get("code")
	if code == "" || len(code) > 2048 || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		return "", refused
	}
	for _, c := range []byte(code) {
		if c <= 32 || c >= 127 {
			return "", refused
		}
	}
	return code, nil
}

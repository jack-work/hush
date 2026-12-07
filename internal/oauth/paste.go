package oauth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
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
	q := url.Values{
		"code":                  {"true"},
		"client_id":             {clientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {scopes},
		"code_challenge":        {pkce.Challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
	}
	return endpoint + "?" + q.Encode()
}

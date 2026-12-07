package oauth

import (
	"crypto/sha256"
	"encoding/base64"
)

// PKCE holds a verifier/challenge pair for an OAuth authorization-code flow.
type PKCE struct {
	Verifier  string
	Challenge string
}

// GeneratePKCE creates a fresh 32-byte verifier and its S256 challenge.
func GeneratePKCE() (PKCE, error) {
	verifier, err := Nonce()
	if err != nil {
		return PKCE{}, err
	}
	hash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(hash[:])
	return PKCE{Verifier: verifier, Challenge: challenge}, nil
}

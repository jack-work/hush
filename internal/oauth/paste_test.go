package oauth

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestPastedCodeHoldsTheStateToThisLogin(t *testing.T) {
	const state = "state-4f1c9a7e2b"
	for _, tc := range []struct {
		pasted string
		want   error
	}{
		{"code-77a1#" + state, nil},
		{"  code-77a1#" + state + "\n", nil},
		{"code-77a1#state-other", ErrPastedForeignState},
		{"code-77a1#" + state + "x", ErrPastedForeignState},
		{"code-77a1", ErrPastedShape},
		{"#" + state, ErrPastedShape},
		{"code-77a1#", ErrPastedShape},
		{"code 77a1#" + state, ErrPastedShape},
		{"code-77a1#" + state + "#more", ErrPastedShape},
		{"code\x0077a1#" + state, ErrPastedShape},
	} {
		code, err := PastedCode(tc.pasted, state)
		if !errors.Is(err, tc.want) {
			t.Errorf("PastedCode(%q) = %q, %v; want %v", tc.pasted, code, err, tc.want)
		}
		if tc.want == nil && code != "code-77a1" {
			t.Errorf("PastedCode(%q) = %q", tc.pasted, code)
		}
	}
	if _, err := PastedCode("code-77a1#", ""); err == nil {
		t.Error("an empty expected state matched")
	}
}

func TestPasteAuthorizeURLNeverCarriesTheVerifier(t *testing.T) {
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	state, err := Nonce()
	if err != nil {
		t.Fatal(err)
	}
	raw := PasteAuthorizeURL("https://issuer.invalid/authorize", "client-1", "https://issuer.invalid/cb", "read", pkce, state)
	if strings.Contains(raw, pkce.Verifier) {
		t.Fatalf("authorize URL carries the verifier: %s", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); q.Get("state") != state || q.Get("code_challenge") != pkce.Challenge || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize query %v", q)
	}
}

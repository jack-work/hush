package cli

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/jack-work/hush/internal/oauth"
)

// A failed code exchange is printed to the terminal, and a login run inside an
// aria's pty would put that line in its transcript: it must not echo the code.
func TestAFailedCodeExchangeDoesNotEchoTheRequest(t *testing.T) {
	const code, verifier, state = "code-0123456789abcdefghij", "verifier-0123456789abcdefghij0123456789", "state-0123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"rejected ` + code + ` ` + verifier + `","echo":` + string(body) + `}`))
	}))
	defer srv.Close()

	_, err := exchangeCode(srv.URL, "client-1", code, state, "http://localhost/cb", verifier)
	if err == nil {
		t.Fatal("exchange succeeded against a refusing endpoint")
	}
	for _, secret := range []string{code, verifier, state} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error echoes %q: %v", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("error lost the RFC 6749 code: %v", err)
	}
}

type pasteAfterPrompt struct {
	out   *strings.Builder
	paste func(state string) string
	done  bool
}

func (p *pasteAfterPrompt) Read(b []byte) (int, error) {
	if p.done {
		return 0, io.EOF
	}
	p.done = true
	u, err := url.Parse(strings.Fields(p.out.String())[4])
	if err != nil {
		return 0, err
	}
	return copy(b, p.paste(u.Query().Get("state"))+"\n"), nil
}

func readTestLogin(t *testing.T, paste func(state string) string) (pastedLogin, string, string, error) {
	t.Helper()
	out := &strings.Builder{}
	opened := ""
	login, err := readPastedLogin(bufio.NewReader(&pasteAfterPrompt{out: out, paste: paste}), out, func(u string) { opened = u }, "https://issuer.invalid/authorize", "client-1", "https://issuer.invalid/cb", "read")
	return login, out.String(), opened, err
}

func TestPastedLoginRefusesAStateFromAnotherLogin(t *testing.T) {
	_, _, _, err := readTestLogin(t, func(string) string { return "code-1#state-from-elsewhere" })
	if !errors.Is(err, oauth.ErrPastedForeignState) {
		t.Fatalf("a foreign state got %v", err)
	}
	_, _, _, err = readTestLogin(t, func(string) string { return "code-1" })
	if !errors.Is(err, oauth.ErrPastedShape) {
		t.Fatalf("a bare code got %v", err)
	}
}

func TestPastedLoginNeverPutsTheVerifierInTheAuthorizeURL(t *testing.T) {
	login, printed, opened, err := readTestLogin(t, func(state string) string { return "code-1#" + state })
	if err != nil {
		t.Fatal(err)
	}
	if login.code != "code-1" || login.verifier == "" || login.state == "" || login.state == login.verifier {
		t.Fatalf("login %+v", login)
	}
	if strings.Contains(printed, login.verifier) || strings.Contains(opened, login.verifier) {
		t.Fatalf("the verifier left the process before the token request: %s", printed)
	}
	if !strings.Contains(opened, "state="+login.state) {
		t.Fatalf("opened %s", opened)
	}
}

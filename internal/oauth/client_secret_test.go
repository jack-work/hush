//go:build unix

package oauth

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeClientSecret = "test-secret-CANARY"

func clientSecretFile(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client-secret")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTheClientSecretFileIsOneBoundedPrivateLine(t *testing.T) {
	for _, body := range []string{fakeClientSecret, fakeClientSecret + "\n", fakeClientSecret + "\r\n"} {
		got, err := ReadClientSecret(clientSecretFile(t, body, 0o400))
		if err != nil || got != fakeClientSecret {
			t.Fatalf("%q read as %q %v", body, got, err)
		}
	}
	if got, err := ReadClientSecret(clientSecretFile(t, fakeClientSecret, 0o440)); err != nil || got != fakeClientSecret {
		t.Fatalf("a systemd credential's 0440 was refused: %v", err)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	os.Symlink(clientSecretFile(t, fakeClientSecret, 0o400), link)
	for name, path := range map[string]string{
		"world readable": clientSecretFile(t, fakeClientSecret, 0o644),
		"group writable": clientSecretFile(t, fakeClientSecret, 0o460),
		"empty":          clientSecretFile(t, "\n", 0o400),
		"two lines":      clientSecretFile(t, fakeClientSecret+"\nmore", 0o400),
		"space":          clientSecretFile(t, "test secret CANARY", 0o400),
		"too long":       clientSecretFile(t, strings.Repeat("s", 1025)+"CANARY", 0o400),
		"symlink":        link,
		"directory":      dir,
		"missing":        filepath.Join(dir, "missing"),
		"relative":       "client-secret",
	} {
		_, err := ReadClientSecret(path)
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		if strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), "test secret") {
			t.Fatalf("%s: the refusal carries the value: %v", name, err)
		}
	}
}

func TestTheClientSecretRidesTheExchangeAndTheRefreshAndNoErrorOrLogCarriesIt(t *testing.T) {
	path := clientSecretFile(t, fakeClientSecret+"\n", 0o400)
	var forms []url.Values
	fail := false
	client := antigravityEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		forms = append(forms, r.Form)
		if fail {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"Unauthorized client_secret `+fakeClientSecret+`"}`)
			return
		}
		fmt.Fprint(w, `{"access_token":"ya29.first","refresh_token":"1//first","expires_in":3599}`)
	})
	if _, err := AntigravityEndpoint(AntigravityRedirect(8085), path).ExchangeCode(context.Background(), client, "the-code", "", "v"); err != nil {
		t.Fatal(err)
	}
	cfg := antigravityConfig()
	cfg.ClientSecretFile = path
	if _, err := (antigravityGrant{}).Mint(context.Background(), client, cfg, "1//first"); err != nil {
		t.Fatal(err)
	}
	if forms[0].Get("client_secret") != fakeClientSecret || forms[1].Get("client_secret") != fakeClientSecret || forms[0].Get("redirect_uri") != "http://127.0.0.1:8085/oauth2callback" {
		t.Fatalf("forms %v", forms)
	}
	if _, err := AntigravityEndpoint(AntigravityRedirectURI, "").ExchangeCode(context.Background(), client, "c", "", "v"); err != nil || forms[2].Has("client_secret") {
		t.Fatalf("no secret file must keep today's secretless exchange: %v %v", err, forms[2])
	}
	fail = true
	var logs bytes.Buffer
	m := NewManager(t.TempDir(), nil, nil, log.New(&logs, "", 0))
	m.SetClientSecretFile("gemini", path)
	if got := m.withClientSecretFile(antigravityConfig()); got.ClientSecretFile != path {
		t.Fatalf("the manager did not hand the secret file to the grant: %+v", got)
	}
	_, exchangeErr := AntigravityEndpoint(AntigravityRedirectURI, path).ExchangeCode(context.Background(), client, "c", "", "v")
	_, refreshErr := (antigravityGrant{}).Mint(context.Background(), client, cfg, "1//first")
	for _, err := range []error{exchangeErr, refreshErr} {
		if err == nil || strings.Contains(err.Error(), fakeClientSecret) || strings.Contains(err.Error(), "CANARY") {
			t.Fatalf("failure text %v", err)
		}
	}
	if strings.Contains(logs.String(), "CANARY") {
		t.Fatalf("the log carries the secret: %s", logs.String())
	}
	self, _ := os.ReadFile("/proc/self/cmdline")
	if bytes.Contains(self, []byte(fakeClientSecret)) || strings.Contains(strings.Join(os.Environ(), "\n"), fakeClientSecret) {
		t.Fatal("the secret reached argv or the environment")
	}
}

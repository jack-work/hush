package unlock

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jack-work/hush/config"
)

func credentialCfg(name string) config.UnlockConfig {
	return config.UnlockConfig{Method: "credential", Credential: name}
}

func loadedCredential(t *testing.T, name, content string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
}

func credentialPassphrase(t *testing.T, name string) ([]byte, error) {
	t.Helper()
	u, err := New(credentialCfg(name), Hooks{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return u.Passphrase(context.Background())
}

func TestCredentialReadsTheLoadedCredentialWithoutItsNewline(t *testing.T) {
	loadedCredential(t, "hush.passphrase", "tangerine-sloop-41\n")
	got, err := credentialPassphrase(t, "hush.passphrase")
	if err != nil || string(got) != "tangerine-sloop-41" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestCredentialWithoutNewlineIsTakenAsIs(t *testing.T) {
	loadedCredential(t, "hush.passphrase", "tangerine-sloop-41")
	got, err := credentialPassphrase(t, "hush.passphrase")
	if err != nil || string(got) != "tangerine-sloop-41" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestCredentialOutsideAUnitSaysSo(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	_, err := credentialPassphrase(t, "hush.passphrase")
	if err == nil || !strings.Contains(err.Error(), "CREDENTIALS_DIRECTORY") {
		t.Fatalf("err = %v", err)
	}
}

func TestCredentialNotLoadedNamesTheSealedFile(t *testing.T) {
	loadedCredential(t, "other", "x")
	_, err := credentialPassphrase(t, "hush.passphrase")
	if err == nil || !strings.Contains(err.Error(), "not loaded") {
		t.Fatalf("err = %v", err)
	}
}

func TestCredentialEmptyIsRefused(t *testing.T) {
	loadedCredential(t, "hush.passphrase", "\n")
	if _, err := credentialPassphrase(t, "hush.passphrase"); err == nil {
		t.Fatal("an empty credential was used as a passphrase")
	}
}

func TestCredentialNameMustNotBeAPath(t *testing.T) {
	loadedCredential(t, "hush.passphrase", "x")
	for _, name := range []string{"", "../hush.passphrase", "sub/hush.passphrase", "/etc/passwd", ".."} {
		if _, err := credentialPassphrase(t, name); err == nil {
			t.Errorf("credential name %q was accepted", name)
		}
	}
}

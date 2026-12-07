package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/identity"
	"github.com/jack-work/hush/internal/oskeyring"
)

func TestKeyringSetChecksThePassphraseAgainstTheIdentity(t *testing.T) {
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity.age")
	if err := identity.EncryptToFile([]byte(key.String()+"\n"), path, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	saved := cfg
	t.Cleanup(func() { cfg = saved })
	cfg = &config.Config{IdentityFile: path}

	right := []byte("correct horse battery")
	if err := passphraseUnlocksIdentity(right); err != nil {
		t.Fatalf("the right passphrase was refused: %v", err)
	}
	if string(right) != "correct horse battery" {
		t.Fatal("checking the passphrase wiped the caller's copy, which keyring set still has to store")
	}
	if err := passphraseUnlocksIdentity([]byte("correct horse battry")); err == nil {
		t.Fatal("a typo was accepted and would have been stored")
	}

	cfg = &config.Config{IdentityFile: filepath.Join(t.TempDir(), "absent.age")}
	if err := passphraseUnlocksIdentity(right); err == nil {
		t.Fatal("a passphrase was accepted with no identity to check it against")
	}
}

func TestKeyringCheckExitCodes(t *testing.T) {
	want := map[oskeyring.Presence]int{
		oskeyring.Present:     0,
		oskeyring.Missing:     3,
		oskeyring.Locked:      4,
		oskeyring.Unavailable: 5,
	}
	for p, code := range want {
		if got := keyringCheckExit(p); got != code {
			t.Errorf("%s exits %d, want %d", p, got, code)
		}
	}
}

func TestAgentUnlocksFromALoadedSystemdCredential(t *testing.T) {
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity.age")
	if err := identity.EncryptToFile([]byte(key.String()+"\n"), path, "lantern quay 9"); err != nil {
		t.Fatal(err)
	}
	creds := t.TempDir()
	if err := os.WriteFile(filepath.Join(creds, "hush.passphrase"), []byte("lantern quay 9"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	saved := cfg
	t.Cleanup(func() { cfg = saved })
	cfg = &config.Config{IdentityFile: path, Unlock: config.UnlockConfig{Method: "credential", Credential: "hush.passphrase"}}

	id, err := promptAndUnlock(context.Background(), path)
	if err != nil {
		t.Fatalf("unlock from the credential: %v", err)
	}
	id.Zero()

	if err := os.Chmod(filepath.Join(creds, "hush.passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(creds, "hush.passphrase"), []byte("lantern quay 8"), 0o400); err != nil {
		t.Fatal(err)
	}
	_, err = promptAndUnlock(context.Background(), path)
	if err == nil {
		t.Fatal("a wrong sealed passphrase unlocked the identity")
	}
	if hint := unlockHint(err); !strings.Contains(hint, "systemd credential") {
		t.Fatalf("hint for a wrong credential = %q", hint)
	}
}

package unlock

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/oskeyring"
)

func autoCfg(svc, acct string) config.UnlockConfig {
	return config.UnlockConfig{
		Method: "auto",
		Keyring: config.KeyringConfig{
			Service: svc,
			Account: acct,
		},
	}
}

func TestAutoUnlocker_KeyringHitIsSilent(t *testing.T) {
	const svc, acct, pp = "hush-auto-test-hit", "default", "stored-pass"
	seed(t, useMemoryKeyring(t), svc, acct, pp)

	u, err := New(autoCfg(svc, acct), Hooks{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := u.Passphrase(context.Background())
	if err != nil {
		t.Fatalf("Passphrase: %v", err)
	}
	if string(got) != pp {
		t.Fatalf("got %q, want %q", got, pp)
	}
}

func TestAutoUnlocker_EmptyServiceErrors(t *testing.T) {
	u, _ := New(autoCfg("", "default"), Hooks{})
	if _, err := u.Passphrase(context.Background()); err == nil {
		t.Fatal("expected error for empty service")
	}
}

func TestAutoUnlocker_EmptyAccountErrors(t *testing.T) {
	u, _ := New(autoCfg("svc", ""), Hooks{})
	if _, err := u.Passphrase(context.Background()); err == nil {
		t.Fatal("expected error for empty account")
	}
}

// verifyOnly accepts exactly one passphrase.
func verifyOnly(want string) func([]byte) error {
	return func(pp []byte) error {
		if string(pp) != want {
			return errors.New("incorrect passphrase")
		}
		return nil
	}
}

func promptWith(pp string) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) { return []byte(pp), nil }
}

func TestAutoUnlocker_MissPromptsVerifiesStores(t *testing.T) {
	const svc, acct = "hush-auto-test-miss", "default"
	kr := useMemoryKeyring(t)

	u, _ := New(autoCfg(svc, acct), Hooks{
		Verify: verifyOnly("good"),
		Prompt: promptWith("good"),
	})
	got, err := u.Passphrase(context.Background())
	if err != nil {
		t.Fatalf("Passphrase: %v", err)
	}
	if string(got) != "good" {
		t.Fatalf("got %q, want %q", got, "good")
	}
	if v, err := kr.Memory.Get(svc, acct); err != nil || v != "good" {
		t.Fatalf("keyring after store: %q, %v", v, err)
	}
}

func TestAutoUnlocker_UnverifiedPromptIsNotPersisted(t *testing.T) {
	const svc, acct = "hush-auto-test-junk", "default"
	kr := useMemoryKeyring(t)

	u, _ := New(autoCfg(svc, acct), Hooks{
		Verify: verifyOnly("good"),
		Prompt: promptWith("j"), // a stray byte off an unattended terminal
	})
	if _, err := u.Passphrase(context.Background()); err == nil {
		t.Fatal("expected error for unverifiable passphrase")
	}
	if _, err := kr.Memory.Get(svc, acct); !errors.Is(err, oskeyring.ErrNotFound) {
		t.Fatalf("junk was persisted to the keyring: %v", err)
	}
}

func TestAutoUnlocker_StaleEntryReplacedOnlyByAVerifiedAnswer(t *testing.T) {
	const svc, acct = "hush-auto-test-stale", "default"
	kr := useMemoryKeyring(t)
	seed(t, kr, svc, acct, "j")

	u, _ := New(autoCfg(svc, acct), Hooks{
		Verify: verifyOnly("good"),
		Prompt: promptWith("good"),
	})
	got, err := u.Passphrase(context.Background())
	if err != nil {
		t.Fatalf("Passphrase: %v", err)
	}
	if string(got) != "good" {
		t.Fatalf("got %q, want %q", got, "good")
	}
	if v, err := kr.Memory.Get(svc, acct); err != nil || v != "good" {
		t.Fatalf("keyring after heal: %q, %v", v, err)
	}
	if n := kr.count("delete"); n != 0 {
		t.Fatalf("deleted the entry %d times; it should only be overwritten", n)
	}
}

// 12-06: the saved entry did not verify (the identity file was missing),
// nobody was there to ask, and auto.go deleted the owner's entry anyway.
func TestAutoUnlockerNeverDeletesAnEntryItCannotVerify(t *testing.T) {
	const svc, acct = "hush-auto-test-unattended", "default"
	kr := useMemoryKeyring(t)
	seed(t, kr, svc, acct, "saved")

	u, _ := New(autoCfg(svc, acct), Hooks{
		Verify: verifyOnly("good"),
		Prompt: func(context.Context) ([]byte, error) { return nil, errors.New("no terminal") },
	})
	_, err := u.Passphrase(context.Background())
	if !errors.Is(err, ErrSavedPassphraseRejected) {
		t.Fatalf("err = %v, want ErrSavedPassphraseRejected", err)
	}
	if v, gerr := kr.Memory.Get(svc, acct); gerr != nil || v != "saved" {
		t.Fatalf("entry after refusal: %q, %v; want it untouched", v, gerr)
	}
	if n := kr.count("delete") + kr.count("set"); n != 0 {
		t.Fatalf("%d writes to the keyring; want none", n)
	}
}

func TestAutoUnlockerKeepsTheEntryWhenTheAnswerIsWrongToo(t *testing.T) {
	const svc, acct = "hush-auto-test-wrong-twice", "default"
	kr := useMemoryKeyring(t)
	seed(t, kr, svc, acct, "saved")

	u, _ := New(autoCfg(svc, acct), Hooks{
		Verify: verifyOnly("good"),
		Prompt: promptWith("typo"),
	})
	if _, err := u.Passphrase(context.Background()); !errors.Is(err, ErrSavedPassphraseRejected) {
		t.Fatalf("err = %v, want ErrSavedPassphraseRejected", err)
	}
	if v, _ := kr.Memory.Get(svc, acct); v != "saved" {
		t.Fatalf("entry = %q; want it untouched", v)
	}
	if n := kr.count("delete") + kr.count("set"); n != 0 {
		t.Fatalf("%d writes to the keyring; want none", n)
	}
}

// A passphrase has nothing to unlock without an identity, so neither
// keyring backend may read the keyring (let alone judge the entry) when
// the identity file cannot be opened.
func TestKeyringBackendsDoNotTouchTheKeyringWithoutAnIdentity(t *testing.T) {
	for _, method := range []string{"auto", "keyring"} {
		t.Run(method, func(t *testing.T) {
			const svc, acct = "hush-auto-test-no-identity", "default"
			kr := useMemoryKeyring(t)
			seed(t, kr, svc, acct, "saved")
			missing := filepath.Join(t.TempDir(), "identity.age")

			cfg := autoCfg(svc, acct)
			cfg.Method = method
			u, _ := New(cfg, Hooks{
				IdentityFile: missing,
				Verify:       realVerify(missing),
				Prompt:       promptWith("good"),
			})
			_, err := u.Passphrase(context.Background())
			if !errors.Is(err, ErrIdentityUnreadable) {
				t.Fatalf("err = %v, want ErrIdentityUnreadable", err)
			}
			if n := kr.total(); n != 0 {
				t.Fatalf("%d keyring calls (%v); want none", n, kr.ops)
			}
			if v, _ := kr.Memory.Get(svc, acct); v != "saved" {
				t.Fatalf("entry = %q; want it untouched", v)
			}
		})
	}
}

// The built-in TTY prompt and the keyring-unreachable fallback remain
// gated by term.IsTerminal; those are covered manually via `hush up`
// in a clean dev shell.

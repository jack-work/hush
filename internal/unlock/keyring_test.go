package unlock

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/oskeyring"
)

type keyringOp struct{ verb, service, account string }

// recordingKeyring is the in-memory keyring with a log of what was asked
// of it, so a test can say "never deleted" or "never read".
type recordingKeyring struct {
	*oskeyring.Memory
	mu  sync.Mutex
	ops []keyringOp
}

func (r *recordingKeyring) note(verb, service, account string) {
	r.mu.Lock()
	r.ops = append(r.ops, keyringOp{verb, service, account})
	r.mu.Unlock()
}

func (r *recordingKeyring) Get(service, account string) (string, error) {
	r.note("get", service, account)
	return r.Memory.Get(service, account)
}

func (r *recordingKeyring) Set(service, account, value string) error {
	r.note("set", service, account)
	return r.Memory.Set(service, account, value)
}

func (r *recordingKeyring) Delete(service, account string) error {
	r.note("delete", service, account)
	return r.Memory.Delete(service, account)
}

func (r *recordingKeyring) count(verb string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, op := range r.ops {
		if op.verb == verb {
			n++
		}
	}
	return n
}

func (r *recordingKeyring) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ops)
}

func useMemoryKeyring(t *testing.T) *recordingKeyring {
	t.Helper()
	r := &recordingKeyring{Memory: oskeyring.NewMemory()}
	t.Cleanup(oskeyring.Use(r, time.Second))
	return r
}

func seed(t *testing.T, r *recordingKeyring, service, account, value string) {
	t.Helper()
	if err := r.Memory.Set(service, account, value); err != nil {
		t.Fatalf("seed keyring: %v", err)
	}
}

func keyringCfg(service, account string) config.UnlockConfig {
	return config.UnlockConfig{
		Method: "keyring",
		Keyring: config.KeyringConfig{
			Service: service,
			Account: account,
		},
	}
}

func TestKeyringUnlocker_RoundTrip(t *testing.T) {
	const svc, acct, pp = "hush-test", "default", "hunter2"
	seed(t, useMemoryKeyring(t), svc, acct, pp)

	u, err := New(keyringCfg(svc, acct), Hooks{})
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

func TestKeyringUnlocker_MissingEntryWrapsSentinel(t *testing.T) {
	useMemoryKeyring(t)
	u, _ := New(keyringCfg("hush-test", "nonexistent"), Hooks{})
	_, err := u.Passphrase(context.Background())
	if err == nil {
		t.Fatal("expected error for missing entry, got nil")
	}
	if !errors.Is(err, ErrKeyringEntryMissing) {
		t.Fatalf("expected ErrKeyringEntryMissing, got %v", err)
	}
}

func TestKeyringUnlocker_EmptyServiceIsError(t *testing.T) {
	u, _ := New(keyringCfg("", "default"), Hooks{})
	if _, err := u.Passphrase(context.Background()); err == nil {
		t.Fatal("expected error for empty service, got nil")
	}
}

func TestKeyringUnlocker_EmptyAccountIsError(t *testing.T) {
	u, _ := New(keyringCfg("hush-test", ""), Hooks{})
	if _, err := u.Passphrase(context.Background()); err == nil {
		t.Fatal("expected error for empty account, got nil")
	}
}

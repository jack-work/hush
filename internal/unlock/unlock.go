// Package unlock resolves the passphrase that decrypts the on-disk age
// identity at agent startup.
//
// Hush owns its own bootstrap by design: it's a secrets server in the
// Vault / 1Password Connect category, and the defining property of that
// category is that consuming applications don't know where secrets come
// from — they ask the server. The unlock-method choice lives here so
// every consumer (figaro, gws, brave, future things) gets the same UX
// for free.
//
// Today's backends are local-friendly: a TTY prompt (the default), the
// OS keyring (via the keyring sibling package), a generic external
// command, and a mode-0600 file. Future work may add cluster-friendly methods (kubernetes
// service-account JWT, OIDC, AWS IAM) without touching the Unlocker
// interface or the call sites.
package unlock

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/jack-work/hush/config"
)

// An Unlocker returns the passphrase bytes that decrypt the age
// identity. Callers are responsible for zeroing the returned slice as
// soon as the identity is unlocked.
//
// Implementations should respect ctx for cancellation and timeouts;
// the TTY backend, for example, will not honor cancellation while
// blocked on terminal input.
type Unlocker interface {
	// Passphrase returns the passphrase bytes. A typical caller looks
	// like:
	//
	//   pp, err := u.Passphrase(ctx)
	//   if err != nil { return err }
	//   id, err := identity.Unlock(file, pp)
	//   for i := range pp { pp[i] = 0 }
	//
	// The slice is allocated freshly per call; the Unlocker holds no
	// reference to it after returning.
	Passphrase(ctx context.Context) ([]byte, error)
}

// Hooks let the caller customize backend behavior. The zero value
// keeps the built-ins.
type Hooks struct {
	// Verify, when non-nil, must return nil iff pp decrypts the
	// identity. Backends that cache (keyring, auto) call it before
	// trusting or persisting a passphrase: auto never stores an
	// unverified one, and when a cached one stops verifying it asks,
	// replacing the entry only with an answer that verifies.
	//
	// The hook is handed a private copy and may consume it. That is
	// not a courtesy: identity.Unlock — the canonical implementation —
	// zeroes the passphrase it is given, so verifying in place would
	// hand the caller (and the keyring) a buffer of NUL bytes.
	Verify func(pp []byte) error
	// Prompt, when non-nil, replaces the built-in TTY prompt so the
	// consuming application can own the passphrase UX.
	Prompt func(ctx context.Context) ([]byte, error)
	// IdentityFile, when set, must be readable before a keyring backend
	// reads the keyring: a passphrase has nothing to unlock without it.
	IdentityFile string
}

// ErrIdentityUnreadable means the keyring was not consulted because the
// identity it would unlock cannot be read.
var ErrIdentityUnreadable = errors.New("identity not readable; the keyring was not consulted")

// ErrSavedPassphraseRejected means a passphrase saved in the keyring
// does not decrypt the identity. The entry is never deleted for it.
var ErrSavedPassphraseRejected = errors.New("the passphrase saved in the keyring does not unlock the identity")

// New constructs an Unlocker from the unlock section of the resolved
// hush config. An empty Method is treated as "passphrase" (TTY prompt),
// preserving today's default behavior.
//
// New does not perform any I/O; backends do their work in Passphrase.
// This makes it cheap to call from cmd.PersistentPreRun or library code
// that wants to validate config without actually unlocking.
func New(cfg config.UnlockConfig, hooks Hooks) (Unlocker, error) {
	switch cfg.Method {
	case "", "auto":
		return &autoUnlocker{
			service: cfg.Keyring.Service,
			account: cfg.Keyring.Account,
			hooks:   hooks,
		}, nil
	case "passphrase":
		if hooks.Prompt != nil {
			return promptFunc(hooks.Prompt), nil
		}
		return &passphraseUnlocker{}, nil
	case "keyring":
		return &keyringUnlocker{
			service: cfg.Keyring.Service,
			account: cfg.Keyring.Account,
			hooks:   hooks,
		}, nil
	case "exec":
		return &execUnlocker{argv: cfg.Exec}, nil
	case "file":
		return &fileUnlocker{path: cfg.File}, nil
	case "credential":
		return &credentialUnlocker{name: cfg.Credential}, nil
	default:
		return nil, fmt.Errorf("unknown unlock method %q (valid: auto, passphrase, keyring, exec, file, credential)", cfg.Method)
	}
}

func (h Hooks) identityReadable() error {
	if h.IdentityFile == "" {
		return nil
	}
	f, err := os.Open(h.IdentityFile)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIdentityUnreadable, err)
	}
	return f.Close()
}

// verify runs the Verify hook against a private copy of pp, so a
// destructive implementation cannot corrupt the passphrase the backend
// is about to return or persist. No hook means nothing to verify.
func (h Hooks) verify(pp []byte) error {
	if h.Verify == nil {
		return nil
	}
	cp := append([]byte(nil), pp...)
	defer wipe(cp)
	return h.Verify(cp)
}

type promptFunc func(ctx context.Context) ([]byte, error)

func (f promptFunc) Passphrase(ctx context.Context) ([]byte, error) { return f(ctx) }

package unlock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/jack-work/hush/internal/oskeyring"
)

// autoUnlocker is the friction-free default. It tries the OS keyring
// first; if no entry exists, prompts, verifies, stores the answer in
// the keyring, returns it. Subsequent invocations are silent.
//
// If the keyring is unavailable (no Secret Service on Linux, dbus
// missing, headless box) the backend falls back to a plain TTY prompt
// every startup and prints a one-time hint about installing a keyring
// provider or selecting a different unlock method.
//
// The (service, account) pair comes from [unlock.keyring] in hush.toml
// (see config for the defaults). When the embedded managed mode is in
// play, the service is typically the consuming app's name, so figaro's
// keyring entry is independent of, say, gws's.
//
// It never deletes an entry. One that does not verify is left in place
// and replaced only by a passphrase that does.
type autoUnlocker struct {
	service string
	account string
	hooks   Hooks
}

func (u *autoUnlocker) Passphrase(ctx context.Context) ([]byte, error) {
	if u.service == "" || u.account == "" {
		return nil, fmt.Errorf("unlock method 'auto' requires non-empty service and account")
	}
	if err := u.hooks.identityReadable(); err != nil {
		return nil, err
	}

	v, err := oskeyring.Get(u.service, u.account)
	switch {
	case err == nil && v != "":
		pp := []byte(v)
		verr := u.hooks.verify(pp)
		if verr == nil {
			return pp, nil
		}
		wipe(pp)
		return u.replaceRejected(ctx, verr)

	case errors.Is(err, oskeyring.ErrNotFound):
		return u.bootstrapViaKeyring(ctx)

	default:
		if errors.Is(err, oskeyring.ErrUnresponsive) {
			printKeyringUnresponsiveOnce(u.service, err)
			pp, perr := u.prompt(ctx)
			if perr != nil {
				return nil, fmt.Errorf("%w, and asking instead failed: %w", err, perr)
			}
			return pp, nil
		}
		printKeyringUnavailableOnce(err)
		return u.prompt(ctx)
	}
}

// replaceRejected handles a saved passphrase that does not decrypt the
// identity. Asking is the only way forward; with nobody to ask, the
// error names the entry and the entry stays.
func (u *autoUnlocker) replaceRejected(ctx context.Context, verr error) ([]byte, error) {
	fmt.Fprintf(os.Stderr, "[hush] the passphrase saved for %q does not unlock the identity (%v); asking instead, and leaving the saved one in place unless the answer unlocks it.\n", u.service, verr)
	pp, perr := u.prompt(ctx)
	if perr != nil {
		return nil, fmt.Errorf("%w (service=%q account=%q): %w; it was left in place, and asking instead failed: %w",
			ErrSavedPassphraseRejected, u.service, u.account, verr, perr)
	}
	if err := u.hooks.verify(pp); err != nil {
		wipe(pp)
		return nil, fmt.Errorf("%w (service=%q account=%q), and the passphrase given instead does not unlock it either: %w",
			ErrSavedPassphraseRejected, u.service, u.account, err)
	}
	if err := oskeyring.Set(u.service, u.account, string(pp)); err != nil {
		fmt.Fprintf(os.Stderr, "[hush] warning: couldn't replace the saved passphrase (%v). You'll be asked again next startup.\n", err)
		return pp, nil
	}
	fmt.Fprintln(os.Stderr, "[hush] replaced the saved passphrase with the one that unlocks the identity.")
	return pp, nil
}

func (u *autoUnlocker) prompt(ctx context.Context) ([]byte, error) {
	if u.hooks.Prompt != nil {
		return u.hooks.Prompt(ctx)
	}
	return (&passphraseUnlocker{}).Passphrase(ctx)
}

// bootstrapViaKeyring prompts the user for a passphrase, verifies it
// against the identity, stores it in the keyring, and returns it. Used
// on first run, when the keyring is reachable but empty. An unverified passphrase is never
// persisted: a stray byte read off an unattended terminal must not
// clobber a good entry.
func (u *autoUnlocker) bootstrapViaKeyring(ctx context.Context) ([]byte, error) {
	fmt.Fprintf(os.Stderr, "[hush] no passphrase saved for %q yet — prompting once, then saving to your OS keyring.\n", u.service)
	pp, err := u.prompt(ctx)
	if err != nil {
		return nil, err
	}
	if verr := u.hooks.verify(pp); verr != nil {
		wipe(pp)
		return nil, fmt.Errorf("passphrase does not decrypt the identity — not saving to keyring: %w", verr)
	}
	if err := oskeyring.Set(u.service, u.account, string(pp)); err != nil {
		// Don't fail the unlock just because the cache write failed —
		// the user can still proceed; we just won't be silent next time.
		fmt.Fprintf(os.Stderr, "[hush] warning: couldn't save passphrase to keyring (%v). You'll be prompted again next startup.\n", err)
		return pp, nil
	}
	fmt.Fprintln(os.Stderr, "[hush] saved to keyring — future startups will be silent.")
	return pp, nil
}

var keyringUnavailableHint sync.Once

func printKeyringUnavailableOnce(err error) {
	keyringUnavailableHint.Do(func() {
		fmt.Fprintf(os.Stderr, "[hush] no OS keyring available (%v). You'll be prompted for the passphrase on each startup.\n", err)
		fmt.Fprintln(os.Stderr, "[hush] To fix on Linux: install gnome-keyring or KWallet. Or set unlock.method = \"exec\" in hush.toml to use `pass`/`rbw`/etc.")
	})
}

var keyringUnresponsiveHint sync.Once

func printKeyringUnresponsiveOnce(service string, err error) {
	keyringUnresponsiveHint.Do(func() {
		fmt.Fprintf(os.Stderr, "[hush] %v while reading the passphrase for %q; asking for it instead.\n", err, service)
		fmt.Fprintln(os.Stderr, "[hush] The Secret Service (gnome-keyring-daemon or KWallet) is stuck; restarting it usually clears this.")
	})
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

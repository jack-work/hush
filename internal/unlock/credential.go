package unlock

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type credentialUnlocker struct {
	name string
}

func (u *credentialUnlocker) Passphrase(ctx context.Context) ([]byte, error) {
	if u.name == "" {
		return nil, fmt.Errorf("unlock method 'credential' requires unlock.credential (or HUSH_UNLOCK_CREDENTIAL) to name a systemd credential")
	}
	if u.name != filepath.Base(u.name) || strings.HasPrefix(u.name, ".") {
		return nil, fmt.Errorf("unlock credential %q must be a plain credential name, not a path", u.name)
	}
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return nil, fmt.Errorf("unlock method 'credential' runs only inside a systemd unit that loads %q (LoadCredentialEncrypted=%s:<sealed file>); CREDENTIALS_DIRECTORY is not set here", u.name, u.name)
	}
	out, err := os.ReadFile(filepath.Join(dir, u.name))
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("systemd credential %q is not loaded into this unit: is the sealed file in place, and does it unseal on this machine?", u.name)
	}
	if err != nil {
		return nil, fmt.Errorf("read systemd credential %q: %w", u.name, err)
	}
	out = stripOneNewline(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("systemd credential %q is empty", u.name)
	}
	return out, nil
}

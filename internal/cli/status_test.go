package cli

import (
	"strings"
	"testing"

	"github.com/jack-work/hush/config"
)

func TestDescribeUnlockNamesTheShippedDefault(t *testing.T) {
	dir := t.TempDir()
	loaded, err := config.LoadWithDirs(config.Dirs{ConfigDir: dir, StateDir: dir, RuntimeDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	got := describeUnlock(loaded.Unlock)
	if !strings.HasPrefix(got, "auto (service=") {
		t.Errorf("default config described as %q", got)
	}
}

func TestDescribeUnlock(t *testing.T) {
	keyring := config.KeyringConfig{Service: "svc", Account: "acct"}
	cases := map[string]struct {
		in   config.UnlockConfig
		want string
	}{
		"empty method is auto":  {config.UnlockConfig{Keyring: keyring}, `auto (service="svc" account="acct")`},
		"auto":                  {config.UnlockConfig{Method: "auto", Keyring: keyring}, `auto (service="svc" account="acct")`},
		"passphrase":            {config.UnlockConfig{Method: "passphrase"}, "passphrase (TTY prompt)"},
		"keyring":               {config.UnlockConfig{Method: "keyring", Keyring: keyring}, `keyring (service="svc" account="acct")`},
		"exec":                  {config.UnlockConfig{Method: "exec", Exec: []string{"pass", "show", "x"}}, "exec [pass show x]"},
		"file":                  {config.UnlockConfig{Method: "file", File: "/p"}, "file /p"},
		"file without a path":   {config.UnlockConfig{Method: "file"}, "file (path not set: misconfigured)"},
		"a method nobody knows": {config.UnlockConfig{Method: "tpm"}, "tpm (unknown method)"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := describeUnlock(c.in); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

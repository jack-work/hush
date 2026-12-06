//go:build !windows

package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
)

// defaultConfigDir is the XDG-style config location when neither
// HUSH_CONFIG_DIR nor XDG_CONFIG_HOME is set.
func defaultConfigDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve config dir: %w", err)
	}
	return filepath.Join(home, ".config", "hush"), nil
}

// defaultStateDir is the XDG-style state location when neither
// HUSH_STATE_DIR nor XDG_STATE_HOME is set.
func defaultStateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve state dir: %w", err)
	}
	return filepath.Join(home, ".local", "state", "hush"), nil
}

// homeConfigDir is <passwd home>/.config/hush: the config dir that keeps
// the "hush" keyring service. It reads the account database, not $HOME,
// so a relocated HOME is a relocated hush. Empty when unknown.
var homeConfigDir = func() string {
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		return ""
	}
	return filepath.Join(u.HomeDir, ".config", "hush")
}

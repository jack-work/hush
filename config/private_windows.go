//go:build windows

package config

import (
	"fmt"
	"os"
)

func tempRuntimeName(name string) string { return name }

func ensurePrivateRuntimeDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create runtime dir: %w", err)
	}
	return nil
}

func checkPrivateRuntimeDir(string, int) error { return nil }

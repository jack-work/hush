//go:build !windows

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func tempRuntimeName(name string) string {
	return fmt.Sprintf("%s-%d", name, os.Getuid())
}

func ensurePrivateRuntimeDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create runtime dir: %w", err)
	}
	return checkPrivateRuntimeDir(dir, os.Getuid())
}

func checkPrivateRuntimeDir(dir string, uid int) error {
	if err := checkPrivate(dir, uid, true); err != nil {
		return err
	}
	pid := filepath.Join(dir, "agent.pid")
	if _, err := os.Lstat(pid); err == nil {
		return checkPrivate(pid, uid, false)
	}
	return nil
}

func checkPrivate(path string, uid int, wantDir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("runtime path %s: %w", path, err)
	}
	if wantDir && !fi.IsDir() {
		return fmt.Errorf("runtime dir %s is not a directory (is it a symlink?): refusing to use it", path)
	}
	if !wantDir && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file: refusing to use it", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != uid {
		return fmt.Errorf("%s is owned by uid %d, not %d: refusing to use it", path, st.Uid, uid)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o, which others can use: refusing to use it", path, fi.Mode().Perm())
	}
	return nil
}

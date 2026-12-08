//go:build !windows

package client

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jack-work/hush/config"
)

func TestDefaultSocketIsInTheConfigRuntimeDirWithoutXDG(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("HUSH_RUNTIME_DIR", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	got, err := DefaultSocket()
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := config.ResolveRuntimeDir()
	if want := filepath.Join(dir, "agent.sock"); got != want {
		t.Fatalf("DefaultSocket %s, want %s", got, want)
	}
	if want := filepath.Join(tmp, "hush-"+strconv.Itoa(os.Getuid()), "agent.sock"); got != want {
		t.Fatalf("DefaultSocket %s does not name the user: want %s", got, want)
	}
}

func TestDefaultSocketRefusesAnOpenTempRuntimeDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("HUSH_RUNTIME_DIR", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	dir := filepath.Join(tmp, "hush-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultSocket(); err == nil {
		t.Fatal("a socket path in an open dir was returned as trustworthy")
	}
}

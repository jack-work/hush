//go:build !windows

package managed

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func fakeAgentIn(t *testing.T, dir string) {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
}

func TestAnExternalAgentInAnOpenTempRuntimeDirIsNotTrusted(t *testing.T) {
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
	fakeAgentIn(t, dir)
	if (&Hush{}).tryExternal() {
		t.Fatal("an agent answering in a directory others can use was taken for the user's own")
	}
}

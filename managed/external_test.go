//go:build !windows

package managed

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jack-work/hush/internal/peercred"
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
			go func() {
				buf := make([]byte, 4096)
				c.Read(buf)
				c.Write([]byte(`{"ok":true,"ttl_remaining":"1m0s"}` + "\n"))
				c.Close()
			}()
		}
	}()
}

func TestAnExternalAgentInAnOpenTempRuntimeDirIsNotTrusted(t *testing.T) {
	tmp, err := os.MkdirTemp("", "hm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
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

func TestAnEmbeddedClientRefusesAnOpenTempRuntimeDirBeforeItPings(t *testing.T) {
	tmp, err := os.MkdirTemp("", "hm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	t.Setenv("TMPDIR", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	dir := filepath.Join(tmp, "probe-hush-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	fakeAgentIn(t, dir)
	if _, err := New(Options{AppName: "probe"}); err == nil {
		t.Fatal("an embedded client was built on a directory others can write")
	}
}

func TestAnEmbeddedStartRechecksTheDirBeforeItPings(t *testing.T) {
	tmp, err := os.MkdirTemp("", "hm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	t.Setenv("TMPDIR", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	dir := filepath.Join(tmp, "probe-hush-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{AppName: "probe"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	fakeAgentIn(t, dir)
	if err := h.EnsureReady(); err == nil {
		t.Fatal("a start pinged an agent in a directory made open after the client was built")
	}
}

func TestAStartThatMeetsAForeignAgentNamesItInsteadOfSpawningAnother(t *testing.T) {
	tmp, err := os.MkdirTemp("", "hm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	t.Setenv("TMPDIR", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	dir := filepath.Join(tmp, "probe-hush-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{AppName: "probe"})
	if err != nil {
		t.Fatal(err)
	}
	fakeAgentIn(t, dir)
	own := peercred.OwnUID
	peercred.OwnUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { peercred.OwnUID = own })
	if err := h.EnsureReady(); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("a start that met a foreign agent did not name it: %v", err)
	}
}

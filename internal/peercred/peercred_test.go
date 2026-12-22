//go:build !windows

package peercred

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func listenShort(t *testing.T) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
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
	return ln, path
}

func TestAListenerRunByTheSameUserIsAccepted(t *testing.T) {
	_, path := listenShort(t)
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := CheckOwn(conn, path); err != nil {
		t.Fatalf("our own listener was refused: %v", err)
	}
}

func TestAListenerRunByAnotherUserIsRefused(t *testing.T) {
	_, path := listenShort(t)
	own := OwnUID
	OwnUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { OwnUID = own })
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	err = CheckOwn(conn, path)
	if err == nil || !strings.Contains(err.Error(), "run by uid") {
		t.Fatalf("a listener run by another uid was accepted: %v", err)
	}
}

func TestAConnectionWhosePeerCannotBeReadIsRefusedNotTrusted(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	err := CheckOwn(a, "pipe")
	if err == nil || !errors.Is(err, ErrUnknown) {
		t.Fatalf("a connection whose peer could not be read was accepted: %v", err)
	}
}

func TestTheRefusalOfAForeignListenerIsATypedError(t *testing.T) {
	_, path := listenShort(t)
	own := OwnUID
	OwnUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { OwnUID = own })
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := CheckOwn(conn, path); !errors.Is(err, ErrForeign) {
		t.Fatalf("got %v, want ErrForeign", err)
	}
}

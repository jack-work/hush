//go:build !windows

package client

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jack-work/hush/internal/peercred"
)

func TestAClientRefusesAPeerRunByAnotherUserBeforeSendingAnything(t *testing.T) {
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var received atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				n, _ := io.Copy(io.Discard, c)
				received.Add(n)
				c.Close()
			}()
		}
	}()
	own := peercred.OwnUID
	peercred.OwnUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { peercred.OwnUID = own })
	if err := NewWithSocket(sock).Ping(); err == nil {
		t.Fatal("a client talked to an agent run by another user")
	}
	time.Sleep(200 * time.Millisecond)
	if n := received.Load(); n != 0 {
		t.Fatalf("%d bytes reached a listener run by another user", n)
	}
}

func TestAForeignAgentIsNamedToTheCallerOfEncryptAndDecrypt(t *testing.T) {
	dir, err := os.MkdirTemp("", "cn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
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
	own := peercred.OwnUID
	peercred.OwnUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { peercred.OwnUID = own })
	c := NewWithSocket(sock)
	if _, err := c.Encrypt(map[string]string{"k": "v"}); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("Encrypt hid the reason behind 'ain't running': %v", err)
	}
	if _, err := c.Decrypt(map[string]string{"k": "v"}); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("Decrypt hid the reason behind 'ain't running': %v", err)
	}
}

func TestAnAgentThatIsNotThereIsStillTheOldMessage(t *testing.T) {
	c := NewWithSocket(filepath.Join(os.TempDir(), "hush-no-such-socket"))
	_, err := c.Encrypt(map[string]string{"k": "v"})
	if err == nil || errors.Is(err, peercred.ErrForeign) || !strings.Contains(err.Error(), "ain't running") {
		t.Fatalf("a missing agent did not say it is not running: %v", err)
	}
}

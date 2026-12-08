//go:build linux

package client

import (
	"errors"
	"os"
	"testing"

	"github.com/jack-work/hush/internal/peercred"
	"github.com/jack-work/hush/internal/peercred/peercredtest"
)

func TestForeignListenerHelperProcess(t *testing.T) { peercredtest.RunHelperIfAsked(t) }

func TestEveryVerbRefusesARealForeignListenerAndSendsNothing(t *testing.T) {
	path := peercredtest.StartListenerAsAnotherUser(t, "TestForeignListenerHelperProcess")
	c := NewWithSocket(path)
	if err := c.Ping(); !errors.Is(err, peercred.ErrForeign) {
		if err == nil || os.Getuid() == 0 {
			t.Skip("the listener did not end up as another user on this system")
		}
		t.Fatalf("Ping of a listener run by another user: %v", err)
	}
	if _, err := c.Encrypt(map[string]string{"k": "plaintext"}); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("Encrypt sent to a listener run by another user: %v", err)
	}
	if _, err := c.Decrypt(map[string]string{"k": "v"}); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("Decrypt sent to a listener run by another user: %v", err)
	}
}

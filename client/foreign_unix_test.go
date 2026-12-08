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
	path, want := peercredtest.StartListenerAsAnotherUser(t, "TestForeignListenerHelperProcess")
	if want == os.Getuid() {
		t.Fatalf("the listener is uid %d, the same as ours, although it was started in a user namespace", want)
	}
	c := NewWithSocket(path)
	if err := c.Ping(); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("Ping of a listener run by another user: %v", err)
	}
	if _, err := c.Encrypt(map[string]string{"k": "plaintext"}); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("Encrypt sent to a listener run by another user: %v", err)
	}
	if _, err := c.Decrypt(map[string]string{"k": "v"}); !errors.Is(err, peercred.ErrForeign) {
		t.Fatalf("Decrypt sent to a listener run by another user: %v", err)
	}
}

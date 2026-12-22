//go:build !windows

package agent

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jack-work/hush/internal/peercred"
)

func TestWaitingForAnAgentDoesNotAcceptOneRunByAnotherUser(t *testing.T) {
	dir, err := os.MkdirTemp("", "wp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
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
	if err := WaitForAgent(dir, 500*time.Millisecond); err != nil {
		t.Fatalf("an agent run by this user was not accepted: %v", err)
	}
	own := peercred.OwnUID
	peercred.OwnUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { peercred.OwnUID = own })
	if err := WaitForAgent(dir, 300*time.Millisecond); err == nil {
		t.Fatal("an agent run by another user was accepted as ready")
	}
}

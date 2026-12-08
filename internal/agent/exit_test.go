package agent

import (
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type exitRecorder struct {
	once sync.Once
	code chan int
}

func newExitRecorder() *exitRecorder { return &exitRecorder{code: make(chan int, 1)} }

func (e *exitRecorder) exit(code int) { e.once.Do(func() { e.code <- code }) }

func (e *exitRecorder) exited(within time.Duration) (int, bool) {
	select {
	case c := <-e.code:
		return c, true
	case <-time.After(within):
		return 0, false
	}
}

func TestAnAgentThatTakesTheLockButNeverListensExitsAtItsStartupDeadline(t *testing.T) {
	a := newTestAgent(t, t.TempDir(), t.TempDir())
	rec := newExitRecorder()
	release := make(chan struct{})
	a.startupDeadline = 200 * time.Millisecond
	a.exit = rec.exit
	a.bind = func() (net.Listener, error) { <-release; return nil, net.ErrClosed }
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	defer func() { close(release); <-done }()
	code, ok := rec.exited(5 * time.Second)
	if !ok {
		t.Fatal("an agent holding the lock with no listener never exited")
	}
	if code == 0 {
		t.Fatal("the startup deadline exit reported success")
	}
}

func TestAnAgentThatListensInTimeIsNotCutOffByTheStartupDeadline(t *testing.T) {
	a := newTestAgent(t, t.TempDir(), t.TempDir())
	rec := newExitRecorder()
	a.startupDeadline = 300 * time.Millisecond
	a.exit = rec.exit
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	waitForSocket(t, filepath.Join(a.runtimeDir, "agent.sock"))
	if _, exited := rec.exited(900 * time.Millisecond); exited {
		t.Fatal("an agent that was listening was cut off by the startup deadline")
	}
	a.closeListener()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestAnAgentWhoseDrainOutlastsTheCeilingExits(t *testing.T) {
	a := newTestAgent(t, t.TempDir(), t.TempDir())
	rec := newExitRecorder()
	release := make(chan struct{})
	a.drainCeiling = 200 * time.Millisecond
	a.exit = rec.exit
	a.drain = func() error { <-release; return nil }
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	waitForSocket(t, filepath.Join(a.runtimeDir, "agent.sock"))
	a.closeListener()
	defer func() { close(release); <-done }()
	code, ok := rec.exited(5 * time.Second)
	if !ok {
		t.Fatal("an agent whose drain never finished never exited")
	}
	if code == 0 {
		t.Fatal("the drain ceiling exit reported success")
	}
}

func TestAnAgentThatDrainsInTimeIsNotCutOffByTheCeiling(t *testing.T) {
	a := newTestAgent(t, t.TempDir(), t.TempDir())
	rec := newExitRecorder()
	a.drainCeiling = 300 * time.Millisecond
	a.exit = rec.exit
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	waitForSocket(t, filepath.Join(a.runtimeDir, "agent.sock"))
	a.closeListener()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if _, exited := rec.exited(600 * time.Millisecond); exited {
		t.Fatal("an agent that drained in time was cut off by the ceiling")
	}
}

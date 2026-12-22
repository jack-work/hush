package agent

import (
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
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
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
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
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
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
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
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

func TestTheAgentListensBeforeTheOAuthStoreStartsAndSurvivesASlowStart(t *testing.T) {
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
	rec := newExitRecorder()
	release := make(chan struct{})
	a.startupDeadline = 200 * time.Millisecond
	a.exit = rec.exit
	a.startOAuth = func() error { <-release; return nil }
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	waitForSocket(t, filepath.Join(a.runtimeDir, "agent.sock"))
	if _, exited := rec.exited(800 * time.Millisecond); exited {
		t.Fatal("an agent that was listening exited because its OAuth store was slow to start")
	}
	if err := statusRoundTrip(filepath.Join(a.runtimeDir, "agent.sock")); err != nil {
		t.Fatalf("the agent stopped answering while its OAuth store was starting: %v", err)
	}
	close(release)
	a.closeListener()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestAnOAuthRequestWaitsForTheStoreToStartInsteadOfFailing(t *testing.T) {
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
	release := make(chan struct{})
	a.startOAuth = func() error { <-release; return a.oauth.Start() }
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	sock := filepath.Join(a.runtimeDir, "agent.sock")
	waitForSocket(t, sock)
	replied := make(chan string, 1)
	go func() {
		conn, err := net.DialTimeout("unix", sock, 2*time.Second)
		if err != nil {
			replied <- err.Error()
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(9 * time.Second))
		conn.Write([]byte(`{"op":"oauth_list"}` + "\n"))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		replied <- string(buf[:n])
	}()
	select {
	case r := <-replied:
		t.Fatalf("an OAuth request was answered before the store started: %s", r)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	select {
	case r := <-replied:
		if !strings.Contains(r, `"ok":true`) {
			t.Fatalf("an OAuth request that waited for the store failed: %s", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an OAuth request never got its answer once the store started")
	}
	a.closeListener()
	<-done
}

func TestAnOAuthRequestThatOutwaitsTheStoreIsToldItIsStillStarting(t *testing.T) {
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
	release := make(chan struct{})
	a.oauthWait = 200 * time.Millisecond
	a.startOAuth = func() error { <-release; return nil }
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	defer func() { close(release); a.closeListener(); <-done }()
	sock := filepath.Join(a.runtimeDir, "agent.sock")
	waitForSocket(t, sock)
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte(`{"op":"oauth_list"}` + "\n"))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "still starting") {
		t.Fatalf("an OAuth request that outwaited the store was not told it is still starting: %s", buf[:n])
	}
}

func TestAnAgentRefusesAnOpenTempRuntimeDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dir := filepath.Join(tmp, "app-hush-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, dir, t.TempDir())
	if err := a.Run(); err == nil || !strings.Contains(err.Error(), "mode 0755") {
		t.Fatalf("an agent started in an open temp runtime dir: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "agent.pid")); !os.IsNotExist(err) {
		t.Fatal("an agent took its lock in a dir it should have refused")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestAStoreLoadThatNeverReturnsIsLoggedOnce(t *testing.T) {
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
	var logs syncBuffer
	a.log = log.New(&logs, "", 0)
	release := make(chan struct{})
	a.oauthWait = 150 * time.Millisecond
	a.startOAuth = func() error { <-release; return nil }
	done := make(chan error, 1)
	go func() { done <- a.Run() }()
	defer func() { close(release); a.closeListener(); <-done }()
	waitForSocket(t, filepath.Join(a.runtimeDir, "agent.sock"))
	time.Sleep(600 * time.Millisecond)
	if n := strings.Count(logs.String(), "has not finished loading"); n != 1 {
		t.Fatalf("a store load that never returned was logged %d times, want once:\n%s", n, logs.String())
	}
}

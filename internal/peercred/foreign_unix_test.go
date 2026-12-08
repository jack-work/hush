//go:build linux

package peercred

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const foreignListenerEnv = "HUSH_PEERCRED_FOREIGN_LISTENER"

func TestForeignListenerHelperProcess(t *testing.T) {
	path := os.Getenv(foreignListenerEnv)
	if path == "" {
		t.Skip("runs only as the child that listens as another user")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		os.Exit(2)
	}
	if err := os.Chmod(path, 0o777); err != nil {
		os.Exit(2)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}

func startListenerAsAnotherUser(t *testing.T) string {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare is not installed")
	}
	dir, err := os.MkdirTemp("", "pf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s")
	cmd := exec.Command(unshare, "--user", "--map-auto", "--setuid", "0", "--setgid", "0", os.Args[0], "-test.run=^TestForeignListenerHelperProcess$")
	cmd.Env = append(os.Environ(), foreignListenerEnv+"="+path)
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a process as another user: %v", err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-exited })
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Lstat(path); err == nil {
			return path
		}
		select {
		case <-exited:
			t.Skip("a process as another user could not be started here (no subordinate ids?)")
		default:
		}
	}
	t.Skip("the process as another user never started listening")
	return ""
}

func TestARealForeignListenerIsRefusedByItsActualUID(t *testing.T) {
	path := startListenerAsAnotherUser(t)
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil {
		t.Fatalf("the peer uid could not be read: %v", err)
	}
	if uid == os.Getuid() {
		t.Skip("the helper did not end up as another user on this system")
	}
	err = CheckOwn(conn, path)
	if err == nil || !strings.Contains(err.Error(), "uid "+strconv.Itoa(uid)) {
		t.Fatalf("a listener really run by uid %d was accepted: %v", uid, err)
	}
}

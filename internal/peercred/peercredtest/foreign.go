//go:build linux

package peercredtest

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const helperEnv = "HUSH_PEERCRED_FOREIGN_LISTENER"

func RunHelperIfAsked(t *testing.T) {
	path := os.Getenv(helperEnv)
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

func StartListenerAsAnotherUser(t *testing.T, helperTest string) (string, int) {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare (util-linux) is not installed; the foreign-user tests are proved by the host run recorded in the lane report")
	}
	probe := exec.Command(unshare, "--user", "--map-auto", "--setuid", "0", "--setgid", "0", "true")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Skipf("this host cannot make a user namespace with subordinate ids (%v: %s); the foreign-user tests are proved by the host run recorded in the lane report", err, strings.TrimSpace(string(out)))
	}
	dir, err := os.MkdirTemp(sharedTempRoot(), "pf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	sockDir := filepath.Join(dir, "sock")
	if err := os.Mkdir(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockDir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sockDir, "s")
	bin := filepath.Join(dir, "helper.test")
	if err := copyExecutable(os.Args[0], bin); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(unshare, "--user", "--map-auto", "--setuid", "0", "--setgid", "0", bin, "-test.run=^"+helperTest+"$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), helperEnv+"="+path)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cannot start a process as another user although a user namespace can be made here: %v", err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-exited })
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Lstat(path); err == nil {
			return path, hostUID(t, cmd.Process.Pid)
		}
		select {
		case <-exited:
			t.Fatal("the process as another user exited before it listened although a user namespace can be made here")
		default:
		}
	}
	t.Fatal("the process as another user never started listening")
	return "", 0
}

func copyExecutable(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(to, 0o755)
}

func sharedTempRoot() string {
	for _, root := range []string{"/var/tmp", "/tmp"} {
		if fi, err := os.Stat(root); err == nil && fi.IsDir() && fi.Mode().Perm()&0o001 != 0 {
			return root
		}
	}
	return ""
}

func hostUID(t *testing.T, pid int) int {
	t.Helper()
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatalf("cannot read the helper's user: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				uid, err := strconv.Atoi(fields[0])
				if err == nil {
					return uid
				}
			}
		}
	}
	t.Fatal("the helper's user is not in /proc")
	return 0
}

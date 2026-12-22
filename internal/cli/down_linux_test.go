package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/singleton"
)

const lockHolderEnv, lockNamesEnv = "HUSH_TEST_HOLD_LOCK", "HUSH_TEST_LOCK_NAMES"

func TestLockHolderHelperProcess(t *testing.T) {
	path := os.Getenv(lockHolderEnv)
	if path == "" {
		t.Skip("runs only as the child that holds a lock and never answers")
	}
	pid := os.Getpid()
	if named, err := strconv.Atoi(os.Getenv(lockNamesEnv)); err == nil {
		pid = named
	}
	if _, err := singleton.Acquire(path, pid); err != nil {
		os.Exit(2)
	}
	os.Stdout.WriteString("held\n")
	time.Sleep(time.Minute)
	os.Exit(0)
}

func startWatched(t *testing.T, cmd *exec.Cmd) <-chan struct{} {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { cmd.Wait(); close(gone) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-gone })
	return gone
}

func TestDownKillsOnlyTheLocksHolder(t *testing.T) {
	raw, err := os.ReadFile("testdata/down.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name          string `json:"name"`
		Path          string `json:"path"`
		FileNames     string `json:"file_names"`
		BystanderOpen bool   `json:"bystander_has_it_open"`
		HolderKilled  bool   `json:"holder_killed"`
		Error         string `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			dir := t.TempDir()
			lock := filepath.Join(dir, "agent.pid")
			switch row.Path {
			case "link":
				real := filepath.Join(dir, "other.pid")
				if err := os.Symlink(real, lock); err != nil {
					t.Fatal(err)
				}
				lock = real
			case "fifo":
				if err := syscall.Mkfifo(lock, 0o600); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if both, err := os.OpenFile(lock, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
						both.Close()
					}
				}()
				lock = filepath.Join(dir, "other.pid")
			}
			file, err := os.OpenFile(lock, os.O_CREATE|os.O_RDONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			bystander := exec.Command("sleep", "60")
			if row.BystanderOpen {
				bystander.ExtraFiles = []*os.File{file}
			}
			bystanderGone := startWatched(t, bystander)
			holder := exec.Command(os.Args[0], "-test.run=^TestLockHolderHelperProcess$")
			holder.Env = append(os.Environ(), lockHolderEnv+"="+lock)
			if row.FileNames == "bystander" {
				holder.Env = append(holder.Env, lockNamesEnv+"="+strconv.Itoa(bystander.Process.Pid))
			}
			out, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			holder.Stdout = w
			holderGone := startWatched(t, holder)
			w.Close()
			if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "held\n" {
				t.Fatalf("the holder did not take the lock: %q %v", line, err)
			}

			old := cfg
			cfg = &config.Config{RuntimeDir: dir}
			defer func() { cfg = old }()
			done := make(chan error, 1)
			go func() { done <- runDown(nil, nil) }()
			select {
			case err = <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("down hangs")
			}

			dead := func(gone <-chan struct{}) bool {
				select {
				case <-gone:
					return true
				case <-time.After(300 * time.Millisecond):
					return false
				}
			}
			if got := dead(holderGone); got != row.HolderKilled {
				t.Errorf("holder killed %v, want %v", got, row.HolderKilled)
			}
			if dead(bystanderGone) {
				t.Error("down killed a process that does not hold the agent's lock")
			}
			if row.Error == "" && err != nil || row.Error != "" && (err == nil || !strings.Contains(err.Error(), row.Error)) {
				t.Errorf("err = %v, want %q", err, row.Error)
			}
		})
	}
}

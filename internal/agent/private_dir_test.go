package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestAnAgentRefusesAWorldWritableTempRuntimeDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dir := filepath.Join(tmp, "app-hush-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, dir, t.TempDir())
	if err := a.Run(); err == nil {
		t.Fatal("an agent started in a world-writable temp runtime dir")
	}
}

func TestAnAgentRefusesALoosePidFileInAPrivateTempRuntimeDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dir := filepath.Join(tmp, "app-hush-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pid := filepath.Join(dir, "agent.pid")
	if err := os.WriteFile(pid, []byte("1"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pid, 0o666); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, dir, t.TempDir())
	if err := a.Run(); err == nil {
		t.Fatal("an agent started next to a pid file others can write")
	}
}

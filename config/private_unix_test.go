//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestTheTempRuntimeDirNamesTheUser(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dirs, err := AppDirs("app")
	if err != nil {
		t.Fatal(err)
	}
	if want := "app-hush-" + strconv.Itoa(os.Getuid()); filepath.Base(dirs.RuntimeDir) != want {
		t.Fatalf("runtime dir %s, want a name ending %s", dirs.RuntimeDir, want)
	}
	if fi, err := os.Lstat(dirs.RuntimeDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("runtime dir not created private: %v", err)
	}
}

func TestADirNobodyElseOwnsIsAccepted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := ensurePrivateRuntimeDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateRuntimeDir(dir, os.Getuid()); err != nil {
		t.Fatalf("an own, private dir was refused: %v", err)
	}
}

func TestADirAnotherUserOwnsIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	err := checkPrivateRuntimeDir(dir, os.Getuid()+1)
	if err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("a dir owned by another uid was accepted: %v", err)
	}
}

func TestADirOthersCanReadIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateRuntimeDir(dir, os.Getuid()); err == nil || !strings.Contains(err.Error(), "mode 0755") {
		t.Fatalf("a world-readable dir was accepted: %v", err)
	}
}

func TestASymlinkInPlaceOfTheDirIsRefused(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateRuntimeDir(link, os.Getuid()); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a symlinked dir was accepted: %v", err)
	}
}

func TestAPidFileOthersCanReadOrThatIsALinkIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := ensurePrivateRuntimeDir(dir); err != nil {
		t.Fatal(err)
	}
	pid := filepath.Join(dir, "agent.pid")
	if err := os.WriteFile(pid, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pid, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateRuntimeDir(dir, os.Getuid()); err == nil {
		t.Fatal("a world-readable pid file was accepted")
	}
	os.Remove(pid)
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, pid); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateRuntimeDir(dir, os.Getuid()); err == nil {
		t.Fatal("a symlinked pid file was accepted")
	}
}

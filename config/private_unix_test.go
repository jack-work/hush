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
}

func TestAppDirsNeitherCreatesNorRefusesTheRuntimeDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dirs, err := AppDirs("app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dirs.RuntimeDir); !os.IsNotExist(err) {
		t.Fatalf("AppDirs created the runtime dir: %v", err)
	}
	if err := os.Mkdir(dirs.RuntimeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dirs.RuntimeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := AppDirs("app"); err != nil {
		t.Fatalf("a read-only caller was refused: %v", err)
	}
}

func TestTheDefaultRuntimeDirIsThePrivateTempDirWithoutXDG(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("HUSH_RUNTIME_DIR", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	dir, fallback := ResolveRuntimeDir()
	if want := filepath.Join(tmp, "hush-"+strconv.Itoa(os.Getuid())); dir != want || !fallback {
		t.Fatalf("got %s (fallback %v), want %s (fallback true)", dir, fallback, want)
	}
}

func TestAnEnvironmentRuntimeDirIsTheUsersChoiceAndNotChecked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mine")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HUSH_RUNTIME_DIR", dir)
	got, fallback := ResolveRuntimeDir()
	if got != dir || fallback {
		t.Fatalf("got %s (fallback %v)", got, fallback)
	}
	if err := CheckRuntimeDir(got); err != nil {
		t.Fatalf("an explicit runtime dir was checked: %v", err)
	}
}

func TestOnlyAnAgentStartCreatesTheTempRuntimeDirAndRefusesAnOpenOne(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dir := filepath.Join(tmp, "app-hush-"+strconv.Itoa(os.Getuid()))
	if err := RequirePrivateRuntimeDir(dir); err != nil {
		t.Fatalf("a fresh temp runtime dir was refused: %v", err)
	}
	if fi, err := os.Lstat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the temp runtime dir was not created private: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RequirePrivateRuntimeDir(dir); err == nil {
		t.Fatal("an open temp runtime dir was accepted by an agent start")
	}
}

func TestAnExplicitRuntimeDirIsCreatedButNotHeldToThePrivateRule(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "elsewhere", "run")
	if err := RequirePrivateRuntimeDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RequirePrivateRuntimeDir(dir); err != nil {
		t.Fatalf("an explicit runtime dir was refused: %v", err)
	}
}

func TestTheSocketDirOfTheTempFallbackIsCheckedBeforeItIsTrusted(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dir := filepath.Join(tmp, "app-hush-"+strconv.Itoa(os.Getuid()))
	if err := CheckRuntimeDir(dir); err != nil {
		t.Fatalf("a dir that does not exist yet was refused: %v", err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckRuntimeDir(dir); err == nil {
		t.Fatal("an open dir was trusted")
	}
}

func TestTheClientAndTheAgentJudgeTheSameDirsTheSameWay(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("HUSH_RUNTIME_DIR", filepath.Join(tmp, "chosen"))
	dir, _ := ResolveRuntimeDir()
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	clientErr, agentErr := CheckRuntimeDir(dir), RequirePrivateRuntimeDir(dir)
	if (clientErr == nil) != (agentErr == nil) {
		t.Fatalf("the client says %v and the agent says %v about the same dir", clientErr, agentErr)
	}
	if clientErr == nil {
		t.Fatal("an open dir directly under the temp dir was trusted through HUSH_RUNTIME_DIR")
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

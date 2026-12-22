package oauth

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestADirectoryOfAnotherUserIsNotUsed(t *testing.T) {
	root, err := os.MkdirTemp("/var/tmp", "cool")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, cooldownDirName)
	asOther := func(args ...string) {
		t.Helper()
		cmd := exec.Command("unshare", append([]string{"--user", "--map-auto", "--setuid", "0", "--setgid", "0"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("this host cannot act as another user, so the row is not proved: %v: %s", err, out)
		}
	}
	asOther("mkdir", "-m", "0755", dir)
	t.Cleanup(func() { asOther("rmdir", dir) })
	if _, err := openCooldownDir(dir, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "belongs to uid") || !strings.Contains(err.Error(), "chown") {
		t.Fatalf("a directory of another user: %v", err)
	}
}

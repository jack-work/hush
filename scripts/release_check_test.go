//go:build !windows

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type repo struct {
	t   *testing.T
	dir string
}

func (r repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	cmd.Env = r.env()
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r repo) env() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + r.dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
	}
}

func (r repo) commit(path, content, subject string) string {
	r.t.Helper()
	full := filepath.Join(r.dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
	r.git("add", "--", path)
	r.git("commit", "-q", "-m", subject)
	return r.git("rev-parse", "HEAD")
}

func (r repo) check(args ...string) (string, int) {
	r.t.Helper()
	script, err := filepath.Abs("release-check")
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = r.env()
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		r.t.Fatalf("release-check did not run: %v", err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func (r repo) wantRefused(naming string, args ...string) {
	r.t.Helper()
	r.wantLine("MISSING", naming, args...)
}

func (r repo) wantStale(naming string, args ...string) {
	r.t.Helper()
	r.wantLine("STALE", naming, args...)
}

func (r repo) wantLine(mark, naming string, args ...string) {
	r.t.Helper()
	out, code := r.check(args...)
	for _, line := range strings.Split(out, "\n") {
		if code == 1 && strings.HasPrefix(line, mark) && strings.Contains(line, naming) {
			return
		}
	}
	r.t.Fatalf("exit %d, want 1 and a %s line naming %q:\n%s", code, mark, naming, out)
}

func (r repo) wantPass(args ...string) string {
	r.t.Helper()
	out, code := r.check(args...)
	if code != 0 {
		r.t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	return out
}

func splitRepo(t *testing.T) (r repo, fix string) {
	t.Helper()
	r = repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "master")
	r.commit("a", "one\n", "first")
	r.git("tag", "v0.1.0")
	r.git("checkout", "-q", "-b", "line")
	fix = r.commit("fix", "check the peer\n", "a fix on the line")
	r.git("tag", "v0.1.1")
	r.git("checkout", "-q", "master")
	r.commit("b", "two\n", "a feature")
	r.git("tag", "v0.2.0")
	return r, fix
}

func TestAFixOnlyOnAReleaseLineRefusesTheTag(t *testing.T) {
	r, _ := splitRepo(t)
	r.wantRefused("a fix on the line", "master")
}

func TestAMergedReleaseLinePasses(t *testing.T) {
	r, _ := splitRepo(t)
	r.git("merge", "-q", "--no-ff", "-m", "merge the line", "v0.1.1")
	r.wantPass("master")
}

func TestAFixOnMasterAsTheSamePatchPasses(t *testing.T) {
	r, fix := splitRepo(t)
	r.git("cherry-pick", fix)
	r.wantPass("master")
}

func TestAFixListedWithAReasonPasses(t *testing.T) {
	r, fix := splitRepo(t)
	r.commit("scripts/not-on-master", fix+" superseded by the feature\n", "list it")
	if out := r.wantPass("master"); !strings.Contains(out, "superseded by the feature") {
		t.Fatalf("the reason was not printed:\n%s", out)
	}
}

func TestAListingWithoutAReasonIsRefused(t *testing.T) {
	r, fix := splitRepo(t)
	r.commit("scripts/not-on-master", fix+"\n", "list it")
	if out, code := r.check("master"); code != 2 {
		t.Fatalf("exit %d, want 2:\n%s", code, out)
	}
}

func TestAListingNoReleaseLineContainsIsRefused(t *testing.T) {
	r, fix := splitRepo(t)
	r.commit("scripts/not-on-master", fix+" superseded\n"+strings.Repeat("a", 40)+" a typo or a moved commit\n", "list both")
	r.wantStale("a typo or a moved commit", "master")
}

func TestAListingMasterNoLongerNeedsIsRefused(t *testing.T) {
	r, fix := splitRepo(t)
	r.commit("scripts/not-on-master", fix+" superseded\n", "list it")
	r.git("merge", "-q", "--no-ff", "-m", "merge the line", "v0.1.1")
	r.wantStale("superseded", "master")
}

func TestAListingForTheCommitBeingTaggedIsNotStale(t *testing.T) {
	r, fix := splitRepo(t)
	r.git("tag", "-d", "v0.1.1")
	r.commit("scripts/not-on-master", fix+" superseded\n", "list it before its tag exists")
	r.wantPass("master", "line")
}

func TestAListingThatIsNotCommittedDoesNotCount(t *testing.T) {
	r, fix := splitRepo(t)
	if err := os.MkdirAll(filepath.Join(r.dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "scripts", "not-on-master"), []byte(fix+" a reason\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.wantRefused("a fix on the line", "master")
}

func TestEveryReleaseLineIsComparedNotOnlyTheNewest(t *testing.T) {
	r, _ := splitRepo(t)
	r.git("merge", "-q", "--no-ff", "-m", "merge the line", "v0.1.1")
	r.git("checkout", "-q", "-b", "old", "v0.1.0")
	r.commit("older", "x\n", "a fix on an older line")
	r.git("tag", "v0.0.9")
	r.git("checkout", "-q", "master")
	r.wantRefused("a fix on an older line", "master")
}

func TestTheCommitBeingTaggedIsComparedBeforeItHasATag(t *testing.T) {
	r, _ := splitRepo(t)
	r.git("merge", "-q", "--no-ff", "-m", "merge the line", "v0.1.1")
	r.git("checkout", "-q", "line")
	r.commit("next", "y\n", "the next fix on the line")
	r.wantRefused("the next fix on the line", "master", "line")
}

func TestAMergeOnAReleaseLineIsNotSkipped(t *testing.T) {
	r, fix := splitRepo(t)
	r.git("checkout", "-q", "-b", "side", "v0.1.0")
	side := r.commit("side", "z\n", "side work")
	r.git("checkout", "-q", "line")
	r.git("merge", "-q", "--no-ff", "-m", "a merge on the line", "side")
	r.git("tag", "v0.1.2")
	r.git("checkout", "-q", "master")
	r.git("cherry-pick", fix)
	r.git("cherry-pick", side)
	r.wantRefused("a merge on the line", "master")
}

func TestARepoWithoutReleaseTagsIsNotCalledClean(t *testing.T) {
	r, _ := splitRepo(t)
	r.git("tag", "-d", "v0.1.0", "v0.1.1", "v0.2.0")
	if out, code := r.check("master"); code != 2 {
		t.Fatalf("exit %d, want 2:\n%s", code, out)
	}
}

//go:build !windows

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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
	r.write(path, content)
	r.git("add", "--", path)
	r.git("commit", "-q", "-m", subject)
	return r.git("rev-parse", "HEAD")
}

func (r repo) write(path, content string) {
	r.t.Helper()
	full := filepath.Join(r.dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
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

type releaseCheckRow struct {
	name     string
	line     string
	older    string
	master   string
	list     string
	unsaved  bool
	untagged bool
	commit   string
	exit     int
	want     []string
}

var releaseCheckRows = []releaseCheckRow{
	{name: "a fix only on a release line", line: "fix@v0.1.1",
		exit: 1, want: []string{"MISSING v0.1.1 fix"}},
	{name: "a merged line", line: "fix@v0.1.1", master: "merge:fix"},
	{name: "the same patch on master", line: "fix@v0.1.1", master: "pick:fix"},
	{name: "a patch master reverted still counts", line: "fix@v0.1.1", master: "pick:fix revert:fix"},
	{name: "an older line", line: "fix@v0.1.1", older: "old@v0.0.9", master: "merge:fix",
		exit: 1, want: []string{"MISSING v0.0.9 old"}},
	{name: "a merge on a line, its patches on master", line: "fix@v0.1.1 merge@v0.1.2", master: "pick:fix pick:side",
		exit: 1, want: []string{"MISSING v0.1.2 merge"}},
	{name: "the commit to be tagged", line: "fix@v0.1.1 next", master: "merge:fix", commit: "line",
		exit: 1, want: []string{"MISSING line next"}},
	{name: "listed with a reason", line: "fix@v0.1.1", list: "fix superseded",
		want: []string{"listed v0.1.1 fix: superseded"}},
	{name: "listed without a reason", line: "fix@v0.1.1", list: "fix",
		exit: 2},
	{name: "listed but not committed", line: "fix@v0.1.1", list: "fix superseded", unsaved: true,
		exit: 1, want: []string{"MISSING v0.1.1 fix"}},
	{name: "listed for the commit to be tagged", line: "fix", list: "fix superseded", commit: "line",
		want: []string{"listed line fix: superseded"}},
	{name: "listed, on no release line", line: "fix", list: "fix superseded",
		exit: 1, want: []string{"STALE fix: superseded"}},
	{name: "listed, a commit that does not exist", line: "fix@v0.1.1", list: "fix superseded\nunknown a typo",
		exit: 1, want: []string{"listed v0.1.1 fix: superseded", "STALE unknown: a typo"}},
	{name: "listed, and merged since", line: "fix@v0.1.1", list: "fix superseded", master: "merge:fix",
		exit: 1, want: []string{"STALE fix: superseded"}},
	{name: "no release tags", line: "fix", untagged: true,
		exit: 2},
}

func TestReleaseCheck(t *testing.T) {
	for _, row := range releaseCheckRows {
		t.Run(row.name, func(t *testing.T) {
			r, ids := row.build(t)
			args := []string{"master"}
			if row.commit != "" {
				args = append(args, row.commit)
			}
			out, exit := r.check(args...)
			if got := verdicts(out, ids); exit != row.exit || !slices.Equal(got, row.want) {
				t.Fatalf("exit %d %q, want exit %d %q:\n%s", exit, got, row.exit, row.want, out)
			}
		})
	}
}

func (row releaseCheckRow) build(t *testing.T) (repo, map[string]string) {
	t.Helper()
	r := repo{t: t, dir: t.TempDir()}
	ids := map[string]string{"unknown": strings.Repeat("a", 40)}
	r.git("init", "-q", "-b", "master")
	r.commit("base", "base\n", "base")
	r.git("branch", "line")
	r.git("branch", "older")
	r.git("branch", "side")
	if !row.untagged {
		r.git("tag", "v0.1.0")
	}
	r.grow("line", row.line, ids)
	r.grow("older", row.older, ids)
	r.git("checkout", "-q", "master")
	r.commit("feature", "feature\n", "feature")
	if !row.untagged {
		r.git("tag", "v0.2.0")
	}
	for _, step := range strings.Fields(row.master) {
		switch verb, name, _ := strings.Cut(step, ":"); verb {
		case "merge":
			r.git("merge", "-q", "--no-ff", "-m", "take "+name, ids[name])
		case "pick":
			r.git("cherry-pick", ids[name])
		case "revert":
			r.git("revert", "--no-edit", "HEAD")
		default:
			t.Fatalf("unknown step %q", step)
		}
	}
	if row.list != "" {
		var list strings.Builder
		for _, line := range strings.Split(row.list, "\n") {
			name, reason, _ := strings.Cut(line, " ")
			list.WriteString(strings.TrimSpace(ids[name]+" "+reason) + "\n")
		}
		if row.unsaved {
			r.write("scripts/not-on-master", list.String())
		} else {
			r.commit("scripts/not-on-master", list.String(), "list")
		}
	}
	return r, ids
}

func (r repo) grow(branch, commits string, ids map[string]string) {
	r.t.Helper()
	for _, c := range strings.Fields(commits) {
		name, tag, _ := strings.Cut(c, "@")
		if name == "merge" {
			r.git("checkout", "-q", "side")
			ids["side"] = r.commit("side", "side\n", "side")
			r.git("checkout", "-q", branch)
			r.git("merge", "-q", "--no-ff", "-m", name, "side")
			ids[name] = r.git("rev-parse", "HEAD")
		} else {
			r.git("checkout", "-q", branch)
			ids[name] = r.commit(name, name+"\n", name)
		}
		if tag != "" {
			r.git("tag", tag)
		}
	}
}

var (
	comparedLine = regexp.MustCompile(`^(MISSING|listed) +(\S+) \S+ (.*)$`)
	staleLine    = regexp.MustCompile(`^STALE +(\S+): .*: (.*)$`)
)

func verdicts(out string, ids map[string]string) []string {
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if m := comparedLine.FindStringSubmatch(line); m != nil {
			got = append(got, m[1]+" "+m[2]+" "+m[3])
		}
		if m := staleLine.FindStringSubmatch(line); m != nil {
			name := m[1]
			for n, id := range ids {
				if id == m[1] {
					name = n
				}
			}
			got = append(got, "STALE "+name+": "+m[2])
		}
	}
	return got
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package versionhelper_test runs scripts/version-helper.sh against scratch git repositories, so
// each assertion is on the script's own output and not on a copy of its greps.
//
// It sits beside the script, in a package the workflow's test step runs. The first test of this
// script lived in tests/integration, which that step leaves out
// (.github/workflows/go-test.yml), so nothing in CI ran it.
package versionhelper_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// scriptPath returns the script, or skips where it cannot run.
func scriptPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("drives a bash script; the release flow it belongs to runs on POSIX runners")
	}
	script, err := filepath.Abs(filepath.Join("..", "version-helper.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("script not found: %v", err)
	}
	return script
}

// scripts/version-helper.sh is the only thing in the repository that can PROPOSE a release
// version, and until 2026-09-23 it could not: determine_bump_type grepped for the UNSCOPED
// conventional prefixes ("feat:", "fix!") while every commit here uses the scoped form
// ("fix(scope):"). Measured consequence, not hypothetical: with twelve commits between v2.5.0
// and HEAD — one of them breaking-flagged — `make version-next` proposed v2.5.0, the CURRENT
// tag. The release that followed was hand-cut as v2.5.1 and shipped the breaking-flagged #721
// (fix(json, yaml, csv)!:) under a PATCH bump.
//
// This test builds a scratch git repository per case and runs the real script against it, so
// the assertion is on the script's actual output rather than on a reimplementation of its
// greps. Each case tags v1.0.0, adds one commit with the subject under test, and asks for the
// bump.
func TestVersionHelperUnderstandsScopedConventionalCommits(t *testing.T) {
	script := scriptPath(t)

	cases := []struct {
		name    string
		subject string
		want    string // expected `next` output
	}{
		// The four shapes that were BROKEN: scoped conventional commits.
		{"scoped fix is a patch", "fix(sarif): correct the uriBaseId", "v1.0.1"},
		{"scoped feat is a minor", "feat(stdin): accept --file -", "v1.1.0"},
		{"scoped breaking fix is a major", "fix(json, yaml, csv)!: report relative paths", "v2.0.0"},
		{"scoped breaking feat is a major", "feat(api)!: remove the legacy entry point", "v2.0.0"},
		// The shapes that already worked must keep working.
		{"unscoped fix is a patch", "fix: correct the uriBaseId", "v1.0.1"},
		{"unscoped feat is a minor", "feat: accept stdin", "v1.1.0"},
		{"BREAKING CHANGE footer is a major", "chore: retune\n\nBREAKING CHANGE: output moved", "v2.0.0"},
		// Non-release subjects must NOT propose a bump.
		{"chore alone is none", "chore(deps): bump actions group", "v1.0.0"},
		{"docs alone is none", "docs: fix a typo", "v1.0.0"},
		// The anchoring case: a prefix QUOTED IN PROSE is not a commit type. Without the
		// leading-sha anchor this subject reads as a feat and proposes a minor.
		{"a subject quoting feat: is none", "docs: explain what feat: means", "v1.0.0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			run := func(args ...string) string {
				cmd := exec.Command(args[0], args[1:]...)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(),
					"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
					"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
					// The script must read THIS repo's tags, not the enclosing checkout's.
					"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
				)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%v: %v\n%s", args, err, out)
				}
				return string(out)
			}
			run("git", "init", "-q", "-b", "main")
			os.WriteFile(filepath.Join(dir, "f"), []byte("0"), 0o600)
			run("git", "add", "f")
			run("git", "commit", "-q", "-m", "seed")
			run("git", "tag", "v1.0.0")
			os.WriteFile(filepath.Join(dir, "f"), []byte("1"), 0o600)
			run("git", "add", "f")
			run("git", "commit", "-q", "-m", tc.subject)

			got := strings.TrimSpace(run("bash", script, "next"))
			// The script may print a bare version or prose around it; take the last field
			// that looks like a version.
			ver := ""
			for _, f := range strings.Fields(got) {
				if strings.HasPrefix(f, "v") && strings.Count(f, ".") == 2 {
					ver = f
				}
			}
			if ver != tc.want {
				t.Errorf("subject %q: proposed %q, want %s (raw output: %q)", tc.subject, ver, tc.want, got)
			}
		})
	}
}

// ---------------------------------------------------------------- a scratch repository

// repo is a scratch repository whose one commit, "seed", is tagged v1.0.0.
type repo struct {
	t      *testing.T
	dir    string
	script string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	r := &repo{t: t, dir: t.TempDir(), script: scriptPath(t)}
	r.git("init", "-q", "-b", "main")
	r.git("commit", "-q", "--allow-empty", "-m", "seed")
	r.git("tag", "v1.0.0")
	return r
}

// env is the environment of every command: this repository's configuration alone, a fixed
// identity, and no CI_PIPELINE_URL unless a case adds one.
func (r *repo) env(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CI_PIPELINE_URL=") || strings.HasPrefix(kv, "GIT_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
	)
	return append(env, extra...)
}

// gitIn runs git with stdin and returns its output.
func (r *repo) gitIn(stdin string, args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	cmd.Env = r.env()
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	return r.gitIn("", args...)
}

// commits adds one empty commit per message to main, the first message the oldest. It goes through
// fast-import, so two thousand commits take a moment.
func (r *repo) commits(messages ...string) {
	r.t.Helper()
	var b strings.Builder
	for i, m := range messages {
		fmt.Fprintf(&b, "commit refs/heads/main\nmark :%d\ncommitter t <t@t> %d +0000\ndata %d\n%s\n",
			i+1, 1700000000+i, len(m), m)
		if i == 0 {
			b.WriteString("from refs/heads/main^0\n\n")
		} else {
			fmt.Fprintf(&b, "from :%d\n\n", i)
		}
	}
	r.gitIn(b.String(), "fast-import", "--quiet")
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// helper runs the script and returns its output without colour codes, and its exit status.
func (r *repo) helper(extraEnv []string, args ...string) (string, int) {
	r.t.Helper()
	cmd := exec.Command("bash", append([]string{r.script}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = r.env(extraEnv...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	status := 0
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		status = exit.ExitCode()
	case err != nil:
		r.t.Fatalf("%v: %v", args, err)
	}
	return ansi.ReplaceAllString(out.String(), ""), status
}

// next asks for the next version and fails the test unless the script prints exactly one.
func (r *repo) next() string {
	r.t.Helper()
	out, status := r.helper(nil, "next")
	if status != 0 {
		r.t.Fatalf("next: exit %d\n%s", status, out)
	}
	return strings.TrimSpace(out)
}

// padding is n bytes of body lines no pattern of the script matches.
func padding(n int) string {
	const line = "padding line of a long commit message, here to make the history long\n"
	return strings.Repeat(line, n/len(line)+1)
}

// ---------------------------------------------------------------- what a type and a footer are

// A commit's type is read from its subject, and the breaking footer from the start of a body line.
//
// The script read "<short sha> <subject>" and the body as one text and took a leading run of hex
// digits and a space for the mark of a subject. A body line that starts with a word of hex letters
// ("a ", "be ", "bad ") carries that mark, so a docs commit whose body says "a fix(scan): ..."
// proposed a patch. And "BREAKING CHANGE" was looked for anywhere, so a sentence that names the
// footer proposed a major. Both are measured on the script before this change; each row below
// failed on it except the eight that pin what must stay.
func TestVersionHelperReadsTypesFromSubjectsAndFootersFromLineStarts(t *testing.T) {
	cases := []struct {
		name    string
		message string
		want    string
	}{
		{"body lines that start with a word of hex letters are not subjects",
			"docs: notes on the release flow\n\nWhat was considered:\na fix(scan): entry would be a patch, and\nbad feat(scan): entries would be a minor.\n",
			"v1.0.0"},
		{"nor is one with a breaking mark",
			"docs: notes on the release flow\n\nbe fix(json)!: was the first idea.\n",
			"v1.0.0"},
		{"a sentence that names the footer is not a footer",
			"docs: explain the commit convention\n\nA footer such as \"BREAKING CHANGE: text\" marks a breaking change.\n",
			"v1.0.0"},
		{"nor is the word in a subject",
			"docs: say what a BREAKING CHANGE footer is\n",
			"v1.0.0"},
		// What must stay.
		{"a footer after other body lines is a major",
			"fix(json): report relative paths\n\nPaths are relative to the scan root now.\n\nBREAKING CHANGE: absolute paths are gone\n",
			"v2.0.0"},
		{"a footer of a squashed commit is a major",
			"fix(json): report relative paths (#1)\n\n* fix(json): report relative paths\n\nBREAKING CHANGE: absolute paths are gone\n\n* test(json): pin it\n",
			"v2.0.0"},
		{"a subject of a squashed commit is not the commit's own",
			"docs: notes (#2)\n\n* docs: notes\n\n* feat(scan): an idea that was dropped again\n",
			"v1.0.0"},
		{"a body line that starts with a type is not a subject",
			"docs: notes on the release flow\n\nfeat(scan): was the first idea for the title.\n",
			"v1.0.0"},
		{"a subject that is the footer is a major",
			"BREAKING CHANGE: drop the old flag\n",
			"v2.0.0"},
		{"a subject quoting a breaking mark is none",
			"docs: explain what fix!: means\n",
			"v1.0.0"},
		{"a scoped perf is a patch",
			"perf(secrets): read the line once\n",
			"v1.0.1"},
		{"a scoped refactor is a patch",
			"refactor(scan): one walk for both readers\n",
			"v1.0.1"},
		// The specification's other spelling of the footer.
		{"the footer spelled BREAKING-CHANGE is a major",
			"fix(json): report relative paths\n\nBREAKING-CHANGE: absolute paths are gone\n",
			"v2.0.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepo(t)
			r.commits(tc.message)
			if got := r.next(); got != tc.want {
				t.Errorf("proposed %q, want %s, for the message:\n%s", got, tc.want, tc.message)
			}
		})
	}
}

// A merge commit is not read: not for the type in its subject, and not for the list `status` prints.
// scripts/check-commit-format.sh skips merge commits for that reason, so a merge's subject is never
// checked against the convention this script reads.
func TestVersionHelperSkipsMergeCommits(t *testing.T) {
	r := newRepo(t)
	r.git("checkout", "-q", "-b", "side")
	r.git("commit", "-q", "--allow-empty", "-m", "docs: a note on the side branch")
	r.git("checkout", "-q", "main")
	r.git("merge", "-q", "--no-ff", "-m", "feat(scan): merge the side branch", "side")
	if parents := strings.Fields(r.git("log", "-1", "--format=%P")); len(parents) != 2 {
		t.Fatalf("the newest commit has %d parents, want a merge", len(parents))
	}

	if got := r.next(); got != "v1.0.0" {
		t.Errorf("proposed %q, want v1.0.0: the merge's subject was read", got)
	}
	out, status := r.helper(nil, "status")
	if status != 0 {
		t.Fatalf("status: exit %d\n%s", status, out)
	}
	_, list, _ := strings.Cut(out, "Commits since last tag:\n")
	list, last, found := strings.Cut(list, "\n⚠")
	if !found || !strings.Contains(last, "No significant changes found - no release needed") {
		t.Errorf("status does not end with the no-release line:\n%s", out)
	}
	if want := strings.TrimSpace(r.git("log", "-1", "--format=%h %s", "side")); list != want {
		t.Errorf("status lists\n%s\nwant the one commit that is not a merge\n%s", list, want)
	}
}

// ---------------------------------------------------------------- a long history

// The answer does not depend on how much the commits since the last tag say.
//
// The script piped that text into `grep -q` under `set -o pipefail`. grep -q ends at its first
// match; echo, still writing a text larger than the pipe holds, is ended by SIGPIPE; the pipeline
// then counts as failed and the branch that matched is not taken. Measured on main on 2026-12-16:
// 38 commits and 143 KB of messages since v2.9.0, 27 of them fix or perf, and `make version-next`
// proposed v2.9.0. A match at the END of the text was still found, because grep had then read all
// of it, which is the fourth row: a breaking change in the newest commit, a feat in the oldest,
// proposed as a minor.
//
// Two histories, because the script reads two texts: eight commits of 64 KiB each make the bodies
// long, and two thousand commits make the subjects long. Every row but the last failed on the
// script before this change, in both; the last, a match at the end of the text, is the one the
// pipeline still answered.
func TestVersionHelperReadsALongHistory(t *testing.T) {
	const filler = "chore(deps): bump a group of actions in the workflows of the repository"
	cases := []struct {
		name   string
		oldest string // subject of the oldest commit; a filler when empty
		newest string // subject of the newest commit
		footer string // a footer at the end of the newest commit's body
		want   string
	}{
		{name: "a fix in the newest commit is a patch", newest: "fix(scan): correct a column", want: "v1.0.1"},
		{name: "a feat in the newest commit is a minor", newest: "feat(scan): accept a new input", want: "v1.1.0"},
		{name: "a breaking fix in the newest commit is a major", newest: "fix(json)!: report relative paths", want: "v2.0.0"},
		{name: "a breaking fix in the newest commit and a feat in the oldest is a major",
			oldest: "feat(scan): accept a new input", newest: "fix(json)!: report relative paths", want: "v2.0.0"},
		{name: "a footer in the newest commit is a major",
			newest: "chore: retune", footer: "BREAKING CHANGE: output moved\n", want: "v2.0.0"},
		{name: "a fix in the oldest commit is a patch", oldest: "fix(scan): correct a column", newest: filler, want: "v1.0.1"},
	}
	histories := []struct {
		name    string
		commits int
		body    int // bytes of padding in each commit's body
	}{
		{"long messages", 8, 64 << 10},
		{"many commits", 2000, 128},
	}
	for _, h := range histories {
		for _, tc := range cases {
			t.Run(h.name+"/"+tc.name, func(t *testing.T) {
				r := newRepo(t)
				messages := make([]string, h.commits)
				for i := range messages {
					subject, footer := filler, ""
					switch {
					case i == 0 && tc.oldest != "":
						subject = tc.oldest
					case i == h.commits-1:
						subject, footer = tc.newest, tc.footer
					}
					messages[i] = subject + "\n\n" + padding(h.body) + "\n" + footer
				}
				r.commits(messages...)

				// Each text has to be longer than a pipe holds several times over where it is the
				// long one, or this is not the case the test is named for.
				subjects, bodies := len(r.git("log", "v1.0.0..HEAD", "--format=%s")), len(r.git("log", "v1.0.0..HEAD", "--format=%b"))
				if (h.commits > 100 && subjects < 128<<10) || bodies < 256<<10 {
					t.Fatalf("the history has %d bytes of subjects and %d of bodies: too short for this test", subjects, bodies)
				}
				if got := r.next(); got != tc.want {
					t.Errorf("proposed %q, want %s", got, tc.want)
				}
			})
		}
	}
}

// `status` and `bump` on two thousand commits whose bodies hold lines that start with a word of hex
// letters.
//
// `status` printed "<short sha> <subject>" lines through `| head -10`. head closes the pipe after ten
// lines, the writer is ended by SIGPIPE when it has more to write, and under `set -o pipefail` and
// `set -e` the script ended there: measured on main with 37 commits since v2.9.0, exit 141 and no
// last line. The list also held body lines, for the reason the test above gives, and `bump` wrote
// the same list into the tag's message.
func TestVersionHelperStatusAndBumpOnALongHistory(t *testing.T) {
	r := newRepo(t)
	messages := make([]string, 2000)
	for i := range messages {
		messages[i] = fmt.Sprintf("fix(scan): correct case %04d of the column reading on a long line of text\n\n"+
			"a note: the column is counted from the start of the line\nbad input is refused\n", i)
	}
	r.commits(messages...)
	// The ten newest, as git itself lists them.
	want := strings.TrimSpace(r.git("log", "v1.0.0..HEAD", "-n", "10", "--format=%h %s"))
	if n := strings.Count(want, "\n") + 1; n != 10 {
		t.Fatalf("git lists %d commits, want 10", n)
	}
	// All the subject lines together are more than a pipe holds several times over.
	if n := len(r.git("log", "v1.0.0..HEAD", "--format=%h %s")); n < 128<<10 {
		t.Fatalf("the subject lines are %d bytes: too short for this test", n)
	}

	t.Run("status", func(t *testing.T) {
		out, status := r.helper(nil, "status")
		if status != 0 {
			t.Fatalf("status: exit %d\n%s", status, out)
		}
		for _, line := range []string{"Current version: v1.0.0", "Next version: v1.0.1", "Bump type: patch"} {
			if !strings.Contains(out, line) {
				t.Errorf("status does not say %q:\n%s", line, out)
			}
		}
		_, list, found := strings.Cut(out, "Commits since last tag:\n")
		if !found {
			t.Fatalf("status prints no list:\n%s", out)
		}
		list, last, found := strings.Cut(list, "\n✅ ")
		if !found || strings.TrimSpace(last) != "Ready for patch release: v1.0.1" {
			t.Errorf("status does not end with the release line:\n%s", out)
		}
		if list != want {
			t.Errorf("status lists\n%s\nwant the ten newest commits\n%s", list, want)
		}
	})

	t.Run("bump", func(t *testing.T) {
		out, status := r.helper(nil, "bump")
		if status != 0 {
			t.Fatalf("bump: exit %d\n%s", status, out)
		}
		if kind := strings.TrimSpace(r.git("cat-file", "-t", "refs/tags/v1.0.1")); kind != "tag" {
			t.Fatalf("v1.0.1 is a %q, want an annotated tag", kind)
		}
		message := strings.TrimSpace(r.git("tag", "-l", "--format=%(contents)", "v1.0.1"))
		if wantMessage := "Release v1.0.1\n\nChanges in this release:\n" + want; message != wantMessage {
			t.Errorf("the tag's message is\n%s\nwant\n%s", message, wantMessage)
		}
	})
}

// ---------------------------------------------------------------- bump, release and push

// newRepoWithRemote is newRepo with a remote named origin: a bare repository beside it.
func newRepoWithRemote(t *testing.T) *repo {
	t.Helper()
	r := newRepo(t)
	remote := filepath.Join(t.TempDir(), "remote.git")
	r.git("init", "-q", "--bare", remote)
	r.git("remote", "add", "origin", remote)
	return r
}

// tags lists the tags of the repository, or of its remote, in one line.
func (r *repo) tags(remote bool) string {
	r.t.Helper()
	if !remote {
		return strings.Join(strings.Fields(r.git("tag", "-l")), " ")
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(r.git("ls-remote", "--tags", "origin")), "\n") {
		if _, ref, ok := strings.Cut(line, "refs/tags/"); ok && !strings.HasSuffix(ref, "^{}") {
			names = append(names, ref)
		}
	}
	return strings.Join(names, " ")
}

// `bump`, `release` and `push` with no version.
//
// Each of the three began with `local`, outside any function. bash refuses the word there and the
// script runs under `set -e`, so `make version-bump` and `make version-release` ended with "local:
// can only be used in a function" and exit 1 before reading a single commit. Every case here failed
// on the script before this change.
func TestVersionHelperBumpReleaseAndPushWithNoVersion(t *testing.T) {
	t.Run("bump tags the next version and pushes nothing", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.commits("fix(scan): correct a column\n")
		out, status := r.helper(nil, "bump")
		if status != 0 {
			t.Fatalf("bump: exit %d\n%s", status, out)
		}
		if got := r.tags(false); got != "v1.0.0 v1.0.1" {
			t.Errorf("tags after bump: %q, want v1.0.0 and v1.0.1", got)
		}
		if got := r.tags(true); got != "" {
			t.Errorf("bump pushed %q", got)
		}
	})

	t.Run("bump with nothing to release makes no tag", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.commits("docs: fix a typo\n")
		out, status := r.helper(nil, "bump")
		if status != 0 || !strings.Contains(out, "No significant changes found - no release needed") {
			t.Errorf("bump: exit %d\n%s", status, out)
		}
		if got := r.tags(false); got != "v1.0.0" {
			t.Errorf("tags after bump: %q, want v1.0.0 alone", got)
		}
	})

	t.Run("release tags the next version and pushes it", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.commits("feat(scan): accept a new input\n")
		out, status := r.helper(nil, "release")
		if status != 0 {
			t.Fatalf("release: exit %d\n%s", status, out)
		}
		if got := r.tags(true); got != "v1.1.0" {
			t.Errorf("tags on the remote after release: %q, want v1.1.0", got)
		}
		if tip, tag := r.git("rev-parse", "HEAD"), r.git("rev-parse", "v1.1.0^{commit}"); tip != tag {
			t.Errorf("v1.1.0 is on %s, want the newest commit %s", strings.TrimSpace(tag), strings.TrimSpace(tip))
		}
	})

	t.Run("release with nothing to release pushes nothing", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.commits("chore(deps): bump a group of actions\n")
		out, status := r.helper(nil, "release")
		if status != 0 || !strings.Contains(out, "No significant changes found - no release needed") {
			t.Errorf("release: exit %d\n%s", status, out)
		}
		if local, remote := r.tags(false), r.tags(true); local != "v1.0.0" || remote != "" {
			t.Errorf("tags after release: %q here and %q on the remote, want v1.0.0 here and none there", local, remote)
		}
	})

	t.Run("push with no version pushes the tag bump made", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.commits("fix(scan): correct a column\n")
		if out, status := r.helper(nil, "bump"); status != 0 {
			t.Fatalf("bump: exit %d\n%s", status, out)
		}
		out, status := r.helper(nil, "push")
		if status != 0 {
			t.Fatalf("push: exit %d\n%s", status, out)
		}
		if got := r.tags(true); got != "v1.0.1" {
			t.Errorf("tags on the remote after push: %q, want v1.0.1", got)
		}
	})
}

// `push` of a named tag.
func TestVersionHelperPush(t *testing.T) {
	setup := func(t *testing.T) *repo {
		r := newRepoWithRemote(t)
		r.commits("fix(scan): correct a column\n")
		r.git("tag", "v1.0.1")
		return r
	}
	onRemote := func(r *repo) bool {
		return strings.Contains(r.git("ls-remote", "--tags", "origin"), "refs/tags/v1.0.1")
	}

	// CI_PIPELINE_URL is set only inside a pipeline, and the script runs under `set -u`: it pushed
	// the tag and then ended with "CI_PIPELINE_URL: unbound variable" and exit 1, so a release that
	// was under way read as a failed command.
	t.Run("exits 0 after the push when CI_PIPELINE_URL is not set", func(t *testing.T) {
		r := setup(t)
		out, status := r.helper(nil, "push", "v1.0.1")
		if !onRemote(r) {
			t.Fatalf("the tag did not reach the remote (exit %d):\n%s", status, out)
		}
		if status != 0 || strings.Contains(out, "unbound variable") {
			t.Errorf("push: exit %d after the tag was pushed:\n%s", status, out)
		}
		if strings.Contains(out, "Monitor progress") {
			t.Errorf("push names a pipeline it was not given:\n%s", out)
		}
	})

	t.Run("names the pipeline when CI_PIPELINE_URL is set", func(t *testing.T) {
		r := setup(t)
		out, status := r.helper([]string{"CI_PIPELINE_URL=https://ci.invalid/pipelines/7"}, "push", "v1.0.1")
		if status != 0 || !onRemote(r) {
			t.Fatalf("push: exit %d\n%s", status, out)
		}
		if !strings.Contains(out, "Monitor progress at: https://ci.invalid/pipelines/7") {
			t.Errorf("push does not name the pipeline:\n%s", out)
		}
	})

	t.Run("refuses a tag that does not exist", func(t *testing.T) {
		r := setup(t)
		out, status := r.helper(nil, "push", "v1.0.2")
		if status == 0 || !strings.Contains(out, "Tag v1.0.2 does not exist locally") {
			t.Errorf("push of a missing tag: exit %d\n%s", status, out)
		}
		if strings.Contains(r.git("ls-remote", "--tags", "origin"), "v1.0.2") {
			t.Error("a tag that does not exist reached the remote")
		}
	})

	// The name is looked up as a tag. Looked up as any ref, a branch called v1.0.2 would pass, and
	// `git push origin v1.0.2` would then publish the branch.
	t.Run("refuses a branch that has the tag's name", func(t *testing.T) {
		r := setup(t)
		r.git("branch", "v1.0.2")
		out, status := r.helper(nil, "push", "v1.0.2")
		if status == 0 || !strings.Contains(out, "Tag v1.0.2 does not exist locally") {
			t.Errorf("push of a branch name: exit %d\n%s", status, out)
		}
		if refs := r.git("ls-remote", "origin"); strings.Contains(refs, "v1.0.2") {
			t.Errorf("a branch reached the remote:\n%s", refs)
		}
	})

	// The script asked `git tag -l | grep -q` whether the tag exists: the pipeline of the long
	// history. With more tag names than a pipe holds and the wanted one early in the list, git is
	// ended by SIGPIPE and the tag reads as missing. Six thousand long names after "v1.0.1".
	t.Run("finds the tag among six thousand", func(t *testing.T) {
		r := setup(t)
		seed := strings.TrimSpace(r.git("rev-parse", "v1.0.0"))
		var refs strings.Builder
		for i := 0; i < 6000; i++ {
			fmt.Fprintf(&refs, "create refs/tags/zz-a-tag-with-a-long-name-so-that-the-list-is-long-%05d %s\n", i, seed)
		}
		r.gitIn(refs.String(), "update-ref", "--stdin")
		if n := len(r.git("tag", "-l")); n < 256<<10 {
			t.Fatalf("the tag list is %d bytes: too short for this test", n)
		}
		out, status := r.helper(nil, "push", "v1.0.1")
		if status != 0 || !onRemote(r) {
			t.Errorf("push: exit %d\n%s", status, out)
		}
	})
}

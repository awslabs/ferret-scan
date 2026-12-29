// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package versionhelper_test

// scripts/create-release.sh (#1313): the release cut by hand. It asks for a `y`, then creates and
// pushes a tag, and a pushed tag starts the release. With no version given it proposed one from the
// commits since the last tag with patterns of its own, which named unscoped types: in a repository
// where every commit is scoped, a feature and a breaking change were both offered as a patch.
//
// The version is now scripts/version-helper.sh's to decide. These tests run the real script against
// scratch repositories, as the helper's tests beside them do:
//
//   - TestCreateReleaseProposesWhatTheHelperProposes: one commit after the tag, for each kind.
//   - TestCreateReleaseAsksTheHelper: with a stand-in for the helper, the answer shown is the
//     helper's and an answer that is not a version tags nothing.
//   - TestCreateReleaseOnALongHistory: two thousand commits, where the script used to end with
//     exit 141 after its list.
//   - TestCreateReleaseTagsOnlyOnAYes, TestCreateReleaseWithAGivenVersion and
//     TestCreateReleaseGuards: what the script adds around the version, which must stay.
//   - TestVersionHelperBumpType: the helper command the script asks.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// createReleaseScript is the real script, beside the helper.
func (r *repo) createReleaseScript() string {
	return filepath.Join(filepath.Dir(r.script), "create-release.sh")
}

// createRelease runs a copy of create-release.sh (the real one when script is empty) in the
// repository, with answer on its standard input, and returns its output without colour codes and
// its exit status.
func (r *repo) createRelease(script, answer string, extraEnv []string, args ...string) (string, int) {
	r.t.Helper()
	if script == "" {
		script = r.createReleaseScript()
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...) // #nosec G204 -- the repository's own script, arguments from this test
	cmd.Dir = r.dir
	cmd.Env = r.env(extraEnv...)
	cmd.Stdin = strings.NewReader(answer)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	status := 0
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		status = exit.ExitCode()
	case err != nil:
		r.t.Fatalf("create-release %v: %v", args, err)
	}
	return ansi.ReplaceAllString(out.String(), ""), status
}

var proposedVersion = regexp.MustCompile(`New version will be: (\S+)`)

// proposed returns the version the script said it would tag, or "" when it said none.
func proposed(out string) string {
	if m := proposedVersion.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// Every commit of this repository is scoped, and the script named unscoped types: a scoped feat and
// a scoped breaking fix were both "No conventional commits found, defaulting to patch bump". It read
// subjects only, so a footer was never seen, and it matched anywhere, so a subject that quotes a
// type in prose was a release of that type. On the script before this change the first two rows,
// the footer row and the quoting row fail.
func TestCreateReleaseProposesWhatTheHelperProposes(t *testing.T) {
	scriptPath(t)
	cases := []struct {
		name, message, want, says string
	}{
		{"a scoped feat", "feat(scan): accept a new input", "v1.1.0", "Minor version bump detected"},
		{"a scoped breaking fix", "fix(json)!: report relative paths", "v2.0.0", "Major version bump detected"},
		{"a scoped fix", "fix(scan): correct a column", "v1.0.1", "Patch version bump detected"},
		{"an unscoped feat", "feat: accept a new input", "v1.1.0", "Minor version bump detected"},
		{"a scoped perf", "perf(secrets): read each line once", "v1.0.1", "Patch version bump detected"},
		{"a breaking footer in the body", "chore(config): retune\n\nBREAKING CHANGE: the output moved", "v2.0.0", "Major version bump detected"},
		{"a subject that quotes two types", "docs(contributing): say what feat: and fix! mean", "v1.0.1", "defaulting to patch bump"},
		{"a body that quotes a type", "docs: the commit types\n\nfeat: is a feature", "v1.0.1", "defaulting to patch bump"},
		{"a dependency update", "chore(deps): bump a module", "v1.0.1", "defaulting to patch bump"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRepo(t)
			r.commits(c.message)
			out, status := r.createRelease("", "n", nil)
			if status != 0 {
				t.Fatalf("exit %d\n%s", status, out)
			}
			if got := proposed(out); got != c.want || !strings.Contains(out, c.says) {
				t.Errorf("proposed %q, want %s, and the output should say %q:\n%s", got, c.want, c.says, out)
			}
			// The helper is the one that decides. Where it proposes no release (it answers the tag
			// that exists), the script proposes a patch and says that it is a default.
			helper := r.next()
			if defaulted := strings.Contains(c.says, "defaulting"); (defaulted && helper != "v1.0.0") || (!defaulted && helper != c.want) {
				t.Errorf("the helper proposes %s for the same history", helper)
			}
			if got := r.tags(false); got != "v1.0.0" {
				t.Errorf("an n at the prompt left the tags %q", got)
			}
		})
	}
}

// standInHelper writes a copy of create-release.sh beside a stand-in for version-helper.sh, which
// records each command it is asked and answers from the environment. It returns the copy.
func standInHelper(t *testing.T, r *repo) (script, log string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "scripts")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	real, err := os.ReadFile(r.createReleaseScript())
	if err != nil {
		t.Fatal(err)
	}
	script = filepath.Join(dir, "create-release.sh")
	if err := os.WriteFile(script, real, 0o600); err != nil {
		t.Fatal(err)
	}
	log = filepath.Join(dir, "asked.log")
	const standIn = `#!/bin/bash
echo "$*" >> "$STANDIN_LOG"
case "$1" in
bump-type)
    [ -z "${STANDIN_TYPE_FAILS:-}" ] || exit 3
    echo "${STANDIN_TYPE:-}"
    ;;
next)
    [ -z "${STANDIN_NEXT_FAILS:-}" ] || exit 3
    echo "${STANDIN_NEXT:-}"
    ;;
check-pin)
    [ -z "${STANDIN_PIN_FAILS:-}" ] || exit 1
    ;;
*)
    exit 64
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "version-helper.sh"), []byte(standIn), 0o600); err != nil {
		t.Fatal(err)
	}
	return script, log
}

// The version shown is the helper's answer, whatever the commits are; and an answer that is not a
// bump type or a version ends the script before the prompt, so a `y` typed ahead tags nothing. The
// last thing asked is whether the commit may be tagged as that version (check-pin, #1315).
func TestCreateReleaseAsksTheHelper(t *testing.T) {
	scriptPath(t)
	cases := []struct {
		name   string
		env    []string
		status int
		want   string // the proposed version, "" for none
		says   string
		asked  string // the commands the helper was asked, in order
	}{
		{"a minor", []string{"STANDIN_TYPE=minor", "STANDIN_NEXT=v9.9.9"}, 0, "v9.9.9", "Minor version bump detected", "bump-type next check-pin v9.9.9"},
		{"a major", []string{"STANDIN_TYPE=major", "STANDIN_NEXT=v9.0.0"}, 0, "v9.0.0", "Major version bump detected", "bump-type next check-pin v9.0.0"},
		{"a patch", []string{"STANDIN_TYPE=patch", "STANDIN_NEXT=v8.7.6"}, 0, "v8.7.6", "Patch version bump detected", "bump-type next check-pin v8.7.6"},
		{"no release: a patch of the last tag, and next is not asked", []string{"STANDIN_TYPE=none", "STANDIN_NEXT=v7.7.7"}, 0, "v1.0.1", "defaulting to patch bump", "bump-type check-pin v1.0.1"},
		{"a type that is not one", []string{"STANDIN_TYPE=banana", "STANDIN_NEXT=v9.9.9"}, 1, "", "'banana', which is not a bump type", "bump-type"},
		{"no type", []string{"STANDIN_NEXT=v9.9.9"}, 1, "", "which is not a bump type", "bump-type"},
		{"the type cannot be read", []string{"STANDIN_TYPE_FAILS=1"}, 1, "", "could not read the commits since v1.0.0", "bump-type"},
		{"a version that is not one", []string{"STANDIN_TYPE=patch", "STANDIN_NEXT=banana"}, 1, "", "'banana', which is not a version", "bump-type next"},
		{"a version with no v", []string{"STANDIN_TYPE=patch", "STANDIN_NEXT=1.0.1"}, 1, "", "which is not a version", "bump-type next"},
		{"a version and more", []string{"STANDIN_TYPE=patch", "STANDIN_NEXT=v1.0.1 --force"}, 1, "", "which is not a version", "bump-type next"},
		{"two parts", []string{"STANDIN_TYPE=minor", "STANDIN_NEXT=v1.1"}, 1, "", "which is not a version", "bump-type next"},
		{"no version", []string{"STANDIN_TYPE=patch"}, 1, "", "which is not a version", "bump-type next"},
		{"the version cannot be proposed", []string{"STANDIN_TYPE=patch", "STANDIN_NEXT_FAILS=1"}, 1, "", "could not propose a version", "bump-type next"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRepoWithRemote(t)
			r.commits("fix(scan): correct a column")
			script, log := standInHelper(t, r)
			out, status := r.createRelease(script, "y", append(c.env, "STANDIN_LOG="+log))
			if status != c.status || proposed(out) != c.want || !strings.Contains(out, c.says) {
				t.Errorf("exit %d and proposed %q, want exit %d and %q, and the output should say %q:\n%s", status, proposed(out), c.status, c.want, c.says, out)
			}
			asked, err := os.ReadFile(log) // #nosec G304 -- a path under t.TempDir()
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(strings.Fields(string(asked)), " "); got != c.asked {
				t.Errorf("the helper was asked %q, want %q", got, c.asked)
			}
			wantTags := "v1.0.0"
			if c.want != "" {
				wantTags += " " + c.want
			}
			if local, remote := r.tags(false), r.tags(true); local != wantTags || remote != c.want {
				t.Errorf("tags %q here and %q on the remote, want %q and %q", local, remote, wantTags, c.want)
			}
		})
	}

	// The helper says the commit does not name that version: the version was shown, and nothing is tagged.
	refused := newRepoWithRemote(t)
	refused.commits("fix(scan): correct a column")
	script, log := standInHelper(t, refused)
	out, status := refused.createRelease(script, "y", []string{"STANDIN_TYPE=patch", "STANDIN_NEXT=v8.7.6", "STANDIN_PIN_FAILS=1", "STANDIN_LOG=" + log})
	if status != 1 || proposed(out) != "v8.7.6" || !strings.Contains(out, "No tag was created") || refused.tags(false) != "v1.0.0" || refused.tags(true) != "" {
		t.Errorf("a refused pin: exit %d, proposed %q, tags %q, want exit 1 and no tag:\n%s", status, proposed(out), refused.tags(false), out)
	}

	// With no helper beside it the script decides nothing by itself.
	r := newRepoWithRemote(t)
	r.commits("feat(scan): accept a new input")
	alone := filepath.Join(t.TempDir(), "create-release.sh")
	real, err := os.ReadFile(r.createReleaseScript())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alone, real, 0o600); err != nil {
		t.Fatal(err)
	}
	out, status = r.createRelease(alone, "y", nil)
	if status != 1 || !strings.Contains(out, "Cannot find") || proposed(out) != "" || r.tags(false) != "v1.0.0" {
		t.Errorf("no helper: exit %d, tags %q, want exit 1 and no tag:\n%s", status, r.tags(false), out)
	}
	// A version given as an argument needs no helper.
	if out, status := r.createRelease(alone, "y", nil, "1.5.0"); status != 0 || r.tags(true) != "v1.5.0" {
		t.Errorf("no helper and a given version: exit %d, remote tags %q, want v1.5.0 pushed:\n%s", status, r.tags(true), out)
	}
}

// The list was `echo "$COMMITS" | head -10` under `set -o pipefail`: with two thousand commits the
// script printed ten of them and ended with exit 141, before it proposed anything. The feature is
// the oldest commit, far from the ten that are listed.
func TestCreateReleaseOnALongHistory(t *testing.T) {
	scriptPath(t)
	r := newRepoWithRemote(t)
	messages := []string{"feat(scan): the one feature of this history"}
	for i := 1; i < 2000; i++ {
		messages = append(messages, "fix(scan): correct a column in one more place of a long history, so that the list is long")
	}
	r.commits(messages...)
	if n := len(r.git("log", "v1.0.0..HEAD", "--format=%s")); n < 128*1024 {
		t.Fatalf("the subjects are %d bytes, want more than a pipe holds", n)
	}

	out, status := r.createRelease("", "n", nil)
	if status != 0 || proposed(out) != "v1.1.0" || !strings.Contains(out, "Minor version bump detected") {
		t.Fatalf("exit %d, proposed %q, want exit 0 and v1.1.0:\n%s", status, proposed(out), out)
	}
	if !strings.Contains(out, "Commits since last tag (2000, the newest first):") {
		t.Errorf("the list's heading does not count the commits:\n%s", out)
	}
	// The list is the ten newest commits as git gives them, and the tag's message carries the same.
	newest := strings.TrimSpace(r.git("log", "v1.0.0..HEAD", "-n", "10", "--format=%h %s"))
	_, after, _ := strings.Cut(out, "the newest first):\n")
	listed, _, _ := strings.Cut(after, "\nℹ") // the next line the script prints is a note, with its mark
	if strings.TrimSpace(listed) != newest || strings.Count(newest, "\n") != 9 {
		t.Errorf("the list is\n%s\nwant the ten newest commits\n%s", listed, newest)
	}

	if out, status := r.createRelease("", "y", nil); status != 0 || r.tags(true) != "v1.1.0" {
		t.Fatalf("y: exit %d, remote tags %q\n%s", status, r.tags(true), out)
	}
	want := "Release v1.1.0\n\nChanges in this release:\n" + newest
	if got := strings.TrimSpace(r.git("tag", "-l", "--format=%(contents)", "v1.1.0")); got != want {
		t.Errorf("the tag's message is\n%s\nwant\n%s", got, want)
	}
}

// Nothing is tagged without a y, and a y tags and pushes.
func TestCreateReleaseTagsOnlyOnAYes(t *testing.T) {
	scriptPath(t)
	r := newRepoWithRemote(t)
	r.commits("feat(scan): accept a new input")
	for _, answer := range []string{"n", "N", "\n", "x", "", "no\n"} {
		out, _ := r.createRelease("", answer, nil)
		if local, remote := r.tags(false), r.tags(true); local != "v1.0.0" || remote != "" {
			t.Fatalf("answer %q: tags %q here and %q on the remote, want none new:\n%s", answer, local, remote, out)
		}
		if answer != "" && !strings.Contains(out, "Release cancelled") {
			t.Errorf("answer %q: the script does not say the release was cancelled:\n%s", answer, out)
		}
	}
	out, status := r.createRelease("", "Y", nil)
	if status != 0 || !strings.Contains(out, "Tag v1.1.0 pushed successfully") {
		t.Fatalf("Y: exit %d\n%s", status, out)
	}
	if local, remote := r.tags(false), r.tags(true); local != "v1.0.0 v1.1.0" || remote != "v1.1.0" {
		t.Errorf("Y: tags %q here and %q on the remote", local, remote)
	}
	if kind := strings.TrimSpace(r.git("cat-file", "-t", "v1.1.0")); kind != "tag" {
		t.Errorf("v1.1.0 is a %s, want an annotated tag", kind)
	}
	// The tag is on the commit that was HEAD, and a second run has nothing to release.
	if tagged, head := strings.TrimSpace(r.git("rev-parse", "v1.1.0^{commit}")), strings.TrimSpace(r.git("rev-parse", "HEAD")); tagged != head {
		t.Errorf("the tag is on %s, HEAD is %s", tagged, head)
	}
	if out, status := r.createRelease("", "y", nil); status != 0 || !strings.Contains(out, "Nothing to release") || r.tags(false) != "v1.0.0 v1.1.0" {
		t.Errorf("a second run: exit %d, tags %q\n%s", status, r.tags(false), out)
	}
}

// A version given as an argument is used as given, with a v in front when it has none.
func TestCreateReleaseWithAGivenVersion(t *testing.T) {
	scriptPath(t)
	r := newRepoWithRemote(t)
	r.commits("fix(scan): correct a column")
	out, status := r.createRelease("", "n", nil, "v3.4.5")
	if status != 0 || proposed(out) != "v3.4.5" || !strings.Contains(out, "Using provided version: v3.4.5") || r.tags(false) != "v1.0.0" {
		t.Errorf("v3.4.5 and n: exit %d, proposed %q, tags %q\n%s", status, proposed(out), r.tags(false), out)
	}
	if strings.Contains(out, "bump detected") || strings.Contains(out, "defaulting") {
		t.Errorf("a given version was decided again from the commits:\n%s", out)
	}
	out, status = r.createRelease("", "y", nil, "3.4.5")
	if status != 0 || proposed(out) != "v3.4.5" || r.tags(true) != "v3.4.5" {
		t.Errorf("3.4.5 and y: exit %d, proposed %q, remote tags %q\n%s", status, proposed(out), r.tags(true), out)
	}
}

// What must hold before any version is proposed.
func TestCreateReleaseGuards(t *testing.T) {
	scriptPath(t)

	t.Run("no commit since the tag", func(t *testing.T) {
		r := newRepoWithRemote(t)
		out, status := r.createRelease("", "y", nil)
		if status != 0 || !strings.Contains(out, "Nothing to release") || proposed(out) != "" || r.tags(false) != "v1.0.0" {
			t.Errorf("exit %d, tags %q\n%s", status, r.tags(false), out)
		}
	})

	t.Run("another branch", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.commits("feat(scan): accept a new input")
		r.git("switch", "-q", "-c", "topic")
		out, status := r.createRelease("", "y", nil)
		if status != 1 || !strings.Contains(out, "Must be on main or master") || r.tags(false) != "v1.0.0" {
			t.Errorf("exit %d, tags %q\n%s", status, r.tags(false), out)
		}
	})

	t.Run("a change that is not committed", func(t *testing.T) {
		r := newRepoWithRemote(t)
		file := filepath.Join(r.dir, "notes.txt")
		if err := os.WriteFile(file, []byte("one\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r.git("add", "notes.txt")
		r.git("commit", "-q", "-m", "feat(scan): accept a new input")
		if err := os.WriteFile(file, []byte("two\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, status := r.createRelease("", "y", nil)
		if status != 1 || !strings.Contains(out, "uncommitted changes") || r.tags(false) != "v1.0.0" {
			t.Errorf("exit %d, tags %q\n%s", status, r.tags(false), out)
		}
	})
}

// `bump-type` is the helper's answer to "what do these commits call for", in one word.
func TestVersionHelperBumpType(t *testing.T) {
	scriptPath(t)
	for _, c := range []struct{ message, want, next string }{
		{"feat(scan): accept a new input", "minor", "v1.1.0"},
		{"fix(json)!: report relative paths", "major", "v2.0.0"},
		{"chore(config): retune\n\nBREAKING CHANGE: the output moved", "major", "v2.0.0"},
		{"fix(scan): correct a column", "patch", "v1.0.1"},
		{"refactor(scan): one function", "patch", "v1.0.1"},
		{"docs(contributing): say what feat: and fix! mean", "none", "v1.0.0"},
		{"chore(deps): bump a module", "none", "v1.0.0"},
	} {
		r := newRepo(t)
		r.commits(c.message)
		out, status := r.helper(nil, "bump-type")
		if status != 0 || out != c.want+"\n" {
			t.Errorf("%q: bump-type printed %q (exit %d), want %s alone", c.message, out, status, c.want)
		}
		if next := r.next(); next != c.next {
			t.Errorf("%q: next is %s, want %s", c.message, next, c.next)
		}
	}
}

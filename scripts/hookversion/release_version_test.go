// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package hookversion_test

// scripts/release-version.sh: one release version in every place the repository tells a user to
// copy one. The places (a `rev:` of this hook, an image tag) were moved by hand after each release,
// and by hand some were never moved: with v2.9.1 released, one guide said to pin image 1.10.0,
// another 1.2.3, and both install scripts printed `rev: v1.0.0`.
//
//   - TestReleaseVersionFindsPlacesByShape, TestReleaseVersionCheck and TestReleaseVersionSet run
//     the real script in a scratch repository whose files hold every shape that is a place and the
//     shapes that must not be taken for one.
//   - TestReleaseVersionOnThisRepository runs it here: every place of this repository names the
//     release the hook file pins.
//   - TestReleaseVersionWorkflow reads the workflow that runs the check on every pull request.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// tree is a scratch repository with the two scripts under scripts/, as they are here.
type tree struct {
	t   *testing.T
	dir string
}

const hookYAML = "- id: ferret-scan\n  entry: ferret-scan\n  language: python\n"

// newTree writes the files (name to content), a hook file that pins `pinned` unless a file of that
// name is given, and adds every file to git except those in untracked.
func newTree(t *testing.T, pinned string, files map[string]string, untracked ...string) *tree {
	t.Helper()
	needBash(t)
	tr := &tree{t: t, dir: t.TempDir()}
	tr.git("init", "-q", "-b", "main", ".")
	for _, name := range []string{"hook-version.sh", "release-version.sh"} {
		src, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		tr.write("scripts/"+name, string(src))
	}
	if _, ok := files[".pre-commit-hooks.yaml"]; !ok {
		tr.write(".pre-commit-hooks.yaml", hookYAML+pin(pinned)+"\n")
	}
	skip := map[string]bool{}
	for _, u := range untracked {
		skip[u] = true
	}
	for name, content := range files {
		tr.write(name, content)
	}
	tr.git("add", "-A")
	for u := range skip {
		tr.git("rm", "-q", "--cached", u)
	}
	return tr
}

func (tr *tree) git(args ...string) {
	tr.t.Helper()
	cmd := exec.Command("git", args...) // #nosec G204 -- literal arguments from this test
	cmd.Dir = tr.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		tr.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func (tr *tree) write(name, content string) {
	tr.t.Helper()
	p := filepath.Join(tr.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		tr.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil { // #nosec G306 -- a fixture; the mode is asserted below
		tr.t.Fatal(err)
	}
}

func (tr *tree) read(name string) string {
	tr.t.Helper()
	data, err := os.ReadFile(filepath.Join(tr.dir, filepath.FromSlash(name))) // #nosec G304 -- a path under t.TempDir()
	if err != nil {
		tr.t.Fatal(err)
	}
	return string(data)
}

// snapshot returns every file of the tree but .git, name to content.
func (tr *tree) snapshot() map[string]string {
	tr.t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(tr.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(tr.dir, p)
		out[filepath.ToSlash(rel)] = tr.read(rel)
		return nil
	})
	if err != nil {
		tr.t.Fatal(err)
	}
	return out
}

// rv runs the tree's copy of release-version.sh and returns its output (both streams) and status.
func (tr *tree) rv(args ...string) (string, int) {
	tr.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(tr.dir, "scripts", "release-version.sh")}, args...)...) // #nosec G204 -- the repository's own script
	cmd.Dir = tr.t.TempDir()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return out.String(), exit.ExitCode()
	case err != nil:
		tr.t.Fatalf("the script did not run: %v\n%s", err, out.String())
	}
	return out.String(), 0
}

const (
	ours   = "  - repo: https://github.com/awslabs/ferret-scan\n"
	stale  = ours + "    rev: v1.0.0\n" // in a file that is not searched: it must not be listed or written
	guide  = "docs/guide.md"
	readme = "README.md"
)

// shapes is one of every line that is a place, among the lines that must not be taken for one.
func shapes() map[string]string {
	return map[string]string{
		readme: "repos:\n" + ours + "    rev: v2.9.1\n    hooks:\n      - id: ferret-scan\n" +
			"  - repo: https://github.com/Yelp/detect-secrets\n    rev: v1.4.0\n",
		guide: "# Guide\n" +
			"```yaml\n" + ours + "    rev: v2.9.1  # pin to a release tag\n```\n" + // 4
			"At `rev: v2.9.0` and earlier the hook asks for the newest scanner.\n" +
			"docker pull public.ecr.aws/awslabs/ferret-scan:2.9.1\n" + // 7
			"docker pull public.ecr.aws/awslabs/ferret-scan:latest\n" +
			"docker pull public.ecr.aws/g4m5x5s3/ferret-scan:2.9.1 && docker pull ghcr.io/awslabs/ferret-scan:2.9.1\n" + // 9, twice
			"docker build -t ferret-scan:1.0.0 .\n" +
			"The minor alias is public.ecr.aws/awslabs/ferret-scan:2.9 and a candidate public.ecr.aws/awslabs/ferret-scan:2.9.1-rc1\n" +
			"Another image: public.ecr.aws/awslabs/ferret-scan-mobile:2.9.1 and a longer tag public.ecr.aws/awslabs/ferret-scan:2.9.1.5\n" +
			"Pull public.ecr.aws/awslabs/ferret-scan:2.9.1.\n" + // 13, at the end of a sentence
			"  - repo: https://github.com/awslabs/ferret-scan-mobile\n    rev: v2.9.1\n" +
			"  - repo: https://github.com/someone/ferret-scan\n    rev: v2.9.1\n" +
			"  - repo: https://github.com/awslabs/ferret-scan.git\n      rev:   v2.9.1\t# after a tab\n" + // 19: another indent, more spaces
			"  - repo: git@github.com:awslabs/ferret-scan.git\n    rev: \"v2.9.1\"  # quoted\n" + // 21: over ssh, a quoted tag
			"  - repo: https://GitHub.com/AWSLabs/ferret-scan/\n    rev: 'v2.9.1'\n" + // 23: as GitHub also serves it
			"docker pull public.ecr.aws/an-alias_1/ferret-scan:2.9.1\n" + // 24
			"  - repo: https://github.com/awslabs-ferret-scan/hooks\n    rev: v2.9.1\n",
		"scripts/install.sh": "#!/bin/sh\necho \"    - repo: https://github.com/awslabs/ferret-scan\"\necho \"      rev: v2.9.1\"\n" +
			"echo '    - repo: https://github.com/awslabs/ferret-scan'\necho '      rev: v2.9.1'\n", // 3 and 5
		"scripts/install.ps1": "Write-Host \"    - repo: https://github.com/awslabs/ferret-scan\"\r\n" +
			"Write-Host \"      rev: v2.9.1\"\r\nWrite-Host \"done\"", // CRLF, and no newline at the end
		"docs/windows.md": "  - repo: https://github.com/awslabs/ferret-scan\r\n    rev: v2.9.1\r\n", // 2: YAML with CRLF
		// Not searched.
		"docs/picture.bin":                "\x00\x01\n" + stale, // not text
		"CHANGELOG.md":                    stale,
		"changelog.d/0001-an-entry.md":    stale,
		".pre-commit-config.yaml":         "repos:\n" + stale,
		"cmd/hook_test.go":                "package main\n\n/*\n" + stale + "*/\n",
		"internal/a/testdata/config.yaml": stale,
		"testdata/config.yaml":            stale,
		// Not tracked.
		"notes.md": stale,
	}
}

var shapePlaces = []string{
	"README.md:3: 2.9.1",
	"docs/guide.md:13: 2.9.1",
	"docs/guide.md:19: 2.9.1",
	"docs/guide.md:21: 2.9.1",
	"docs/guide.md:23: 2.9.1",
	"docs/guide.md:24: 2.9.1",
	"docs/guide.md:4: 2.9.1",
	"docs/guide.md:7: 2.9.1",
	"docs/guide.md:9: 2.9.1",
	"docs/guide.md:9: 2.9.1",
	"docs/windows.md:2: 2.9.1",
	"scripts/install.ps1:2: 2.9.1",
	"scripts/install.sh:3: 2.9.1",
	"scripts/install.sh:5: 2.9.1",
}

func listed(out string) []string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	sort.Strings(lines)
	return lines
}

func TestReleaseVersionFindsPlacesByShape(t *testing.T) {
	tr := newTree(t, "2.9.1", shapes(), "notes.md")
	out, status := tr.rv("list")
	if status != 0 {
		t.Fatalf("list: exit %d\n%s", status, out)
	}
	if got := listed(out); strings.Join(got, "\n") != strings.Join(shapePlaces, "\n") {
		t.Errorf("list:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(shapePlaces, "\n"))
	}
	if out, status := tr.rv("check"); status != 0 || !strings.Contains(out, "14 places name ferret-scan 2.9.1, the release the hook installs") {
		t.Errorf("check: exit %d\n%s", status, out)
	}
	for _, args := range [][]string{{}, {"status"}, {"list", "x"}, {"check", "v2.9.1", "x"}, {"set"}, {"set", "2.9.2", "x"}} {
		if out, status := tr.rv(args...); status != 2 || !strings.Contains(out, "usage: release-version.sh") {
			t.Errorf("%v: exit %d, want 2 and the usage\n%s", args, status, out)
		}
	}
}

func TestReleaseVersionCheck(t *testing.T) {
	needBash(t)
	place := func(v string) map[string]string {
		return map[string]string{readme: "repos:\n" + ours + "    rev: " + v + "\n", guide: "docker pull public.ecr.aws/awslabs/ferret-scan:2.9.1\n"}
	}
	cases := []struct {
		name   string
		pinned string
		files  map[string]string
		args   []string
		status int
		says   []string
	}{
		{"every place agrees", "2.9.1", place("v2.9.1"), nil, 0, []string{"2 places name ferret-scan 2.9.1"}},
		{"and it is the tag's", "2.9.1", place("v2.9.1"), []string{"v2.9.1"}, 0, []string{"and it is the release of v2.9.1"}},
		{"a hook reference is older", "2.9.1", place("v2.9.0"), nil, 1,
			[]string{"::error file=README.md,line=3,title=release version::README.md:3 names 2.9.0; the hook installs ferret-scan==2.9.1", "make set-release-version VERSION=2.9.1", "1 of 2 places"}},
		{"an image tag is older", "2.9.2", place("v2.9.2"), nil, 1, []string{"docs/guide.md:1 names 2.9.1; the hook installs ferret-scan==2.9.2", "1 of 2 places"}},
		{"a longer number is another release", "2.9.10", place("v2.9.1"), nil, 1, []string{"README.md:3 names 2.9.1", "2 of 2 places"}},
		{"a longer number is read whole", "2.9.10", map[string]string{readme: "repos:\n" + ours + "    rev: v2.9.10\n", guide: "docker pull public.ecr.aws/awslabs/ferret-scan:2.9.10\n"}, nil, 0,
			[]string{"2 places name ferret-scan 2.9.10"}},
		{"and a shorter one is not it", "2.9.1", map[string]string{readme: "repos:\n" + ours + "    rev: v2.9.10\n", guide: "docker pull public.ecr.aws/awslabs/ferret-scan:2.9.10\n"}, nil, 1,
			[]string{"README.md:3 names 2.9.10", "docs/guide.md:1 names 2.9.10", "2 of 2 places"}},
		{"a branch is not a release", "2.9.1", place("main"), nil, 1, []string{"README.md:3: `rev: main` is not a release tag", "1 of 2 places"}},
		{"a candidate is not a release", "2.9.1", place("v2.9.1-rc1"), nil, 1, []string{"`rev: v2.9.1-rc1` is not a release tag"}},
		{"a number with no v is not a release tag", "2.9.1", place("2.9.1"), nil, 1, []string{"`rev: 2.9.1` is not a release tag"}},
		{"a number with a leading zero is not one", "2.9.1", place("v2.09.1"), nil, 1, []string{"`rev: v2.09.1` is not a release tag"}},
		{"a tag glued to more text is not one", "2.9.1", place("v2.9.1#latest"), nil, 1, []string{"`rev: v2.9.1#latest` is not a release tag"}},
		{"the tag is another release", "2.9.1", place("v2.9.1"), []string{"v2.9.2"}, 1, []string{"a hook pinned with rev: v2.9.2 would run scanner 2.9.1"}},
		{"the tag has no v", "2.9.1", place("v2.9.1"), []string{"2.9.1"}, 2, []string{"not a release tag this script knows"}},
		{"no place at all", "2.9.1", map[string]string{"docs/other.md": "nothing here\n"}, nil, 1, []string{"found no place that names a release"}},
		{"the hook file pins nothing", "", map[string]string{".pre-commit-hooks.yaml": hookYAML + "  additional_dependencies: ['ferret-scan']\n", readme: "repos:\n" + ours + "    rev: v2.9.1\n"}, nil, 1,
			[]string{"does not pin the scanner to one release"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := newTree(t, c.pinned, c.files)
			out, status := tr.rv(append([]string{"check"}, c.args...)...)
			if status != c.status {
				t.Errorf("exit %d, want %d\n%s", status, c.status, out)
			}
			for _, s := range c.says {
				if !strings.Contains(out, s) {
					t.Errorf("the output does not say %q:\n%s", s, out)
				}
			}
			if c.status != 0 && strings.Contains(out, "places name ferret-scan") {
				t.Errorf("a failed check says the places agree:\n%s", out)
			}
		})
	}
}

func TestReleaseVersionSet(t *testing.T) {
	tr := newTree(t, "2.9.1", shapes(), "notes.md")
	if err := os.Chmod(filepath.Join(tr.dir, "scripts", "install.sh"), 0o750); err != nil { // #nosec G302 -- a script fixture
		t.Fatal(err)
	}
	before := tr.snapshot()
	out, status := tr.rv("set", "v2.10.0")
	if status != 0 || !strings.Contains(out, "14 places name ferret-scan 2.10.0 (5 files changed)") {
		t.Fatalf("set: exit %d\n%s", status, out)
	}
	after := tr.snapshot()

	// Every place, the hook file's line, and nothing else: the same lines as before with 2.9.1 turned
	// into 2.10.0 on exactly the lines `list` named.
	changed := map[string]map[int]bool{".pre-commit-hooks.yaml": {4: true}}
	for _, p := range shapePlaces {
		parts := strings.Split(p, ":")
		var n int
		for _, c := range parts[1] {
			n = n*10 + int(c-'0')
		}
		if changed[parts[0]] == nil {
			changed[parts[0]] = map[int]bool{}
		}
		changed[parts[0]][n] = true
	}
	for name, was := range before {
		want := strings.Split(was, "\n")
		for n := range changed[name] {
			if !strings.Contains(want[n-1], "2.9.1") {
				t.Fatalf("%s:%d has no 2.9.1 to write: %q", name, n, want[n-1])
			}
			if name == guide && n == 13 { // the full stop after the version stays
				want[n-1] = strings.Replace(want[n-1], "2.9.1.", "2.10.0.", 1)
			} else {
				want[n-1] = strings.ReplaceAll(want[n-1], "2.9.1", "2.10.0")
			}
		}
		if got := after[name]; got != strings.Join(want, "\n") {
			t.Errorf("%s after set:\n%q\nwant:\n%q", name, got, strings.Join(want, "\n"))
		}
	}
	if len(after) != len(before) {
		t.Errorf("set left %d files, there were %d", len(after), len(before))
	}
	// What a rewrite must keep: the mode, the line endings, a last line with no newline.
	if info, err := os.Stat(filepath.Join(tr.dir, "scripts", "install.sh")); err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("the mode of scripts/install.sh changed: %v %v", info.Mode().Perm(), err)
	}
	if ps := after["scripts/install.ps1"]; strings.Count(ps, "\r\n") != 2 || strings.HasSuffix(ps, "\n") {
		t.Errorf("scripts/install.ps1 lost its line endings or gained a last newline: %q", ps)
	}

	// The tree is then ready for that tag, and for no other.
	if out, status := tr.rv("check", "v2.10.0"); status != 0 {
		t.Errorf("check v2.10.0 after set: exit %d\n%s", status, out)
	}
	if out, status := tr.rv("check", "v2.9.1"); status != 1 {
		t.Errorf("check v2.9.1 after set 2.10.0: exit %d, want 1\n%s", status, out)
	}

	// Written twice is written once: no file is touched.
	stamp := func() map[string]int64 {
		m := map[string]int64{}
		for name := range after {
			info, err := os.Stat(filepath.Join(tr.dir, filepath.FromSlash(name)))
			if err != nil {
				t.Fatal(err)
			}
			m[name] = info.ModTime().UnixNano()
		}
		return m
	}
	first := stamp()
	if out, status := tr.rv("set", "2.10.0"); status != 0 || !strings.Contains(out, "(0 files changed)") {
		t.Errorf("a second set: exit %d\n%s", status, out)
	}
	for name, at := range stamp() {
		if at != first[name] {
			t.Errorf("a second set wrote %s again", name)
		}
	}

	// Nothing is written for a version the script cannot use, or beside a `rev:` it cannot write.
	for _, c := range []struct{ name, version, says string }{
		{"two parts", "2.11", "not a release version"},
		{"a candidate", "2.11.0rc1", "not a release version"},
		{"a word", "latest", "not a release version"},
		{"empty", "", "not a release version"},
		{"text after the version", "2.11.0\n    rev: main", "not a release version"},
	} {
		// The refusal is this script's own (its title), made before any other script is handed the text.
		if out, status := tr.rv("set", c.version); status != 2 || !strings.Contains(out, "::error title=release version::") || !strings.Contains(out, c.says) {
			t.Errorf("set %q: exit %d, want 2 and %q\n%s", c.version, status, c.says, out)
		}
	}
	tr.write("docs/branch.md", ours+"    rev: main\n")
	tr.git("add", "-A")
	if out, status := tr.rv("set", "2.11.0"); status != 2 || !strings.Contains(out, "docs/branch.md:2 (rev: main)") {
		t.Errorf("set beside `rev: main`: exit %d, want 2\n%s", status, out)
	}
	if out, status := tr.rv("list"); status != 0 || !strings.Contains(out, "docs/branch.md:2: main (not a release tag)") {
		t.Errorf("list beside `rev: main`: exit %d, want 0 and the line marked\n%s", status, out)
	}
	delete(after, "docs/branch.md")
	for name, was := range after {
		if now := tr.read(name); now != was {
			t.Errorf("a refused set wrote %s", name)
		}
	}
}

// A hook file with no line to write stops the command before a guide is written.
func TestReleaseVersionSetNeedsTheHookFile(t *testing.T) {
	files := map[string]string{".pre-commit-hooks.yaml": hookYAML, readme: "repos:\n" + ours + "    rev: v2.9.1\n"}
	tr := newTree(t, "", files)
	out, status := tr.rv("set", "2.9.2")
	if status != 2 || tr.read(readme) != files[readme] {
		t.Errorf("exit %d, want 2 and the README as it was\n%s", status, out)
	}
}

// With no place to write, nothing is written: the hook file alone would leave every guide behind.
func TestReleaseVersionSetNeedsAPlace(t *testing.T) {
	tr := newTree(t, "2.9.1", map[string]string{"docs/other.md": "nothing here\n"})
	before := tr.snapshot()
	out, status := tr.rv("set", "2.9.2")
	if status != 1 || !strings.Contains(out, "not written: found no place that names a release") {
		t.Errorf("exit %d, want 1\n%s", status, out)
	}
	for name, was := range before {
		if now := tr.read(name); now != was {
			t.Errorf("a refused set wrote %s", name)
		}
	}
}

// A file the script cannot search or read stops it. Passing over the file would be a check that
// says yes about a guide it never opened, and a `set` that leaves that guide behind.
func TestReleaseVersionStopsWhenItCannotSearch(t *testing.T) {
	needBash(t)
	staleGuide := ours + "    rev: v2.9.0\n"

	// A name outside ASCII is read like any other (git prints it quoted unless told not to).
	cjk := "docs/\u6307\u5357.md"
	tr := newTree(t, "2.9.1", map[string]string{readme: "repos:\n" + ours + "    rev: v2.9.1\n", cjk: staleGuide})
	if out, status := tr.rv("check"); status != 1 || !strings.Contains(out, cjk+":2 names 2.9.0") || !strings.Contains(out, "1 of 2 places") {
		t.Errorf("a guide with a name outside ASCII: exit %d, want 1 and its place\n%s", status, out)
	}
	if out, status := tr.rv("set", "2.9.2"); status != 0 || tr.read(cjk) != ours+"    rev: v2.9.2\n" {
		t.Errorf("set on a guide with a name outside ASCII: exit %d\n%s\n%q", status, out, tr.read(cjk))
	}

	// A name git has to quote is not a file the script can open: every command stops, with nothing
	// written.
	quoted := "docs/a\"b.md"
	tr = newTree(t, "2.9.1", map[string]string{readme: "repos:\n" + ours + "    rev: v2.9.1\n", quoted: staleGuide})
	before := tr.snapshot()
	for _, args := range [][]string{{"check"}, {"list"}, {"set", "2.9.2"}} {
		out, status := tr.rv(args...)
		if status != 2 || !strings.Contains(out, "cannot read") || strings.Contains(out, "places name ferret-scan") {
			t.Errorf("%v with a name git quotes: exit %d, want 2 and no yes\n%s", args, status, out)
		}
	}
	for name, was := range before {
		if now := tr.read(name); now != was {
			t.Errorf("a refused command wrote %s", name)
		}
	}

	// An index git cannot read: `git grep` fails, which is not `git grep` finding nothing.
	tr = newTree(t, "2.9.1", map[string]string{readme: "repos:\n" + ours + "    rev: v2.9.1\n"})
	if err := os.WriteFile(filepath.Join(tr.dir, ".git", "index"), []byte("not an index"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"check"}, {"list"}, {"set", "2.9.2"}} {
		out, status := tr.rv(args...)
		if status != 2 || !strings.Contains(out, "the tracked files were not searched") || strings.Contains(out, "places name ferret-scan") {
			t.Errorf("%v with an index git cannot read: exit %d, want 2 and no yes\n%s", args, status, out)
		}
	}
	if tr.read(".pre-commit-hooks.yaml") != hookYAML+pin("2.9.1")+"\n" {
		t.Errorf("a refused set wrote the hook file")
	}

	// No hook-version.sh beside the script: the hook file can be neither read nor written, and a
	// guide is not written without it.
	tr = newTree(t, "2.9.1", map[string]string{readme: "repos:\n" + ours + "    rev: v2.9.1\n"})
	if err := os.Remove(filepath.Join(tr.dir, "scripts", "hook-version.sh")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"check"}, {"set", "2.9.2"}} {
		out, status := tr.rv(args...)
		if status != 2 || !strings.Contains(out, "cannot find") || !strings.Contains(out, "hook-version.sh") {
			t.Errorf("%v with no hook-version.sh: exit %d, want 2\n%s", args, status, out)
		}
	}
	if got := tr.read(readme); got != "repos:\n"+ours+"    rev: v2.9.1\n" {
		t.Errorf("a refused set wrote the README: %q", got)
	}

	// Not a checkout at all (an unpacked archive): the tracked files cannot be listed.
	tr = newTree(t, "2.9.1", map[string]string{readme: "repos:\n" + ours + "    rev: v2.9.1\n"})
	if err := os.RemoveAll(filepath.Join(tr.dir, ".git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(tr.dir)) // the scratch tree may itself be inside a checkout
	if out, status := tr.rv("check"); status != 2 || !strings.Contains(out, "is not a git checkout") {
		t.Errorf("outside a checkout: exit %d, want 2\n%s", status, out)
	}
}

// Every place of this repository names the release its hook file pins, and the places the hand-made
// pull requests moved, and the ones they missed, are among those the script finds.
func TestReleaseVersionOnThisRepository(t *testing.T) {
	needBash(t)
	script, err := filepath.Abs(filepath.Join("..", "release-version.sh"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, int) {
		cmd := exec.Command("bash", append([]string{script}, args...)...) // #nosec G204 -- the repository's own script
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return string(out), exit.ExitCode()
		} else if err != nil {
			t.Fatalf("the script did not run: %v\n%s", err, out)
		}
		return string(out), 0
	}
	if out, status := run("check"); status != 0 {
		t.Errorf("check: exit %d\n%s", status, out)
	}
	out, status := run("list")
	if status != 0 {
		t.Fatalf("list: exit %d\n%s", status, out)
	}
	files := map[string]int{}
	for _, l := range listed(out) {
		files[strings.SplitN(l, ":", 2)[0]]++
	}
	for name, n := range map[string]int{
		"README.md": 1, "python-package/README.md": 1, "docs/PRE_COMMIT_INTEGRATION.md": 1,
		".pre-commit-config-examples.yaml": 2, "docs/ecr-public/usage.md": 1,
		"docs/user-guides/README-Docker.md": 1, "docs/DOCKER_MULTIARCH.md": 1,
		"scripts/install-system.sh": 1, "scripts/install-system-windows.ps1": 1,
	} {
		if files[name] < n {
			t.Errorf("%s: %d places listed, want at least %d\n%s", name, files[name], n, out)
		}
	}
	for _, name := range []string{"CHANGELOG.md", ".pre-commit-config.yaml"} {
		if files[name] != 0 {
			t.Errorf("%s is searched: %d places listed", name, files[name])
		}
	}
}

// The check runs on every pull request and every push to main, with no path filter (a place can be
// in any file), reads the repository only, and fails the run when a place disagrees.
func TestReleaseVersionWorkflow(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(workflowDir, "release-version-check.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		On          map[string]any    `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]wfJob  `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	if pr, ok := w.On["pull_request"]; !ok || pr != nil {
		t.Errorf("on.pull_request: %v (present %v), want every pull request, with no filter", pr, ok)
	}
	push, _ := w.On["push"].(map[string]any)
	if branches, _ := push["branches"].([]any); len(push) != 1 || len(branches) != 1 || branches[0] != "main" {
		t.Errorf("on.push: %v, want pushes to main", w.On["push"])
	}
	if len(w.On) != 2 {
		t.Errorf("triggers %v, want pull_request and push", w.On)
	}
	if len(w.Permissions) != 1 || w.Permissions["contents"] != "read" {
		t.Errorf("permissions %v, want contents: read and nothing else", w.Permissions)
	}
	if len(w.Jobs) != 1 {
		t.Fatalf("%d jobs, want one", len(w.Jobs))
	}
	for name, j := range w.Jobs {
		if j.ContinueOnError != nil || len(j.Steps) != 2 {
			t.Fatalf("job %s: %d steps, continue-on-error %v; want a checkout and the check", name, len(j.Steps), j.ContinueOnError)
		}
		checkout, check := j.Steps[0], j.Steps[1]
		if !strings.HasPrefix(checkout.Uses, "actions/checkout@") || checkout.With["persist-credentials"] != false {
			t.Errorf("job %s: the first step is %q with %v, want a checkout that leaves no credential", name, checkout.Uses, checkout.With)
		}
		if check.Run != "scripts/release-version.sh check" || check.If != "" || check.ContinueOnError != nil {
			t.Errorf("job %s: the check is %q (if %q, continue-on-error %v)", name, check.Run, check.If, check.ContinueOnError)
		}
	}
}

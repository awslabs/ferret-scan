// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package hookversion_test runs scripts/hook-version.sh, reads the published hook file, and reads
// the workflows a release tag starts (#1315).
//
// The pre-commit hook installs the scanner that .pre-commit-hooks.yaml names. A hook pinned with
// `rev: vX.Y.Z` has to run scanner X.Y.Z, so the tree a release is tagged on has to name that
// release, and the only thing that can hold a release to it is a check that runs on the tag before
// anything is published. That check runs on a tag and nowhere else: between two releases nothing
// exercises it but this package.
//
//   - TestShowAndCheck, TestCheckTag and TestSet run the real script on hook files written here.
//   - TestThePublishedHookFile reads the repository's own .pre-commit-hooks.yaml as YAML, so the one
//     line shape the script reads is shown to mean what the script says it means.
//   - TestEveryJobAReleaseTagStartsBeginsWithThePinCheck reads every workflow: a job that a tag
//     push starts either begins with the check or waits for a job that does.
//   - TestThePinCheckStepsReadTheTagsOwnFile runs each workflow's own step in a scratch repository
//     whose main has moved on from the tag.
package hookversion_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	scriptRel   = "../hook-version.sh"
	hookFileRel = "../../.pre-commit-hooks.yaml"
	workflowDir = "../../.github/workflows"
	gateName    = "Check the hook's scanner pin against the tag"
)

func needBash(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("scripts/hook-version.sh is bash; the workflows run it on ubuntu")
	}
	for _, tool := range []string{"bash", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is not on PATH (%v); skipping would leave the release's pin check untested", tool, err)
		}
	}
}

func scriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(scriptRel)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// run runs the real script and returns what it printed (both streams) and its exit status.
func run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{scriptPath(t)}, args...)...) // #nosec G204 -- the repository's own script, arguments from this test
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return string(out), exit.ExitCode()
	case err != nil:
		t.Fatalf("the script did not run: %v\n%s", err, out)
	}
	return string(out), 0
}

// hookFile writes a hook file with one hook per given line; a line is what stands where the
// dependency line stands in the published file ("" for no line at all).
func hookFile(t *testing.T, lines ...string) string {
	t.Helper()
	var b strings.Builder
	for i, l := range lines {
		fmt.Fprintf(&b, "- id: hook-%d\n  name: Ferret Scan Security Check\n  entry: ferret-scan\n  language: python\n", i)
		b.WriteString("  # the hook's own list; a user's additional_dependencies: ['x'] replaces it\n")
		if l != "" {
			b.WriteString(l + "\n")
		}
		b.WriteString("  types: [text]\n  args: [--pre-commit-mode, --]\n")
	}
	p := filepath.Join(t.TempDir(), ".pre-commit-hooks.yaml")
	if err := os.WriteFile(p, []byte(b.String()), 0o640); err != nil { // #nosec G306 -- a fixture; the mode is asserted below
		t.Fatal(err)
	}
	return p
}

func pin(v string) string { return "  additional_dependencies: ['ferret-scan==" + v + "']" }

// TestShowAndCheck: the one line shape is a pin; everything else is not, and says how to write one.
func TestShowAndCheck(t *testing.T) {
	needBash(t)
	cases := []struct {
		name   string
		lines  []string
		status int
		says   string // in the output of check
	}{
		{"one release", []string{pin("2.9.1")}, 0, "the hook installs ferret-scan==2.9.1"},
		{"a release with two digits", []string{pin("12.0.34")}, 0, "ferret-scan==12.0.34"},
		{"two hooks, one release", []string{pin("2.9.1"), pin("2.9.1")}, 0, "ferret-scan==2.9.1"},
		{"no version", []string{"  additional_dependencies: ['ferret-scan']"}, 1, "make set-release-version VERSION=X.Y.Z"},
		{"a range", []string{"  additional_dependencies: ['ferret-scan>=2.9.1']"}, 1, "does not pin the scanner to one release"},
		{"a compatible release", []string{"  additional_dependencies: ['ferret-scan~=2.9.1']"}, 1, "does not pin"},
		{"two parts", []string{pin("2.9")}, 1, "does not pin"},
		{"four parts", []string{pin("2.9.1.1")}, 1, "does not pin"},
		{"a pre-release", []string{pin("2.9.1rc1")}, 1, "does not pin"},
		{"a leading zero", []string{pin("2.09.1")}, 1, "does not pin"},
		{"a v", []string{pin("v2.9.1")}, 1, "does not pin"},
		{"double quotes", []string{`  additional_dependencies: ["ferret-scan==2.9.1"]`}, 1, "does not pin"},
		{"a second package", []string{"  additional_dependencies: ['ferret-scan==2.9.1', 'requests']"}, 1, "does not pin"},
		{"another package", []string{"  additional_dependencies: ['ferret-scan-extra==2.9.1']"}, 1, "does not pin"},
		{"a comment after the list", []string{pin("2.9.1") + " # the release"}, 1, "does not pin"},
		{"a block list", []string{"  additional_dependencies:\n    - ferret-scan==2.9.1"}, 1, "does not pin"},
		{"no line", []string{""}, 1, "has no additional_dependencies line"},
		{"two hooks, two releases", []string{pin("2.9.1"), pin("2.9.2")}, 1, "more than one scanner version: 2.9.1 2.9.2"},
		{"two hooks, one not pinned", []string{pin("2.9.1"), "  additional_dependencies: ['ferret-scan']"}, 1, "does not pin"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := hookFile(t, c.lines...)
			out, status := run(t, "check", f)
			if status != c.status || !strings.Contains(out, c.says) {
				t.Errorf("check: exit %d, want %d, and the output should say %q:\n%s", status, c.status, c.says, out)
			}
			shown, showStatus := run(t, "show", f)
			if showStatus != c.status {
				t.Errorf("show: exit %d, want %d\n%s", showStatus, c.status, shown)
			}
			if c.status == 0 && !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+\n$`).MatchString(shown) {
				t.Errorf("show printed %q, want the version alone", shown)
			}
			if c.status != 0 && !strings.Contains(out, "::error title=hook scanner pin::") {
				t.Errorf("a failed check has no error annotation:\n%s", out)
			}
		})
	}

	for _, args := range [][]string{{}, {"status"}, {"check", "a", "b"}, {"show", "a", "b"}, {"check-tag"}, {"set"}, {"set", "1.2.3", "a", "b"}, {"check-tag", "v1.2.3", "a", "b"}} {
		if out, status := run(t, args...); status != 2 || !strings.Contains(out, "usage: hook-version.sh") {
			t.Errorf("%v: exit %d, want 2 and the usage\n%s", args, status, out)
		}
	}
	if out, status := run(t, "check", filepath.Join(t.TempDir(), "missing.yaml")); status != 2 || !strings.Contains(out, "no hook file") {
		t.Errorf("a missing file: exit %d, want 2\n%s", status, out)
	}
}

// TestCheckTag: the pin is the tag's version, digit for digit; a tag the script does not know is
// refused, not passed.
func TestCheckTag(t *testing.T) {
	needBash(t)
	cases := []struct {
		name, tag, pinned string
		status            int
		says              string
	}{
		{"the tag's version", "v2.9.1", "2.9.1", 0, "tag v2.9.1: the hook installs ferret-scan==2.9.1"},
		{"the release before", "v2.9.2", "2.9.1", 1, "a hook pinned with rev: v2.9.2 would run scanner 2.9.1"},
		{"the release after", "v2.9.1", "2.9.2", 1, "would run scanner 2.9.2"},
		{"a longer patch number", "v2.9.10", "2.9.1", 1, "would run scanner 2.9.1"},
		{"a shorter patch number", "v2.9.1", "2.9.10", 1, "would run scanner 2.9.10"},
		{"the digits in another place", "v2.10.0", "2.1.0", 1, "would run scanner 2.1.0"},
		{"another major", "v3.9.1", "2.9.1", 1, "would run scanner 2.9.1"},
		{"no v", "2.9.1", "2.9.1", 2, "not a release tag this script knows"},
		{"two parts", "v2.9", "2.9.1", 2, "not a release tag"},
		{"four parts", "v2.9.1.0", "2.9.1", 2, "not a release tag"},
		{"a pre-release", "v2.9.1-rc1", "2.9.1", 2, "not a release tag"},
		{"a leading zero", "v2.09.1", "2.9.1", 2, "not a release tag"},
		{"empty", "", "2.9.1", 2, "not a release tag"},
		{"a branch", "main", "2.9.1", 2, "not a release tag"},
		{"an option", "--help", "2.9.1", 2, "not a release tag"},
		{"more than a tag", "v2.9.1 x", "2.9.1", 2, "not a release tag"},
		{"a second line", "v2.9.1\nv2.9.2", "2.9.1", 2, "not a release tag"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, status := run(t, "check-tag", c.tag, hookFile(t, pin(c.pinned)))
			if status != c.status || !strings.Contains(out, c.says) {
				t.Errorf("exit %d, want %d, and the output should say %q:\n%s", status, c.status, c.says, out)
			}
			if c.status == 1 {
				for _, want := range []string{"::error title=hook scanner pin::", "published nothing", "make set-release-version VERSION=X.Y.Z", "should not be moved"} {
					if !strings.Contains(out, want) {
						t.Errorf("the failure does not say %q:\n%s", want, out)
					}
				}
			}
		})
	}
	// A file that is not pinned fails whatever the tag.
	if out, status := run(t, "check-tag", "v2.9.1", hookFile(t, "  additional_dependencies: ['ferret-scan']")); status != 1 || !strings.Contains(out, "does not pin") {
		t.Errorf("an unpinned file: exit %d, want 1\n%s", status, out)
	}
}

// TestSet: one line changes, in place, and nothing else in the file does.
func TestSet(t *testing.T) {
	needBash(t)
	read := func(p string) string {
		data, err := os.ReadFile(p) // #nosec G304 -- a path under t.TempDir()
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// changed returns the lines of after that differ from before, which must have as many lines.
	changed := func(before, after string) []string {
		a, b := strings.Split(before, "\n"), strings.Split(after, "\n")
		if len(a) != len(b) {
			t.Fatalf("the file has %d lines, had %d", len(b), len(a))
		}
		var out []string
		for i := range a {
			if a[i] != b[i] {
				out = append(out, b[i])
			}
		}
		return out
	}

	for _, c := range []struct{ name, from, version, want string }{
		{"from no version", "  additional_dependencies: ['ferret-scan']", "2.9.2", pin("2.9.2")},
		{"from the release before", pin("2.9.1"), "2.9.2", pin("2.9.2")},
		{"a version written with a v", pin("2.9.1"), "v2.10.0", pin("2.10.0")},
		{"from something that is not a release", pin("latest"), "3.0.0", pin("3.0.0")},
		{"another indent", "      additional_dependencies: ['ferret-scan']", "2.9.2", "      additional_dependencies: ['ferret-scan==2.9.2']"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := hookFile(t, c.from)
			before := read(f)
			out, status := run(t, "set", c.version, f)
			if status != 0 {
				t.Fatalf("exit %d\n%s", status, out)
			}
			if got := changed(before, read(f)); len(got) != 1 || got[0] != c.want {
				t.Errorf("changed lines %q, want only %q", got, c.want)
			}
			if info, err := os.Stat(f); err != nil || info.Mode().Perm() != 0o640 {
				t.Errorf("the file's mode changed: %v %v", info.Mode().Perm(), err)
			}
			// Written twice is written once (the file is not touched), and the tree is then ready for that tag.
			after := read(f)
			written, err := os.Stat(f)
			if err != nil {
				t.Fatal(err)
			}
			if out, status := run(t, "set", c.version, f); status != 0 || read(f) != after {
				t.Errorf("a second set changed the file or failed (exit %d)\n%s", status, out)
			}
			if again, err := os.Stat(f); err != nil || !again.ModTime().Equal(written.ModTime()) {
				t.Errorf("a second set wrote the file again (%v)", err)
			}
			tag := "v" + strings.TrimPrefix(c.version, "v")
			if out, status := run(t, "check-tag", tag, f); status != 0 {
				t.Errorf("check-tag %s after set: exit %d\n%s", tag, status, out)
			}
		})
	}

	// Two hooks: both lines.
	f := hookFile(t, pin("2.9.1"), "  additional_dependencies: ['ferret-scan']")
	before := read(f)
	if out, status := run(t, "set", "2.9.2", f); status != 0 {
		t.Fatalf("two hooks: exit %d\n%s", status, out)
	}
	if got := changed(before, read(f)); len(got) != 2 || got[0] != pin("2.9.2") || got[1] != pin("2.9.2") {
		t.Errorf("two hooks: changed lines %q", got)
	}

	// Nothing is written for a version or a file the script cannot use.
	for _, c := range []struct{ name, from, version, says string }{
		{"two parts", pin("2.9.1"), "2.9", "not a release version"},
		{"a pre-release", pin("2.9.1"), "2.9.2rc1", "not a release version"},
		{"a word", pin("2.9.1"), "latest", "not a release version"},
		{"empty", pin("2.9.1"), "", "not a release version"},
		{"a range", pin("2.9.1"), ">=2.9.2", "not a release version"},
		{"a leading zero", pin("2.9.1"), "2.9.02", "not a release version"},
		{"text after the version", pin("2.9.1"), "2.9.2']\n  entry: other", "not a release version"},
		{"a second package on the line", "  additional_dependencies: ['ferret-scan', 'requests']", "2.9.2", "a line this script does not write"},
		{"a block list", "  additional_dependencies:\n    - ferret-scan", "2.9.2", "a line this script does not write"},
		{"no line", "", "2.9.2", "no additional_dependencies line to write"},
	} {
		t.Run("refused: "+c.name, func(t *testing.T) {
			f := hookFile(t, c.from)
			before := read(f)
			out, status := run(t, "set", c.version, f)
			if status != 2 || !strings.Contains(out, c.says) {
				t.Errorf("exit %d, want 2, and the output should say %q:\n%s", status, c.says, out)
			}
			if read(f) != before {
				t.Errorf("the file was written")
			}
		})
	}
	if out, status := run(t, "set", "2.9.2", filepath.Join(t.TempDir(), "missing.yaml")); status != 2 {
		t.Errorf("a missing file: exit %d, want 2\n%s", status, out)
	}
}

// TestThePublishedHookFile reads .pre-commit-hooks.yaml as YAML. Every hook that runs the scanner
// installs it from PyPI at one release, and that is the release the script reads from the file.
func TestThePublishedHookFile(t *testing.T) {
	raw, err := os.ReadFile(hookFileRel)
	if err != nil {
		t.Fatal(err)
	}
	var hooks []struct {
		ID       string   `yaml:"id"`
		Entry    string   `yaml:"entry"`
		Language string   `yaml:"language"`
		Deps     []string `yaml:"additional_dependencies"`
	}
	if err := yaml.Unmarshal(raw, &hooks); err != nil {
		t.Fatalf("%s: %v", hookFileRel, err)
	}
	versions := map[string]bool{}
	for _, h := range hooks {
		if h.Entry != "ferret-scan" {
			t.Errorf("hook %s runs %q: this test knows hooks that run ferret-scan", h.ID, h.Entry)
			continue
		}
		if h.Language != "python" {
			t.Errorf("hook %s is language %q: the pin is a PyPI requirement", h.ID, h.Language)
		}
		m := regexp.MustCompile(`^ferret-scan==((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))$`)
		if len(h.Deps) != 1 || !m.MatchString(h.Deps[0]) {
			t.Errorf("hook %s installs %q, want the scanner alone at one release", h.ID, h.Deps)
			continue
		}
		versions[m.FindStringSubmatch(h.Deps[0])[1]] = true
	}
	if len(hooks) == 0 || len(versions) != 1 {
		t.Fatalf("%d hooks pin %d scanner versions, want every hook at one release", len(hooks), len(versions))
	}
	if runtime.GOOS == "windows" {
		return
	}
	needBash(t)
	abs, err := filepath.Abs(hookFileRel)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"show"}, {"show", abs}} {
		out, status := run(t, args...)
		if status != 0 || !versions[strings.TrimSpace(out)] {
			t.Errorf("%v prints %q (exit %d); the file, read as YAML, pins %v", args, out, status, versions)
		}
	}
	if out, status := run(t, "check"); status != 0 {
		t.Errorf("check on the published file: exit %d\n%s", status, out)
	}
}

type wfStep struct {
	Name            string         `yaml:"name"`
	Uses            string         `yaml:"uses"`
	If              string         `yaml:"if"`
	With            map[string]any `yaml:"with"`
	Env             map[string]any `yaml:"env"`
	Run             string         `yaml:"run"`
	ContinueOnError any            `yaml:"continue-on-error"`
}

type wfJob struct {
	Needs           any      `yaml:"needs"`
	Steps           []wfStep `yaml:"steps"`
	ContinueOnError any      `yaml:"continue-on-error"`
}

type wf struct {
	On   map[string]any   `yaml:"on"`
	Jobs map[string]wfJob `yaml:"jobs"`
}

// tagWorkflows returns every workflow a push of a tag starts, by file name.
func tagWorkflows(t *testing.T) map[string]wf {
	t.Helper()
	entries, err := os.ReadDir(workflowDir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]wf{}
	seen := 0
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		seen++
		raw, err := os.ReadFile(filepath.Join(workflowDir, e.Name())) // #nosec G304 -- the repository's own workflows
		if err != nil {
			t.Fatal(err)
		}
		var w wf
		if err := yaml.Unmarshal(raw, &w); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if len(w.Jobs) == 0 || len(w.On) == 0 {
			t.Fatalf("%s: read %d jobs and %d triggers; this test does not understand the file", e.Name(), len(w.Jobs), len(w.On))
		}
		if push, ok := w.On["push"].(map[string]any); ok && push["tags"] != nil {
			out[e.Name()] = w
		}
	}
	if seen < 10 {
		t.Fatalf("read %d workflows in %s, want the repository's", seen, workflowDir)
	}
	return out
}

func needs(j wfJob) []string {
	switch n := j.Needs.(type) {
	case string:
		return []string{n}
	case []any:
		var out []string
		for _, v := range n {
			out = append(out, fmt.Sprint(v))
		}
		return out
	}
	return nil
}

// pinCheck returns the job's pin-check step when the job begins with it: a checkout, then the
// check, with nothing before either. why says what is wrong when it does not.
func pinCheck(name string, w wf, j wfJob) (gate wfStep, why string) {
	if len(j.Steps) < 2 || !strings.HasPrefix(j.Steps[0].Uses, "actions/checkout@") {
		return gate, "its first step is not a checkout followed by the check"
	}
	checkout, gate := j.Steps[0], j.Steps[1]
	if gate.Name != gateName {
		return gate, fmt.Sprintf("its second step is %q, not the check", gate.Name)
	}
	if j.ContinueOnError != nil || gate.ContinueOnError != nil {
		return gate, "the check, or its job, may fail without failing the run (continue-on-error)"
	}
	switch gate.If {
	case "startsWith(github.ref, 'refs/tags/')":
	case "github.event_name == 'push'":
		// Only where every push that starts the workflow is a tag push.
		if push := w.On["push"].(map[string]any); len(push) != 1 {
			return gate, fmt.Sprintf("the check runs on any push, and the workflow is started by pushes of %v", push)
		}
	default:
		return gate, fmt.Sprintf("the check's condition is %q", gate.If)
	}
	if len(gate.Env) != 1 || gate.Env["RELEASE_TAG"] != "${{ github.ref_name }}" {
		return gate, fmt.Sprintf("the check's env is %v, want the tag's name in RELEASE_TAG and nothing else", gate.Env)
	}
	if strings.Contains(gate.Run, "${{") {
		return gate, "an expression is pasted into the check's script"
	}
	lines := strings.Split(strings.TrimSpace(gate.Run), "\n")
	last := lines[len(lines)-1]
	if checkout.With["ref"] == nil {
		// The checkout is the tag: the working tree's file is the tag's.
		if len(lines) != 1 || last != `scripts/hook-version.sh check-tag "$RELEASE_TAG"` {
			return gate, fmt.Sprintf("the check runs %q", gate.Run)
		}
		return gate, ""
	}
	// The checkout is another ref: the file has to come from the tag.
	const atTag = `"${RUNNER_TEMP}/pre-commit-hooks-at-tag.yaml"`
	if len(lines) != 2 ||
		lines[0] != `git show "${RELEASE_TAG}:.pre-commit-hooks.yaml" > `+atTag ||
		last != `scripts/hook-version.sh check-tag "${RELEASE_TAG}" `+atTag {
		return gate, fmt.Sprintf("the job checks out %v and the check does not read the tag's file: %q", checkout.With["ref"], gate.Run)
	}
	return gate, ""
}

// TestEveryJobAReleaseTagStartsBeginsWithThePinCheck: in every workflow a tag push starts, each job
// begins with the check or needs, directly or not, a job that does. A job added later with neither
// could publish from a tag the other jobs refused.
func TestEveryJobAReleaseTagStartsBeginsWithThePinCheck(t *testing.T) {
	workflows := tagWorkflows(t)
	direct := map[string][]string{}
	for file, w := range workflows {
		var covered func(name string, seen map[string]bool) bool
		covered = func(name string, seen map[string]bool) bool {
			j, ok := w.Jobs[name]
			if !ok || seen[name] {
				return false
			}
			seen[name] = true
			if _, why := pinCheck(name, w, j); why == "" {
				return true
			}
			for _, n := range needs(j) {
				if covered(n, seen) {
					return true
				}
			}
			return false
		}
		for name, j := range w.Jobs {
			_, why := pinCheck(name, w, j)
			if why == "" {
				direct[file] = append(direct[file], name)
			}
			if !covered(name, map[string]bool{}) {
				t.Errorf("%s, job %s: %s, and it needs no job that begins with it (needs: %v)", file, name, why, needs(j))
			}
		}
		sort.Strings(direct[file])
	}
	// The jobs that begin with the check today. A workflow that starts on a tag and is not here is
	// a decision for whoever adds it: where does its check go?
	want := map[string][]string{
		"changelog-promote.yml": {"promote"},
		"docker-multiarch.yml":  {"docker"},
		"python-package.yml":    {"test-and-release"},
		"release.yml":           {"goreleaser"},
	}
	if fmt.Sprint(direct) != fmt.Sprint(want) {
		t.Errorf("jobs that begin with the check: %v, want %v", direct, want)
	}
}

// TestThePinCheckStepsReadTheTagsOwnFile runs each workflow's check step, as the runner would, in a
// scratch repository where main has moved on: the tag v2.9.2 is on a commit that pins 2.9.2 and
// main's tip pins 2.9.3. A job that checks out the tag sees the tag's file in its working tree; the
// job that checks out main must still read the tag's.
func TestThePinCheckStepsReadTheTagsOwnFile(t *testing.T) {
	needBash(t)
	script, err := os.ReadFile(scriptPath(t))
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...) // #nosec G204 -- literal arguments from this test
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q", "-b", "main", ".")
	write("scripts/hook-version.sh", string(script), 0o700) // #nosec G306 -- the script has to be executable
	write(".pre-commit-hooks.yaml", "- id: ferret-scan\n  entry: ferret-scan\n  language: python\n"+pin("2.9.2")+"\n", 0o600)
	git("add", "-A")
	git("commit", "-q", "-m", "the release")
	git("tag", "v2.9.2")
	git("tag", "-a", "-m", "an annotated tag on the same commit", "v2.9.9")
	write(".pre-commit-hooks.yaml", "- id: ferret-scan\n  entry: ferret-scan\n  language: python\n"+pin("2.9.3")+"\n", 0o600)
	git("commit", "-q", "-a", "-m", "main moves on")

	// step runs a step's script as the runner runs a `run:` with no shell given: bash -e.
	step := func(runScript, tag string) (string, int) {
		t.Helper()
		f := filepath.Join(t.TempDir(), "step.sh")
		if err := os.WriteFile(f, []byte(runScript), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-e", f) // #nosec G204 -- the workflow's own step
		cmd.Dir = repo
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "RUNNER_TEMP=" + t.TempDir(), "RELEASE_TAG=" + tag}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return string(out), exit.ExitCode()
		} else if err != nil {
			t.Fatalf("the step did not run: %v\n%s", err, out)
		}
		return string(out), 0
	}

	checked := 0
	for file, w := range tagWorkflows(t) {
		for name, j := range w.Jobs {
			gate, why := pinCheck(name, w, j)
			if why != "" {
				continue
			}
			checked++
			onTag := j.Steps[0].With["ref"] == nil
			if onTag {
				git("checkout", "-q", "v2.9.2")
			} else {
				git("checkout", "-q", "main")
			}
			for _, c := range []struct {
				tag    string
				status int
				says   string
			}{
				{"v2.9.2", 0, "tag v2.9.2: the hook installs ferret-scan==2.9.2"},
				{"v2.9.9", 1, "a hook pinned with rev: v2.9.9 would run scanner 2.9.2"},
				{"v2.9.3", map[bool]int{true: 1, false: 128}[onTag], ""}, // no such tag: main's 2.9.3 must not answer for it
			} {
				out, status := step(gate.Run, c.tag)
				if status != c.status || !strings.Contains(out, c.says) {
					t.Errorf("%s, job %s, tag %s: exit %d, want %d, and the output should say %q:\n%s", file, name, c.tag, status, c.status, c.says, out)
				}
				if c.status != 0 && bytes.Contains([]byte(out), []byte("the hook installs")) {
					t.Errorf("%s, job %s, tag %s: a failed check says the hook installs something:\n%s", file, name, c.tag, out)
				}
			}
		}
	}
	if checked != 4 {
		t.Errorf("ran the check step of %d jobs, want 4", checked)
	}
}

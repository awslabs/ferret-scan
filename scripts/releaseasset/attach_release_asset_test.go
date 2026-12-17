// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package releaseasset_test runs scripts/attach-release-asset.sh against a stand-in for gh, and
// reads the workflow that wires it (.github/workflows/docker-multiarch.yml, job release-sbom).
//
// The script is the last step between a release and its SBOM, and it runs on a tag and nowhere
// else: between two releases nothing exercises it but this package. The release of v2.9.1 went out
// without its SBOM because the step that attached it could fail and still read "success"; each
// test here names one way for the file not to be on the release and requires the script to end
// with the file there, or with a failure.
//
//   - TestAttach, TestWhenTheReleaseNeverServesTheFile, TestUnusableInput and the tests after them
//     run the real script. gh is a small shell script in which a directory is the release and a
//     file in it is an asset, with switches for the failures (an upload refused, an upload cut
//     short, an upload accepted and not stored, a release that appears late).
//   - TestWorkflow* read the workflow: who may write to the repository, when the job runs, that the
//     action no longer attaches the file itself, and that the step's own shell names the asset as
//     the releases up to v2.9.1 do.
package releaseasset_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	scriptRel   = "../attach-release-asset.sh"
	workflowRel = "../../.github/workflows/docker-multiarch.yml"
	repo        = "awslabs/ferret-scan"
	tag         = "v2.9.2"
	asset       = "awslabs-ferret-scan_2_9_2.spdx.json"
)

// fakeGH stands in for gh. $FAKE_GH_STATE/release is the release (no directory: no release) and a
// file in it is an asset. Every call is one line of calls.log, and a call the script is not meant
// to make ends with status 97 and a BAD line, which every test looks for.
const fakeGH = `#!/usr/bin/env bash
set -u
S=${FAKE_GH_STATE:?}
n=$(( $(cat "$S/count" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$S/count"
if [ -f "$S/appear-at" ] && [ ! -d "$S/release" ] && [ "$n" -ge "$(cat "$S/appear-at")" ]; then
    mv "$S/pending" "$S/release"
fi
bad() {
    echo "BAD $*" >> "$S/calls.log"
    echo "stand-in gh: unexpected call: $*" >&2
    exit 97
}
left() {
    cat "$S/$1" 2>/dev/null || echo 0
}
[ "${1:-}" = release ] || bad "$@"
verb=${2:-}
shift 2 || bad "no verb"
case "$verb" in
download)
    tag=${1:-}
    shift || bad "download with no tag"
    repo="" pattern="" dir="" clobber=no
    while [ "$#" -gt 0 ]; do
        case "$1" in
        --repo) repo=$2; shift 2 ;;
        --pattern) pattern=$2; shift 2 ;;
        --dir) dir=$2; shift 2 ;;
        --clobber) clobber=yes; shift ;;
        *) bad "download $*" ;;
        esac
    done
    echo "download $tag $repo $pattern clobber=$clobber" >> "$S/calls.log"
    [ -d "$S/release" ] || { echo "release not found" >&2; exit 1; }
    if [ "$(left fail-downloads)" -gt 0 ]; then
        echo $(( $(left fail-downloads) - 1 )) > "$S/fail-downloads"
        echo "HTTP 502: Bad Gateway" >&2
        exit 1
    fi
    [ -f "$S/release/$pattern" ] || { echo "no assets match the file pattern" >&2; exit 1; }
    cp "$S/release/$pattern" "$dir/$pattern"
    ;;
upload)
    tag=${1:-}
    file=${2:-}
    shift 2 || bad "upload with no tag or file"
    repo="" clobber=no
    while [ "$#" -gt 0 ]; do
        case "$1" in
        --repo) repo=$2; shift 2 ;;
        --clobber) clobber=yes; shift ;;
        *) bad "upload $*" ;;
        esac
    done
    name=$(basename "$file")
    echo "upload $tag $repo $name clobber=$clobber" >> "$S/calls.log"
    [ -d "$S/release" ] || { echo "release not found" >&2; exit 1; }
    if [ "$(left fail-uploads)" -gt 0 ]; then
        echo $(( $(left fail-uploads) - 1 )) > "$S/fail-uploads"
        if [ -f "$S/leave-partial" ]; then
            head -c 7 "$file" > "$S/release/$name"
        fi
        echo "HTTP 500: the upload was interrupted" >&2
        exit 1
    fi
    if [ -f "$S/release/$name" ] && [ "$clobber" = no ]; then
        echo "asset under the same name already exists: [$name]" >&2
        exit 1
    fi
    if [ -f "$S/swallow-uploads" ]; then
        exit 0
    fi
    if [ -f "$S/corrupt-uploads" ]; then
        { cat "$file"; printf x; } > "$S/release/$name"
        exit 0
    fi
    cp "$file" "$S/release/$name"
    ;;
*)
    bad "$verb $*"
    ;;
esac
`

func needBash(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("scripts/attach-release-asset.sh is bash; the workflow runs it on ubuntu")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatalf("bash is not on PATH (%v); skipping would leave the release's SBOM step untested", err)
	}
}

// rel is one release as the stand-in gh sees it, and the file a run is asked to attach.
type rel struct {
	t        *testing.T
	state    string
	bin      string
	file     string
	body     []byte
	ownPause bool // run the script with its own pause between attempts, not with none
}

// newRel makes a release with no asset (exists) or no release at all, and a file to attach.
func newRel(t *testing.T, exists bool) *rel {
	t.Helper()
	needBash(t)
	dir := t.TempDir()
	r := &rel{
		t:     t,
		state: filepath.Join(dir, "state"),
		bin:   filepath.Join(dir, "bin"),
		file:  filepath.Join(dir, "work", "sbom.spdx.json"),
		body:  []byte(`{"spdxVersion":"SPDX-2.3","name":"ghcr.io/awslabs/ferret-scan:2.9.2","packages":[]}` + "\n"),
	}
	for _, d := range []string{r.state, r.bin, filepath.Dir(r.file)} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if exists {
		if err := os.Mkdir(filepath.Join(r.state, "release"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// #nosec G306 -- the stand-in for gh has to be executable
	if err := os.WriteFile(filepath.Join(r.bin, "gh"), []byte(fakeGH), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.file, r.body, 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

// put places an asset on the release.
func (r *rel) put(name string, data []byte) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.state, "release", name), data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// set writes one switch of the stand-in gh.
func (r *rel) set(name, value string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.state, name), []byte(value+"\n"), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// appearsAt hides the release, with whatever it holds, until the stand-in's nth call.
func (r *rel) appearsAt(n int) {
	r.t.Helper()
	live, pending := filepath.Join(r.state, "release"), filepath.Join(r.state, "pending")
	if _, err := os.Stat(live); err == nil {
		if err := os.Rename(live, pending); err != nil {
			r.t.Fatal(err)
		}
	} else if err := os.Mkdir(pending, 0o750); err != nil {
		r.t.Fatal(err)
	}
	r.set("appear-at", fmt.Sprint(n))
}

// served returns the asset as the release holds it.
func (r *rel) served(name string) ([]byte, bool) {
	r.t.Helper()
	data, err := os.ReadFile(filepath.Join(r.state, "release", name)) // #nosec G304 -- a path under t.TempDir()
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return data, true
}

// calls returns the stand-in's log, one call a line.
func (r *rel) calls() []string {
	r.t.Helper()
	data, err := os.ReadFile(filepath.Join(r.state, "calls.log")) // #nosec G304 -- a path under t.TempDir()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func count(calls []string, verb string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, verb+" ") {
			n++
		}
	}
	return n
}

// run runs the real script with the stand-in gh first on PATH and no pause between attempts,
// unless env says otherwise. It returns what the script printed and its exit status.
func (r *rel) run(env []string, args ...string) (string, int) {
	r.t.Helper()
	script, err := filepath.Abs(scriptRel)
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...) // #nosec G204 -- the repository's own script, arguments from this test
	cmd.Dir = filepath.Dir(r.file)
	cmd.Env = []string{
		"PATH=" + r.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + r.state,
		"TMPDIR=" + os.TempDir(),
		"FAKE_GH_STATE=" + r.state,
	}
	if !r.ownPause {
		cmd.Env = append(cmd.Env, "ATTACH_PAUSE_SECONDS=0")
	}
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	status := 0
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		status = exit.ExitCode()
	case err != nil:
		r.t.Fatalf("the script did not run: %v\n%s", err, out)
	}
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "BAD ") {
			r.t.Errorf("the script made a call gh does not have: %s", c)
		}
	}
	return string(out), status
}

// TestAttach: every way for the release to end with the file on it. Each row says what the release
// holds before, what the stand-in gh does, and how many uploads the script may make.
func TestAttach(t *testing.T) {
	other := []byte("an asset with other bytes\n")
	cases := []struct {
		name    string
		prepare func(r *rel)
		env     []string
		uploads int // exactly this many upload calls
	}{
		{"a release with no such asset gets it", func(r *rel) {}, nil, 1},
		{"an asset with the same bytes is left alone", func(r *rel) { r.put(asset, r.body) }, nil, 0},
		{"an asset with other bytes is replaced", func(r *rel) { r.put(asset, other) }, nil, 1},
		{"the same bytes and one more is not the same file", func(r *rel) { r.put(asset, append(append([]byte{}, r.body...), 'x')) }, nil, 1},
		{"what an earlier upload left behind is replaced", func(r *rel) { r.put(asset, r.body[:7]) }, nil, 1},
		{"an upload refused twice is sent a third time", func(r *rel) { r.set("fail-uploads", "2") }, nil, 3},
		{"an upload cut short twice does not keep the name", func(r *rel) {
			r.set("fail-uploads", "2")
			r.set("leave-partial", "yes")
		}, nil, 3},
		// Calls 1 to 4 are the download and the upload of two attempts; the release is there for the third.
		{"a release that appears after two attempts", func(r *rel) { r.appearsAt(5) }, nil, 3},
		{"a download that fails once with the asset in place", func(r *rel) {
			r.put(asset, r.body)
			r.set("fail-downloads", "1")
		}, nil, 1},
		{"the last allowed attempt still counts", func(r *rel) { r.set("fail-uploads", "2") }, []string{"ATTACH_ATTEMPTS=3"}, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRel(t, true)
			r.put("checksums.txt", []byte("another asset of the release\n"))
			c.prepare(r)
			out, status := r.run(c.env, repo, tag, r.file, asset)
			if status != 0 {
				t.Fatalf("exit %d, want 0\n%s", status, out)
			}
			got, ok := r.served(asset)
			if !ok || !bytes.Equal(got, r.body) {
				t.Errorf("exit 0, and the release serves %q for %s, want the file's %d bytes", got, asset, len(r.body))
			}
			calls := r.calls()
			if n := count(calls, "upload"); n != c.uploads {
				t.Errorf("%d uploads, want %d\n%s", n, c.uploads, strings.Join(calls, "\n"))
			}
			for _, call := range calls {
				if !strings.Contains(call, " "+tag+" "+repo+" "+asset+" ") {
					t.Errorf("a call for another release, repository or asset: %s", call)
				}
				if strings.HasPrefix(call, "upload ") && !strings.HasSuffix(call, "clobber=yes") {
					t.Errorf("an upload that cannot replace an asset of the same name: %s", call)
				}
			}
			if kept, _ := r.served("checksums.txt"); string(kept) != "another asset of the release\n" {
				t.Errorf("another asset of the release changed: %q", kept)
			}
			lines := strings.Split(strings.TrimSpace(out), "\n")
			want := fmt.Sprintf("serves %s: %d bytes, sha256 %x ", asset, len(r.body), sha256.Sum256(r.body))
			if last := lines[len(lines)-1]; !strings.Contains(last, want) {
				t.Errorf("the last line does not say what the release serves (%q):\n%s", want, out)
			}
			left, err := os.ReadDir(filepath.Dir(r.file))
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 1 {
				t.Errorf("the script left files beside the one it was given: %v", left)
			}
		})
	}
}

// TestWhenTheReleaseNeverServesTheFile: the outcome is what the release serves, not what gh
// answered to the upload. An upload gh accepted proves nothing; that is the v2.9.1 failure, one
// level down.
func TestWhenTheReleaseNeverServesTheFile(t *testing.T) {
	cases := []struct {
		name    string
		exists  bool
		prepare func(r *rel)
		says    string // what the run's log says was found instead of the file
	}{
		{"every upload is accepted and nothing is stored", true, func(r *rel) { r.set("swallow-uploads", "yes") },
			"release still does not serve the file: no assets match the file pattern"},
		{"every upload is accepted and other bytes are stored", true, func(r *rel) { r.set("corrupt-uploads", "yes") },
			"the asset of that name has other bytes ("},
		{"every upload is refused", true, func(r *rel) { r.set("fail-uploads", "99") },
			"does not serve the file as " + asset + ": no assets match the file pattern"},
		{"there is no release for the tag", false, func(r *rel) {},
			"does not serve the file as " + asset + ": release not found"},
		{"the release appears after the last attempt", false, func(r *rel) { r.appearsAt(9) },
			"the upload was refused: release not found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRel(t, c.exists)
			c.prepare(r)
			out, status := r.run([]string{"ATTACH_ATTEMPTS=4"}, repo, tag, r.file, asset)
			if status != 1 {
				t.Fatalf("exit %d, want 1\n%s", status, out)
			}
			if !strings.Contains(out, c.says) {
				t.Errorf("the log does not say %q:\n%s", c.says, out)
			}
			if n := count(r.calls(), "upload"); n != 4 {
				t.Errorf("%d uploads in 4 attempts, want 4\n%s", n, strings.Join(r.calls(), "\n"))
			}
			var errLine string
			for _, l := range strings.Split(out, "\n") {
				if strings.HasPrefix(l, "::error ") {
					errLine = l
				}
			}
			for _, want := range []string{tag, repo, asset, "after 4 attempts", "gh release upload " + tag} {
				if !strings.Contains(errLine, want) {
					t.Errorf("the error annotation does not name %q: %q", want, errLine)
				}
			}
			if strings.Contains(out, "serves "+asset+":") {
				t.Errorf("a failed run says the release serves the file:\n%s", out)
			}
		})
	}
}

// TestUnusableInput: nothing is sent, and the status is 2, when the script is handed something it
// cannot use. A name is a glob to `gh release download --pattern`: one with a `*` would compare
// the file with whichever asset matched. A value that starts with `-` would be read as an option.
func TestUnusableInput(t *testing.T) {
	r := newRel(t, true)
	empty := filepath.Join(filepath.Dir(r.file), "empty.json")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  []string
		args []string
		want string // in the output
	}{
		{"no file at that path", nil, []string{repo, tag, r.file + ".missing", asset}, "missing or empty"},
		{"an empty file", nil, []string{repo, tag, empty, asset}, "missing or empty"},
		{"a directory", nil, []string{repo, tag, filepath.Dir(r.file), asset}, "missing or empty"},
		{"a name that is a glob", nil, []string{repo, tag, r.file, "*.spdx.json"}, "not an asset name"},
		{"a name with a directory", nil, []string{repo, tag, r.file, "sub/" + asset}, "not an asset name"},
		{"a name that reads as an option", nil, []string{repo, tag, r.file, "--clobber"}, "not an asset name"},
		{"a tag that reads as an option", nil, []string{repo, "--repo", r.file, asset}, "not a tag name"},
		{"an empty tag", nil, []string{repo, "", r.file, asset}, "not a tag name"},
		{"a repository with no owner", nil, []string{"ferret-scan", tag, r.file, asset}, "not an owner/repo"},
		{"a repository that is a URL", nil, []string{"https://github.com/" + repo, tag, r.file, asset}, "not an owner/repo"},
		{"no attempt allowed", []string{"ATTACH_ATTEMPTS=0"}, []string{repo, tag, r.file, asset}, "ATTACH_ATTEMPTS"},
		{"a pause that is not a number", []string{"ATTACH_PAUSE_SECONDS=soon"}, []string{repo, tag, r.file, asset}, "ATTACH_PAUSE_SECONDS"},
		{"too few arguments", nil, []string{repo, tag}, "usage:"},
		{"too many arguments", nil, []string{repo, tag, r.file, asset, "more"}, "usage:"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, status := r.run(c.env, c.args...)
			if status != 2 {
				t.Errorf("exit %d, want 2\n%s", status, out)
			}
			if !strings.Contains(out, c.want) {
				t.Errorf("the output does not say %q:\n%s", c.want, out)
			}
			if calls := r.calls(); len(calls) != 0 {
				t.Errorf("gh was called: %v", calls)
			}
		})
	}
}

// TestTheAssetTakesItsNameFromTheArgument: the workflow's file is sbom.spdx.json and the asset is
// awslabs-ferret-scan_<version>.spdx.json. With no name given, the asset is named after the file.
func TestTheAssetTakesItsNameFromTheArgument(t *testing.T) {
	r := newRel(t, true)
	if out, status := r.run(nil, repo, tag, r.file, asset); status != 0 {
		t.Fatalf("exit %d\n%s", status, out)
	}
	if _, ok := r.served(asset); !ok {
		t.Errorf("no asset %s on the release", asset)
	}
	if _, ok := r.served("sbom.spdx.json"); ok {
		t.Errorf("the asset was named after the file, not after the argument")
	}

	r = newRel(t, true)
	if out, status := r.run(nil, repo, tag, r.file); status != 0 {
		t.Fatalf("exit %d\n%s", status, out)
	}
	if got, ok := r.served("sbom.spdx.json"); !ok || !bytes.Equal(got, r.body) {
		t.Errorf("with no name given the release serves %q under the file's name", got)
	}
}

// TestAttemptsAndPause: ten attempts, half a minute apart, unless told otherwise. The default pause
// is read from the script's first line in a run that is allowed one attempt, so no test waits half a
// minute whatever the script does; the default of ten is counted in uploads, with no pause. The
// pause itself is asserted from below only (two attempts, one second between them), so a slow
// machine cannot fail it.
func TestAttemptsAndPause(t *testing.T) {
	r := newRel(t, true)
	r.ownPause = true
	if out, status := r.run([]string{"ATTACH_ATTEMPTS=1"}, repo, tag, r.file, asset); status != 0 || !strings.Contains(out, "up to 1 attempts, 30 s apart") {
		t.Errorf("exit %d, want exit 0 and the default pause of 30 s on the first line\n%s", status, out)
	}

	r = newRel(t, true)
	r.set("swallow-uploads", "yes")
	out, status := r.run(nil, repo, tag, r.file, asset)
	if status != 1 || count(r.calls(), "upload") != 10 || !strings.Contains(out, "up to 10 attempts, 0 s apart") {
		t.Errorf("exit %d with %d uploads, want exit 1 after the default of 10 attempts\n%s", status, count(r.calls(), "upload"), out)
	}

	r = newRel(t, true)
	r.set("swallow-uploads", "yes")
	start := time.Now()
	out, status = r.run([]string{"ATTACH_ATTEMPTS=2", "ATTACH_PAUSE_SECONDS=1"}, repo, tag, r.file, asset)
	if took := time.Since(start); status != 1 || took < 900*time.Millisecond {
		t.Errorf("exit %d after %v, want exit 1 and a pause of a second between the two attempts\n%s", status, took, out)
	}
}

// TestStepSummary: the run's summary names what the release serves.
func TestStepSummary(t *testing.T) {
	r := newRel(t, true)
	summary := filepath.Join(r.state, "summary.md")
	if out, status := r.run([]string{"GITHUB_STEP_SUMMARY=" + summary}, repo, tag, r.file, asset); status != 0 {
		t.Fatalf("exit %d\n%s", status, out)
	}
	got, err := os.ReadFile(summary) // #nosec G304 -- a path under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(r.body))
	if n := strings.Count(string(got), "\n"); n != 1 || !strings.Contains(string(got), asset) || !strings.Contains(string(got), sum) || !strings.Contains(string(got), tag) {
		t.Errorf("summary %q, want one line with the tag, the asset and its sha256", got)
	}
}

type wfStep struct {
	Name string         `yaml:"name"`
	Uses string         `yaml:"uses"`
	If   string         `yaml:"if"`
	With map[string]any `yaml:"with"`
	Env  map[string]any `yaml:"env"`
	Run  string         `yaml:"run"`
}

type wfJob struct {
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	Permissions map[string]string `yaml:"permissions"`
	Steps       []wfStep          `yaml:"steps"`
}

type wf struct {
	Permissions map[string]string `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Jobs        map[string]wfJob  `yaml:"jobs"`
}

func loadWorkflow(t *testing.T) wf {
	t.Helper()
	raw, err := os.ReadFile(workflowRel)
	if err != nil {
		t.Fatal(err)
	}
	var w wf
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("%s: %v", workflowRel, err)
	}
	return w
}

// step returns the one step of a job whose `uses` starts with, or whose name is, the given text.
func step(t *testing.T, j wfJob, what string) wfStep {
	t.Helper()
	var found []wfStep
	for _, s := range j.Steps {
		if s.Name == what || (s.Uses != "" && strings.HasPrefix(s.Uses, what+"@")) {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d steps match %q, want one", len(found), what)
	}
	return found[0]
}

// TestWorkflowWriteSurface: one job of the workflow may write to the repository, it holds nothing
// else, and it is not the job that holds the registry and the AWS role.
func TestWorkflowWriteSurface(t *testing.T) {
	w := loadWorkflow(t)
	if w.Permissions["contents"] != "read" {
		t.Errorf("workflow permissions %v: contents must be read", w.Permissions)
	}
	for name, j := range w.Jobs {
		if name == "release-sbom" {
			continue
		}
		if j.Permissions["contents"] != "read" {
			t.Errorf("job %s does not state contents: read (permissions %v)", name, j.Permissions)
		}
	}
	if got := w.Jobs["release-sbom"].Permissions; len(got) != 1 || got["contents"] != "write" {
		t.Errorf("release-sbom permissions %v, want contents: write and nothing else", got)
	}
}

// TestWorkflowReleaseSBOMJob: the job runs on a tag, after the images are pushed, with the
// repository's own script and no credential left in the checkout; and the file it attaches is the
// file the docker job generated.
func TestWorkflowReleaseSBOMJob(t *testing.T) {
	w := loadWorkflow(t)
	j, ok := w.Jobs["release-sbom"]
	if !ok {
		t.Fatal("no job release-sbom")
	}
	if j.If != "startsWith(github.ref, 'refs/tags/')" {
		t.Errorf("if: %q, want the job on tag runs only", j.If)
	}
	if fmt.Sprint(j.Needs) != "docker" {
		t.Errorf("needs: %v, want docker (the job that generates the file and pushes the images)", j.Needs)
	}
	for name, other := range w.Jobs {
		if needs := fmt.Sprint(other.Needs); strings.Contains(needs, "release-sbom") {
			t.Errorf("job %s needs release-sbom (%s): a release without its SBOM would then skip it", name, needs)
		}
	}
	if v := step(t, j, "actions/checkout").With["persist-credentials"]; v != false {
		t.Errorf("checkout persist-credentials: %v, want false in the job that may write", v)
	}

	// The file: generated by the action, uploaded as an artifact, downloaded here under the same name.
	docker := w.Jobs["docker"]
	gen := step(t, docker, "anchore/sbom-action")
	if v := gen.With["upload-release-assets"]; v != false {
		t.Errorf("anchore/sbom-action upload-release-assets: %v, want false: release-sbom attaches the file", v)
	}
	up := step(t, docker, "Upload SBOM")
	down := step(t, j, "actions/download-artifact")
	if up.With["name"] != down.With["name"] || up.With["name"] != "sbom" {
		t.Errorf("the docker job uploads artifact %v and release-sbom downloads %v", up.With["name"], down.With["name"])
	}
	if up.With["path"] != gen.With["output-file"] {
		t.Errorf("the docker job uploads %v and the action writes %v", up.With["path"], gen.With["output-file"])
	}
	attach := step(t, j, "Attach the SBOM to the release")
	fromArtifact := fmt.Sprintf("%v/%v", down.With["path"], gen.With["output-file"])
	if !strings.Contains(attach.Run, " "+fromArtifact+" ") {
		t.Errorf("the step does not attach %s:\n%s", fromArtifact, attach.Run)
	}
	if !strings.HasPrefix(attach.Run, "scripts/attach-release-asset.sh ") {
		t.Errorf("the step does not run scripts/attach-release-asset.sh:\n%s", attach.Run)
	}

	// The step's inputs: the workflow's own token, and a tag and a version that reach the shell as
	// environment variables. A ${{ }} inside `run:` is pasted into the script before the shell reads it.
	if strings.Contains(attach.Run, "${{") {
		t.Errorf("an expression inside run:\n%s", attach.Run)
	}
	want := map[string]string{
		"GH_TOKEN":      "${{ github.token }}",
		"RELEASE_TAG":   "${{ github.ref_name }}",
		"IMAGE_VERSION": "${{ needs.docker.outputs.image_version }}",
	}
	if len(attach.Env) != len(want) {
		t.Errorf("env %v, want %v", attach.Env, want)
	}
	for k, v := range want {
		if attach.Env[k] != v {
			t.Errorf("env %s: %v, want %s", k, attach.Env[k], v)
		}
	}
}

// TestWorkflowStepNamesTheAssetAsBefore runs the step's own shell with a stand-in for the script
// and reads the arguments it was given. The asset names of three published releases are the
// expectation: the action named them, and the step has to go on naming them the same way.
func TestWorkflowStepNamesTheAssetAsBefore(t *testing.T) {
	needBash(t)
	w := loadWorkflow(t)
	attach := step(t, w.Jobs["release-sbom"], "Attach the SBOM to the release")
	for _, c := range []struct{ tag, version, asset string }{
		{"v2.8.0", "2.8.0", "awslabs-ferret-scan_2_8_0.spdx.json"},
		{"v2.9.0", "2.9.0", "awslabs-ferret-scan_2_9_0.spdx.json"},
		{"v2.9.1", "2.9.1", "awslabs-ferret-scan_2_9_1.spdx.json"},
		{"v2.10.0", "2.10.0", "awslabs-ferret-scan_2_10_0.spdx.json"},
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "scripts"), 0o750); err != nil {
			t.Fatal(err)
		}
		standIn := "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n"
		// #nosec G306 -- the stand-in for the script has to be executable
		if err := os.WriteFile(filepath.Join(dir, "scripts", "attach-release-asset.sh"), []byte(standIn), 0o700); err != nil {
			t.Fatal(err)
		}
		stepFile := filepath.Join(dir, "step.sh")
		if err := os.WriteFile(stepFile, []byte(attach.Run), 0o600); err != nil {
			t.Fatal(err)
		}
		// As the runner starts a `shell: bash` step.
		cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", stepFile) // #nosec G204 -- the workflow's own step
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GITHUB_REPOSITORY=" + repo,
			"GHCR_REPOSITORY=" + w.Env["GHCR_REPOSITORY"],
			"RELEASE_TAG=" + c.tag,
			"IMAGE_VERSION=" + c.version,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: the step's shell failed: %v\n%s", c.tag, err, out)
		}
		want := strings.Join([]string{repo, c.tag, "sbom/sbom.spdx.json", c.asset}, "\n") + "\n"
		if string(out) != want {
			t.Errorf("%s: the script is given\n%swant\n%s", c.tag, out, want)
		}
	}
}

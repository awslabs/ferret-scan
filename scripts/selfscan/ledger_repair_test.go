// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package selfscan_test

// #1235: scripts/ledger-repair.sh and the jobs of .github/workflows/ferret-scan.yml that wire it.
//
// A push to main whose tree self-scan fails only because a suppressed line moved is repaired by the
// workflow: it commits the re-anchored ledger. A workflow that writes to main is a security control,
// so each condition of it has a test here that fails when the condition is removed:
//
//   - TestLedgerRepairEndToEnd runs the script with the real scanner in a scratch git repository with
//     a bare remote: a moved line, a new finding, both at once, a ledger that needs no repair, a second
//     run, a renamed file, main moving before and during the repair, a main that never stops moving.
//   - TestLedgerRepairGuards runs it with a stand-in for scripts/self-scan.sh, so each guard of the
//     script (the event guard, new=0, renamed=0, only rewritten rules, the second scan) is reached
//     with exactly the input that should stop it.
//   - TestRepairWorkflowWriteSurface and TestMainVerdict read the workflow: who may hold contents:
//     write, under which condition, and the colour of the run.

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	repairScript   = "scripts/ledger-repair.sh"
	workflowPath   = ".github/workflows/ferret-scan.yml"
	botAuthor      = "github-actions[bot]"
	botEmail       = "41898282+github-actions[bot]@users.noreply.github.com"
	notesName      = "NOTES.md"
	repairedReason = `fixture: the test's own reason, kept byte for byte by a repair`
)

func needTools(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("scripts/ledger-repair.sh is bash; the workflow runs it on ubuntu")
	}
	for _, tool := range []string{"bash", "git", "jq", "tar", "python3", "base64"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is not on PATH (%v); skipping would leave the repair of main untested", tool, err)
		}
	}
}

// rrepo is a scratch checkout with a bare remote called origin, as a runner's checkout of main is.
type rrepo struct {
	scratch
	bare string
}

func (r rrepo) git(args ...string) string {
	r.t.Helper()
	return strings.TrimSpace(r.must("git", append([]string{"-c", "commit.gpgsign=false"}, args...)...))
}

func (r rrepo) remoteGit(args ...string) string {
	r.t.Helper()
	out, err := exec.Command("git", append([]string{"--git-dir", r.bare}, args...)...).CombinedOutput() // #nosec G204 -- literal arguments from this test
	if err != nil {
		r.t.Fatalf("git %v in the remote: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r rrepo) remoteMain() string { return r.remoteGit("rev-parse", "refs/heads/main") }

// commitAll commits the working tree and pushes it, as a merge to main does.
func (r rrepo) commitAll(msg string) string {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "-m", msg)
	r.git("push", "-q", "origin", "HEAD:refs/heads/main")
	return r.git("rev-parse", "HEAD")
}

type repairRun struct {
	out     string
	code    int
	outputs string
	summary string
}

// repair runs the script the way the workflow does: from the checkout, with the runner's variables
// for a push to main of this repository at HEAD. extra overrides any of them.
func (r rrepo) repair(extra ...string) repairRun {
	r.t.Helper()
	tmp := r.t.TempDir()
	ghOut, ghSum := filepath.Join(tmp, "output"), filepath.Join(tmp, "summary")
	for _, f := range []string{ghOut, ghSum} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "--noprofile", "--norc", "-e", repairScript) // #nosec G204 -- literal arguments from this test
	cmd.Dir = r.dir
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + tmp,
		"TMPDIR=" + tmp,
		"RUNNER_TEMP=" + tmp,
		"FERRET_BIN=" + r.ferret,
		"GIT_CONFIG_NOSYSTEM=1",
		"GITHUB_EVENT_NAME=push",
		"GITHUB_REF=refs/heads/main",
		"GITHUB_REPOSITORY=awslabs/ferret-scan",
		"GITHUB_SHA=" + r.git("rev-parse", "HEAD"),
		"GITHUB_OUTPUT=" + ghOut,
		"GITHUB_STEP_SUMMARY=" + ghSum,
	}, extra...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		r.t.Fatal(err)
	}
	o, _ := os.ReadFile(ghOut) // #nosec G304 -- this test's own temporary file
	s, _ := os.ReadFile(ghSum) // #nosec G304 -- this test's own temporary file
	return repairRun{out: string(out), code: code, outputs: string(o), summary: string(s)}
}

// newRepo lays out main as it is after a merge: the profile, the scripts, a ledger and a document.
// stub replaces scripts/self-scan.sh by a stand-in; then the ledger is the one in stubLedger.
func newRepo(t *testing.T, ferret string, stub bool, value string) rrepo {
	t.Helper()
	s := scratch{t: t, dir: t.TempDir(), ferret: ferret}
	r := rrepo{scratch: s, bare: filepath.Join(t.TempDir(), "remote.git")}
	s.write(".ferret-scan/selfscan.yaml", repoFile(t, ".ferret-scan/selfscan.yaml"))
	s.write(repairScript, repoFile(t, repairScript))
	if stub {
		s.write("scripts/self-scan.sh", stubSelfScan)
		s.write(ledgerPath, stubLedger(t, "5", "aaaa", "2026-01-01T00:00:00Z"))
	} else {
		s.write("scripts/self-scan.sh", repoFile(t, "scripts/self-scan.sh"))
		s.write(ledgerPath, emptyLedger(t))
	}
	for _, f := range []string{repairScript, "scripts/self-scan.sh"} {
		if err := os.Chmod(filepath.Join(s.dir, f), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s.write(notesName, "# Notes\n\nSome introduction.\n\nThe field SSN: "+value+" on the form is reported\n")
	s.must("git", "-c", "init.defaultBranch=main", "init", "-q")
	r.git("add", "-A")
	r.git("commit", "-q", "-m", "base")
	if !stub {
		cand := filepath.Join(t.TempDir(), "cand.yaml")
		s.must("bash", "scripts/self-scan.sh", "--regenerate", cand)
		b, err := os.ReadFile(cand) // #nosec G304 -- the test's own temporary file
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), "- id: SUP-"); n != 1 {
			t.Fatalf("the document gave %d rules, want 1:\n%s", n, b)
		}
		reviewed := regexp.MustCompile(`(?m)^(\s+)reason: .*$`).ReplaceAllString(string(b), `${1}reason: "`+repairedReason+`"`)
		reviewed = regexp.MustCompile(`(?m)^(\s+)enabled: false$`).ReplaceAllString(reviewed, "${1}enabled: true")
		s.write(ledgerPath, reviewed)
		r.git("add", "-A")
		r.git("commit", "-q", "-m", "ledger")
		if out := s.must("bash", "scripts/self-scan.sh", "--scope", "tree", "--mode", "block"); !strings.Contains(out, "HIGH 0 (not suppressed)") {
			t.Fatalf("the base tree is not green:\n%s", out)
		}
	}
	if out, err := exec.Command("git", "init", "--bare", "-q", "-b", "main", r.bare).CombinedOutput(); err != nil { // #nosec G204 -- literal arguments
		t.Fatalf("git init --bare: %v\n%s", err, out)
	}
	r.git("remote", "add", "origin", r.bare)
	r.git("push", "-q", "origin", "HEAD:refs/heads/main")
	return r
}

// moveLines is what two merged pull requests do together: lines are added above the suppressed one.
func (r rrepo) moveLines(n int) string {
	r.t.Helper()
	r.write(notesName, strings.Repeat("an added line\n", n)+r.read(notesName))
	return r.commitAll("merge: lines added above the suppressed line")
}

func (r rrepo) addFinding(value string) string {
	r.t.Helper()
	r.write(notesName, r.read(notesName)+"\nA second field SSN: "+value+" on the form is reported\n")
	return r.commitAll("merge: a new finding")
}

func (r rrepo) ledgerCommits(since string) []string {
	r.t.Helper()
	out := r.remoteGit("log", "--format=%H", since+"..refs/heads/main")
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

func TestLedgerRepairEndToEnd(t *testing.T) {
	needTools(t)
	if runtime.GOOS == "darwin" {
		// The repair runs on ubuntu only. On the macOS runner, scripts/self-scan.sh's staging pipe
		// (`tar -c ... | tar -x`) failed with "tar: Write error" in 2 of about 15 real scans of this
		// test (run 49163636897), in the regenerate of the setup and in a scan of the script; the
		// stand-in tests of TestLedgerRepairGuards run everywhere. The cause is not established
		// (a lead, reported in the pull request); the file belongs to no lane of this change.
		t.Skip("scripts/self-scan.sh's staging pipe is flaky on the macOS runner; this runs on linux")
	}
	ferret := filepath.Join(t.TempDir(), "ferret-scan")
	if out, err := exec.Command("go", "build", "-o", ferret, filepath.Join(root, "cmd")).CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	rng := rand.New(rand.NewSource(rand.Int63())) // #nosec G404 -- test values, not secrets

	// The gate really is red after the move: without this the repair tests would pass on a green tree.
	gateRed := func(t *testing.T, r rrepo) {
		t.Helper()
		out, err := r.run("bash", "scripts/self-scan.sh", "--scope", "tree", "--mode", "block")
		if err == nil || !strings.Contains(out, "BLOCKED") {
			t.Fatalf("the tree gate should fail before the repair:\n%s", out)
		}
	}
	gateGreen := func(t *testing.T, r rrepo, rev string) {
		t.Helper()
		clone := filepath.Join(t.TempDir(), "clone")
		if out, err := exec.Command("git", "clone", "-q", r.bare, clone).CombinedOutput(); err != nil { // #nosec G204 -- literal arguments
			t.Fatalf("clone: %v\n%s", err, out)
		}
		c := scratch{t: t, dir: clone, ferret: r.ferret}
		c.must("git", "checkout", "-q", rev)
		if out := c.must("bash", "scripts/self-scan.sh", "--scope", "tree", "--mode", "block"); !strings.Contains(out, "HIGH 0 (not suppressed)") {
			t.Fatalf("main is not green at %s:\n%s", rev, out)
		}
	}

	t.Run("a moved suppressed line is repaired, pushed and named", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		before := r.read(ledgerPath)
		merged := r.moveLines(3)
		gateRed(t, r)
		run := r.repair()
		if run.code != 0 {
			t.Fatalf("exit %d:\n%s", run.code, run.out)
		}
		commits := r.ledgerCommits(merged)
		if len(commits) != 1 {
			t.Fatalf("main gained %d commits, want 1:\n%s", len(commits), run.out)
		}
		bot := commits[0]
		if got := r.remoteGit("log", "-1", "--format=%P", bot); got != merged {
			t.Errorf("the repair's parent is %s, want the repaired commit %s", got, merged)
		}
		if got := r.remoteGit("diff", "--name-only", merged, bot); got != ledgerPath {
			t.Errorf("the repair changes %q, want the ledger alone", got)
		}
		msg := r.remoteGit("log", "-1", "--format=%B", bot)
		for _, want := range []string{"[skip ci]", "SUP-00000001", "SSN", notesName, "Repaired commit: " + merged} {
			if !strings.Contains(msg, want) {
				t.Errorf("the commit message lacks %q:\n%s", want, msg)
			}
		}
		if !strings.Contains(strings.SplitN(msg, "\n", 2)[0], "[skip ci]") {
			t.Errorf("[skip ci] is not in the subject: %q", msg)
		}
		if a := r.remoteGit("log", "-1", "--format=%an <%ae>", bot); a != botAuthor+" <"+botEmail+">" {
			t.Errorf("author %q, want the promotion's bot", a)
		}
		if c := r.remoteGit("log", "-1", "--format=%cn <%ce>", bot); c != botAuthor+" <"+botEmail+">" {
			t.Errorf("committer %q, want the promotion's bot", c)
		}
		after := r.remoteGit("show", bot+":"+ledgerPath)
		if field(after, "reason") != `"`+repairedReason+`"` || field(after, "id") != field(before, "id") ||
			field(after, "enabled") != field(before, "enabled") || field(after, "created_at") != field(before, "created_at") {
			t.Errorf("a repair changed more than the anchor:\n%s\n--- was\n%s", after, before)
		}
		if field(after, "line_number") == field(before, "line_number") || field(after, "hash") == field(before, "hash") {
			t.Errorf("the rule did not move:\n%s", after)
		}
		if !strings.Contains(run.outputs, "repaired=true") || !strings.Contains(run.outputs, "commit="+bot) {
			t.Errorf("outputs %q", run.outputs)
		}
		if !strings.Contains(run.summary, "Ledger repaired: 1 rule(s)") || !strings.Contains(run.summary, "SUP-00000001") {
			t.Errorf("the job summary does not say what was repaired:\n%s", run.summary)
		}
		gateGreen(t, r, bot)
	})

	t.Run("a new HIGH finding fails and commits nothing", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		merged := r.addFinding(ssn(rng))
		run := r.repair()
		if run.code != 1 || !strings.Contains(run.out, "1 HIGH finding(s) no ledger rule covers") {
			t.Fatalf("exit %d, want 1 for a new finding:\n%s", run.code, run.out)
		}
		if r.remoteMain() != merged || r.git("rev-parse", "HEAD") != merged {
			t.Errorf("a commit was made or pushed")
		}
		if strings.Contains(run.outputs, "repaired=true") {
			t.Errorf("outputs %q", run.outputs)
		}
	})

	t.Run("a moved line and a new finding in one push fail and commit nothing", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		r.write(notesName, strings.Repeat("an added line\n", 2)+r.read(notesName))
		merged := r.addFinding(ssn(rng))
		ledger := r.read(ledgerPath)
		run := r.repair()
		if run.code != 1 || !strings.Contains(run.out, "no ledger rule covers") {
			t.Fatalf("exit %d, want 1:\n%s", run.code, run.out)
		}
		if r.remoteMain() != merged || r.git("rev-parse", "HEAD") != merged || r.read(ledgerPath) != ledger {
			t.Errorf("the moved rule was repaired although a finding is new")
		}
	})

	t.Run("a green tree is not repaired, and not reported as repaired", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		head := r.git("rev-parse", "HEAD")
		run := r.repair()
		if run.code != 1 || !strings.Contains(run.out, "tree gate passes") {
			t.Fatalf("exit %d, want 1 (the scan failed, the tree is green now):\n%s", run.code, run.out)
		}
		if r.remoteMain() != head || r.git("rev-parse", "HEAD") != head {
			t.Errorf("something was committed")
		}
	})

	t.Run("a second run after a repair does nothing", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		merged := r.moveLines(2)
		if run := r.repair(); run.code != 0 {
			t.Fatalf("first run, exit %d:\n%s", run.code, run.out)
		}
		repaired := r.remoteMain()
		// The workflow is re-run for the same push: the checkout is the old commit.
		r.git("checkout", "-q", "--detach", merged)
		run := r.repair()
		if run.code != 0 || !strings.Contains(run.out, "tree gate is green: nothing to repair") {
			t.Fatalf("second run, exit %d:\n%s", run.code, run.out)
		}
		if r.remoteMain() != repaired || len(r.ledgerCommits(merged)) != 1 {
			t.Errorf("the second run pushed")
		}
		if !strings.Contains(run.outputs, "repaired=false") {
			t.Errorf("outputs %q", run.outputs)
		}
	})

	t.Run("a renamed file is for a person", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		r.git("mv", notesName, "OTHER.md")
		merged := r.commitAll("merge: the document is renamed")
		run := r.repair()
		if run.code != 1 || !strings.Contains(run.out, "renamed") {
			t.Fatalf("exit %d, want 1 for a renamed rule:\n%s", run.code, run.out)
		}
		if r.remoteMain() != merged {
			t.Errorf("a commit was pushed")
		}
	})

	t.Run("main moved before the repair: it is judged on the new head", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		scanned := r.moveLines(3)
		// Another merge lands before the repair job starts; this checkout stays at the scanned commit.
		other := filepath.Join(t.TempDir(), "other")
		if out, err := exec.Command("git", "clone", "-q", r.bare, other).CombinedOutput(); err != nil { // #nosec G204 -- literal arguments
			t.Fatalf("clone: %v\n%s", err, out)
		}
		o := scratch{t: t, dir: other, ferret: ferret}
		o.write("OTHER.md", "an unrelated change\n")
		o.must("git", "add", "-A")
		o.must("git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "an unrelated merge")
		o.must("git", "push", "-q", "origin", "HEAD:refs/heads/main")
		newer := r.remoteMain()
		run := r.repair()
		if run.code != 0 {
			t.Fatalf("exit %d:\n%s", run.code, run.out)
		}
		commits := r.ledgerCommits(newer)
		if len(commits) != 1 || r.remoteGit("log", "-1", "--format=%P", commits[0]) != newer {
			t.Fatalf("want one repair on top of the newer main %s, got %v:\n%s", newer, commits, run.out)
		}
		if !strings.Contains(r.remoteGit("log", "-1", "--format=%B", commits[0]), "Repaired commit: "+newer) {
			t.Errorf("the message names the wrong commit")
		}
		if r.remoteGit("merge-base", "--is-ancestor", scanned, "refs/heads/main") != "" {
			t.Errorf("history was rewritten")
		}
	})

	hook := func(r rrepo, always bool) {
		t.Helper()
		marker := filepath.Join(t.TempDir(), "moved")
		once := `[ -e "` + marker + `" ] && exit 0`
		if always {
			once = ":"
		}
		script := `#!/bin/sh
` + once + `
touch "` + marker + `"
unset GIT_QUARANTINE_PATH GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
export GIT_AUTHOR_NAME=other GIT_AUTHOR_EMAIL=other@example.com GIT_COMMITTER_NAME=other GIT_COMMITTER_EMAIL=other@example.com
cur=$(git --git-dir="` + r.bare + `" rev-parse refs/heads/main)
new=$(git --git-dir="` + r.bare + `" commit-tree -p "$cur" -m "main moved during the push" "$cur^{tree}")
git --git-dir="` + r.bare + `" update-ref refs/heads/main "$new" "$cur"
exit 0
`
		p := filepath.Join(r.bare, "hooks", "pre-receive")
		if err := os.WriteFile(p, []byte(script), 0o700); err != nil { // #nosec G306 -- a hook must be executable
			t.Fatal(err)
		}
	}

	t.Run("main moves during the push: the push is refused and the repair is made again on the new head", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		scanned := r.moveLines(3)
		hook(r, false)
		run := r.repair()
		if run.code != 0 {
			t.Fatalf("exit %d:\n%s", run.code, run.out)
		}
		log := r.remoteGit("log", "--format=%an|%s", scanned+"..refs/heads/main")
		lines := strings.Split(log, "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[0], botAuthor+"|chore(selfscan)") || !strings.HasPrefix(lines[1], "other|main moved") {
			t.Fatalf("want the other commit then one repair on top, got:\n%s\n%s", log, run.out)
		}
		gateGreen(t, r, "main")
	})

	t.Run("a main that never stops moving ends red after three attempts", func(t *testing.T) {
		r := newRepo(t, ferret, false, ssn(rng))
		scanned := r.moveLines(3)
		hook(r, true)
		run := r.repair()
		if run.code != 1 || !strings.Contains(run.out, "main moved 3 times") {
			t.Fatalf("exit %d:\n%s", run.code, run.out)
		}
		for _, line := range strings.Split(r.remoteGit("log", "--format=%an|%s", scanned+"..refs/heads/main"), "\n") {
			if strings.HasPrefix(line, botAuthor) {
				t.Errorf("a repair was pushed: %s", line)
			}
		}
	})
}

// stubSelfScan stands in for scripts/self-scan.sh: each call of the script gets the answer the test
// sets in the STUB_* variables, and records whether the token was in its environment.
const stubSelfScan = `#!/usr/bin/env bash
out=""; reg=""; supp=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --regenerate) reg="$2"; shift 2 ;;
    --suppressions) supp="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$out"
if [ -n "${STUB_ENVLOG:-}" ]; then
  if [ -n "${LEDGER_REPAIR_TOKEN:-}" ]; then echo "token visible" >>"$STUB_ENVLOG"; else echo "no token" >>"$STUB_ENVLOG"; fi
fi
if [ -n "$reg" ]; then
  [ "${STUB_REGEN_RC:-0}" -eq 0 ] || exit "$STUB_REGEN_RC"
  cp "$STUB_CANDIDATE" "$reg"
  printf 'kept=1\nrewritten=%s\nrenamed=%s\nnew=%s\nstale=0\nambiguous=%s\n' \
    "${STUB_REWRITTEN:-1}" "${STUB_RENAMED:-0}" "${STUB_NEW:-0}" "${STUB_AMBIGUOUS:-0}" >"$out/regenerate.env"
  echo "self-scan: candidate ledger $reg"
  if [ -n "${STUB_LISTED:-}" ]; then
    echo "  rewritten:"
    for id in $STUB_LISTED; do echo "    $id  SSN  NOTES.md:9  confidence 100"; done
  fi
  exit 0
fi
if [ -n "$supp" ]; then
  printf 'high=%s\nsuppressed=1\nnot_examined=%s\nscope=tree\nmode=block\nexit=%s\n' \
    "${STUB_SECOND_HIGH:-0}" "${STUB_SECOND_NOTEX:-0}" "${STUB_SECOND_EXIT:-0}" >"$out/summary.env"
  exit "${STUB_SECOND_EXIT:-0}"
fi
printf 'high=1\nsuppressed=1\nnot_examined=0\nscope=tree\nmode=block\nexit=%s\n' "${STUB_GATE_EXIT:-1}" >"$out/summary.env"
exit "${STUB_GATE_EXIT:-1}"
`

// stubLedger is a ledger of two rules in the generator's format; the first is the one that moves.
func stubLedger(t *testing.T, line, hash, seen string) string {
	t.Helper()
	rule := func(id, h, ln, last string) string {
		return `    - id: ` + id + `
      hash: ` + h + `
      reason: "fixture: ` + id + `"
      enabled: true
      created_at: 2026-01-01T00:00:00Z
      last_seen_at: ` + last + `
      metadata:
        confidence: "100.00"
        filename: ` + notesName + `
        finding_type: SSN
        line_number: "` + ln + `"
`
	}
	return emptyLedger(t) + rule("SUP-00000001", hash, line, seen) + rule("SUP-00000002", "bbbb", "7", "2026-01-01T00:00:00Z")
}

func TestLedgerRepairGuards(t *testing.T) {
	needTools(t)
	good := stubLedger(t, "9", "cccc", "2026-02-02T00:00:00Z")

	type guard struct {
		name      string
		candidate string // default: the good candidate
		env       []string
		wantCode  int
		wantText  string
	}
	cases := []guard{
		{name: "a re-anchor of the one listed rule is repaired", wantCode: 0, wantText: "Ledger repaired: 1 rule(s)"},
		{name: "the gate failing closed (exit 2) is not repaired", env: []string{"STUB_GATE_EXIT=2"}, wantCode: 2, wantText: "fail closed"},
		{name: "a gate that exits 3 is not repaired", env: []string{"STUB_GATE_EXIT=3"}, wantCode: 2, wantText: "fail closed"},
		{name: "new above 0 is not repaired", env: []string{"STUB_NEW=1"}, wantCode: 1, wantText: "no ledger rule covers"},
		{name: "a renamed rule is not repaired", env: []string{"STUB_RENAMED=1"}, wantCode: 1, wantText: "renamed"},
		{name: "an ambiguous pairing is not repaired", env: []string{"STUB_AMBIGUOUS=1"}, wantCode: 1, wantText: "share their text"},
		{name: "a regenerate that fails is not repaired", env: []string{"STUB_REGEN_RC=2"}, wantCode: 2, wantText: "--regenerate exited 2"},
		{name: "the regenerate listing fewer rules than it counts is not trusted", env: []string{"STUB_REWRITTEN=2"}, wantCode: 2, wantText: "lists"},
		{name: "a candidate that differs in an unlisted rule is not repaired", env: []string{"STUB_LISTED=SUP-00000002"}, wantCode: 1, wantText: "not the rules the regenerate lists"},
		{name: "a candidate that changes a reason is not repaired",
			candidate: strings.Replace(good, `reason: "fixture: SUP-00000001"`, `reason: "fixture: anything"`, 1),
			wantCode:  1, wantText: "changes more than its anchor"},
		{name: "a candidate that disables a rule is not repaired",
			candidate: strings.Replace(good, "enabled: true", "enabled: false", 1),
			wantCode:  1, wantText: "changes more than its anchor"},
		{name: "a candidate that changes the file name of a rule is not repaired",
			candidate: strings.Replace(good, "filename: "+notesName, "filename: OTHER.md", 1),
			wantCode:  1, wantText: "changes more than its anchor"},
		{name: "a candidate with a rule added is not repaired", candidate: good + strings.Replace(
			stubLedger(t, "1", "dddd", "x")[len(emptyLedger(t)):], "SUP-00000001", "SUP-00000003", 1), wantCode: 1, wantText: "adds, removes or reorders"},
		{name: "a candidate with a rule removed is not repaired",
			candidate: good[:strings.Index(good, "    - id: SUP-00000002")], wantCode: 1, wantText: "adds, removes or reorders"},
		{name: "a candidate with another header is not repaired",
			candidate: "# changed header\n" + good, wantCode: 1, wantText: "header"},
		{name: "a candidate whose hash changes without a new line is not repaired",
			candidate: stubLedger(t, "5", "cccc", "2026-02-02T00:00:00Z"), wantCode: 1, wantText: "without moving to another line"},
		{name: "a candidate with no change is not repaired", candidate: stubLedger(t, "5", "aaaa", "2026-01-01T00:00:00Z"),
			wantCode: 1, wantText: "no rule moved"},
		{name: "a second scan with a HIGH finding is not repaired", env: []string{"STUB_SECOND_HIGH=1", "STUB_SECOND_EXIT=1"}, wantCode: 1, wantText: "does not make the tree gate green"},
		{name: "a second scan that exits 0 with a HIGH count is not repaired", env: []string{"STUB_SECOND_HIGH=1"}, wantCode: 1, wantText: "leaves a HIGH finding"},
		{name: "a second scan that did not examine a file is not repaired", env: []string{"STUB_SECOND_NOTEX=1"}, wantCode: 1, wantText: "leaves a HIGH finding or a file not examined"},
		{name: "a second scan that fails closed is not repaired", env: []string{"STUB_SECOND_EXIT=2"}, wantCode: 1, wantText: "does not make the tree gate green"},
		{name: "a pull request event is refused", env: []string{"GITHUB_EVENT_NAME=pull_request"}, wantCode: 2, wantText: "refusing to run for the event"},
		{name: "a workflow_dispatch event is refused", env: []string{"GITHUB_EVENT_NAME=workflow_dispatch"}, wantCode: 2, wantText: "refusing to run for the event"},
		{name: "another ref is refused", env: []string{"GITHUB_REF=refs/heads/feature"}, wantCode: 2, wantText: "refusing to run for the ref"},
		{name: "a pull request ref is refused", env: []string{"GITHUB_REF=refs/pull/1/merge"}, wantCode: 2, wantText: "refusing to run for the ref"},
		{name: "a fork is refused", env: []string{"GITHUB_REPOSITORY=someone/ferret-scan"}, wantCode: 2, wantText: "refusing to run for the repository"},
		{name: "a missing event is refused", env: []string{"GITHUB_EVENT_NAME="}, wantCode: 2, wantText: "refusing to run for the event"},
		{name: "a short sha is refused", env: []string{"GITHUB_SHA=abc1234"}, wantCode: 2, wantText: "not a full commit id"},
		{name: "a checkout at another commit is refused", env: []string{"GITHUB_SHA=" + strings.Repeat("a", 40)}, wantCode: 2, wantText: "HEAD is not"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRepo(t, "", true, "unused")
			head := r.git("rev-parse", "HEAD")
			ledger := r.read(ledgerPath)
			cand := c.candidate
			if cand == "" {
				cand = good
			}
			candPath := filepath.Join(t.TempDir(), "candidate.yaml")
			if err := os.WriteFile(candPath, []byte(cand), 0o600); err != nil {
				t.Fatal(err)
			}
			env := append([]string{"STUB_CANDIDATE=" + candPath, "STUB_LISTED=SUP-00000001"}, c.env...)
			run := r.repair(env...)
			if run.code != c.wantCode || !strings.Contains(run.out, c.wantText) {
				t.Fatalf("exit %d, want %d with %q:\n%s", run.code, c.wantCode, c.wantText, run.out)
			}
			if c.wantCode == 0 {
				if r.remoteMain() == head || r.remoteGit("diff", "--name-only", head, "refs/heads/main") != ledgerPath {
					t.Errorf("the repair did not land as one ledger commit")
				}
				if got := r.remoteGit("show", "refs/heads/main:"+ledgerPath); got != strings.TrimSpace(good) {
					t.Errorf("the pushed ledger is not the candidate that was scanned")
				}
				return
			}
			if r.remoteMain() != head || r.git("rev-parse", "HEAD") != head {
				t.Errorf("a commit was made or pushed although the script said no")
			}
			if r.read(ledgerPath) != ledger && c.wantCode == 1 {
				t.Errorf("the ledger on disk changed although the script said no")
			}
			if strings.Contains(run.outputs, "repaired=true") {
				t.Errorf("outputs %q", run.outputs)
			}
		})
	}

	t.Run("a dirty checkout is refused", func(t *testing.T) {
		r := newRepo(t, "", true, "unused")
		r.write("stray.txt", "x\n")
		if run := r.repair(); run.code != 2 || !strings.Contains(run.out, "not clean") {
			t.Fatalf("exit %d:\n%s", run.code, run.out)
		}
	})

	t.Run("the token reaches git and nothing else", func(t *testing.T) {
		r := newRepo(t, "", true, "unused")
		candPath := filepath.Join(t.TempDir(), "candidate.yaml")
		if err := os.WriteFile(candPath, []byte(good), 0o600); err != nil {
			t.Fatal(err)
		}
		envLog := filepath.Join(t.TempDir(), "env.log")
		const token = "ghs_notarealtoken0123456789"
		run := r.repair("STUB_CANDIDATE="+candPath, "STUB_LISTED=SUP-00000001", "STUB_ENVLOG="+envLog, "LEDGER_REPAIR_TOKEN="+token)
		if run.code != 0 {
			t.Fatalf("exit %d:\n%s", run.code, run.out)
		}
		b, err := os.ReadFile(envLog) // #nosec G304 -- this test's own temporary file
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Fields(string(b)); len(got) != 6 || strings.Contains(string(b), "visible") {
			t.Errorf("the scan scripts saw the token, or ran %d times: %q", len(got)/2, b)
		}
		if strings.Contains(run.out, token) || strings.Contains(run.summary, token) {
			t.Errorf("the token is in the log or the summary")
		}
	})
}

// ---- the workflow ----

type wfJob struct {
	Name        string            `yaml:"name"`
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	Permissions map[string]string `yaml:"permissions"`
	Outputs     map[string]string `yaml:"outputs"`
	Steps       []struct {
		Name            string         `yaml:"name"`
		ID              string         `yaml:"id"`
		If              string         `yaml:"if"`
		Uses            string         `yaml:"uses"`
		With            map[string]any `yaml:"with"`
		Env             map[string]any `yaml:"env"`
		Run             string         `yaml:"run"`
		ContinueOnError any            `yaml:"continue-on-error"`
	} `yaml:"steps"`
}

type wf struct {
	On          map[string]any    `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]wfJob  `yaml:"jobs"`
}

func loadWorkflow(t *testing.T) (wf, string) {
	t.Helper()
	raw := repoFile(t, workflowPath)
	var w wf
	if err := yaml.Unmarshal([]byte(raw), &w); err != nil {
		t.Fatal(err)
	}
	return w, raw
}

// evalIf evaluates the subset of the Actions expression language the workflow's job conditions use:
// ==, !=, &&, ||, parentheses, always(), string literals and context names looked up in ctx.
func evalIf(t *testing.T, expr string, ctx map[string]string) bool {
	t.Helper()
	tok := regexp.MustCompile(`\s*(&&|\|\||==|!=|\(|\)|'[^']*'|always\(\)|[A-Za-z_][A-Za-z0-9_.\-]*)`)
	var toks []string
	rest := strings.TrimSpace(expr)
	for rest != "" {
		m := tok.FindStringSubmatchIndex(rest)
		if m == nil || m[0] != 0 {
			t.Fatalf("cannot read %q of the condition %q", rest, expr)
		}
		toks = append(toks, rest[m[2]:m[3]])
		rest = strings.TrimSpace(rest[m[1]:])
	}
	pos := 0
	var orExpr func() bool
	value := func() string {
		s := toks[pos]
		pos++
		if strings.HasPrefix(s, "'") {
			return strings.Trim(s, "'")
		}
		v, ok := ctx[s]
		if !ok {
			t.Fatalf("the condition %q reads %s, which the test does not model", expr, s)
		}
		return v
	}
	primary := func() bool {
		if toks[pos] == "(" {
			pos++
			v := orExpr()
			if toks[pos] != ")" {
				t.Fatalf("unbalanced condition %q", expr)
			}
			pos++
			return v
		}
		if toks[pos] == "always()" {
			pos++
			return true
		}
		l := value()
		op := toks[pos]
		pos++
		r := value()
		switch op {
		case "==":
			return l == r
		case "!=":
			return l != r
		}
		t.Fatalf("operator %q in %q", op, expr)
		return false
	}
	andExpr := func() bool {
		v := primary()
		for pos < len(toks) && toks[pos] == "&&" {
			pos++
			w := primary()
			v = v && w
		}
		return v
	}
	orExpr = func() bool {
		v := andExpr()
		for pos < len(toks) && toks[pos] == "||" {
			pos++
			w := andExpr()
			v = v || w
		}
		return v
	}
	v := orExpr()
	if pos != len(toks) {
		t.Fatalf("trailing %v in %q", toks[pos:], expr)
	}
	return v
}

func pushCtx(over map[string]string) map[string]string {
	c := map[string]string{
		"github.event_name":                "push",
		"github.ref":                       "refs/heads/main",
		"github.repository":                "awslabs/ferret-scan",
		"needs.ferret-scan.result":         "success",
		"needs.ferret-scan.outputs.gate":   "failure",
		"needs.repair-ledger.result":       "success",
		"needs.repair-ledger.outputs.none": "",
	}
	for k, v := range over {
		c[k] = v
	}
	return c
}

func TestRepairWorkflowWriteSurface(t *testing.T) {
	w, raw := loadWorkflow(t)

	// No secret and no personal token: the workflow's own token, and nothing else.
	if strings.Contains(raw, "secrets.") || strings.Contains(raw, "pull_request_target") || strings.Contains(raw, "PAT") {
		t.Errorf("the workflow names a secret, a personal token or pull_request_target")
	}
	if !strings.Contains(raw, "LEDGER_REPAIR_TOKEN: ${{ github.token }}") {
		t.Errorf("the repair step is not handed the workflow's own token")
	}

	// Where a write permission exists: the workflow level and every job but repair-ledger read only.
	if w.Permissions["contents"] != "read" {
		t.Errorf("workflow permissions %v: contents must be read", w.Permissions)
	}
	writers := 0
	for name, j := range w.Jobs {
		for scope, level := range j.Permissions {
			if level == "write" && scope == "contents" {
				writers++
				if name != "repair-ledger" {
					t.Errorf("job %s holds contents: write", name)
				}
			}
			if level == "write" && scope != "contents" && scope != "pull-requests" {
				t.Errorf("job %s holds %s: write", name, scope)
			}
		}
		if name != "repair-ledger" && j.Permissions["contents"] != "read" {
			t.Errorf("job %s does not state contents: read (permissions %v)", name, j.Permissions)
		}
	}
	if writers != 1 {
		t.Errorf("%d jobs hold contents: write, want exactly repair-ledger", writers)
	}
	if got := w.Jobs["repair-ledger"].Permissions; len(got) != 1 || got["contents"] != "write" {
		t.Errorf("repair-ledger permissions %v, want contents: write and nothing else", got)
	}
	if j := w.Jobs["ferret-scan"]; j.Permissions["contents"] != "read" || j.Permissions["pull-requests"] != "write" {
		t.Errorf("the scan job's permissions %v changed", j.Permissions)
	}

	// Who may write: the job's condition, evaluated for every event, ref and repository that matters.
	cond := w.Jobs["repair-ledger"].If
	if cond == "" || w.Jobs["repair-ledger"].Needs != "ferret-scan" {
		t.Fatalf("repair-ledger needs %v and has the condition %q", w.Jobs["repair-ledger"].Needs, cond)
	}
	for _, c := range []struct {
		name string
		over map[string]string
		want bool
	}{
		{"a push to main of this repository whose gate failed", nil, true},
		{"a pull request", map[string]string{"github.event_name": "pull_request"}, false},
		{"a pull request from a fork", map[string]string{"github.event_name": "pull_request", "github.repository": "someone/ferret-scan"}, false},
		{"a dispatch", map[string]string{"github.event_name": "workflow_dispatch"}, false},
		{"a push to another branch", map[string]string{"github.ref": "refs/heads/feature"}, false},
		{"a push to a fork's main", map[string]string{"github.repository": "someone/ferret-scan"}, false},
		{"a green gate", map[string]string{"needs.ferret-scan.outputs.gate": "success"}, false},
		{"a gate step that did not run", map[string]string{"needs.ferret-scan.outputs.gate": "skipped"}, false},
		{"a gate step that was cancelled", map[string]string{"needs.ferret-scan.outputs.gate": "cancelled"}, false},
		{"a scan job that failed before its gate", map[string]string{"needs.ferret-scan.result": "failure"}, false},
		{"a scan job that was cancelled", map[string]string{"needs.ferret-scan.result": "cancelled"}, false},
	} {
		if got := evalIf(t, cond, pushCtx(c.over)); got != c.want {
			t.Errorf("repair-ledger runs = %v for %s, want %v", got, c.name, c.want)
		}
	}

	// The repair job's steps: a checkout without a stored token, and the script with the token alone.
	var sawScript bool
	for _, s := range w.Jobs["repair-ledger"].Steps {
		if strings.HasPrefix(s.Uses, "actions/checkout@") {
			if s.With["persist-credentials"] != false {
				t.Errorf("the repair job's checkout leaves the token in .git/config")
			}
			if s.With["ref"] != "${{ github.sha }}" {
				t.Errorf("the repair job checks out %v, want the pushed commit", s.With["ref"])
			}
		}
		if s.Run != "" {
			if strings.TrimSpace(s.Run) != "scripts/ledger-repair.sh" {
				t.Errorf("a step of the repair job runs %q; the logic belongs in the script", s.Run)
			}
			if len(s.Env) != 1 || s.Env["LEDGER_REPAIR_TOKEN"] != "${{ github.token }}" {
				t.Errorf("the script step's env is %v, want the token alone", s.Env)
			}
			sawScript = true
		}
		if s.If != "" {
			t.Errorf("step %q of the repair job has its own condition %q", s.Name, s.If)
		}
	}
	if !sawScript {
		t.Errorf("the repair job runs no script")
	}

	// The scan job stays read-only and a failure there is hidden on a push only.
	scan := w.Jobs["ferret-scan"]
	if scan.Outputs["gate"] != "${{ steps.gate.outcome }}" {
		t.Errorf("the scan job's gate output is %q", scan.Outputs["gate"])
	}
	masked := map[string]bool{}
	for _, s := range scan.Steps {
		if s.ContinueOnError != nil {
			if s.ContinueOnError != "${{ github.event_name == 'push' }}" {
				t.Errorf("step %q continue-on-error is %v: only a push may mask a failure", s.Name, s.ContinueOnError)
			}
			masked[s.Name] = true
		}
		if s.Name == "Gate on scan result and high confidence findings" && s.ID != "gate" {
			t.Errorf("the gate step's id is %q, the verdict reads steps.gate", s.ID)
		}
	}
	for _, name := range []string{"Run Ferret Scan on changed files", "Run Ferret Scan on full repository", "Gate on scan result and high confidence findings"} {
		if !masked[name] {
			t.Errorf("step %q is not masked on a push, so a repaired run would stay red", name)
		}
	}
	if len(masked) != 3 {
		t.Errorf("%d steps are masked on a push, want the two scan steps and the gate", len(masked))
	}
	if _, ok := w.On["pull_request"]; !ok {
		t.Errorf("no pull_request trigger")
	}
}

func TestMainVerdict(t *testing.T) {
	needTools(t)
	w, _ := loadWorkflow(t)
	job := w.Jobs["main-verdict"]

	// When the verdict job runs at all: never on a green push or a pull request.
	for _, c := range []struct {
		name string
		over map[string]string
		want bool
	}{
		{"a green push", map[string]string{"needs.ferret-scan.outputs.gate": "success"}, false},
		{"a pull request", map[string]string{"github.event_name": "pull_request"}, false},
		{"a pull request whose gate failed", map[string]string{"github.event_name": "pull_request"}, false},
		{"a push whose gate failed", nil, true},
		{"a push whose scan job failed", map[string]string{"needs.ferret-scan.result": "failure", "needs.ferret-scan.outputs.gate": ""}, true},
		{"a push whose scan job was cancelled", map[string]string{"needs.ferret-scan.result": "cancelled", "needs.ferret-scan.outputs.gate": ""}, true},
		{"a push whose gate did not run", map[string]string{"needs.ferret-scan.outputs.gate": "skipped"}, true},
	} {
		if got := evalIf(t, job.If, pushCtx(c.over)); got != c.want {
			t.Errorf("main-verdict runs = %v for %s, want %v", got, c.name, c.want)
		}
	}

	var step string
	for _, s := range job.Steps {
		if s.Run != "" {
			step = s.Run
		}
	}
	if step == "" {
		t.Fatal("main-verdict has no run step")
	}
	for _, c := range []struct {
		scan, gate, repair string
		want               int
	}{
		{"success", "failure", "success", 0},
		{"success", "failure", "failure", 1},
		{"success", "failure", "skipped", 1},
		{"success", "failure", "cancelled", 1},
		{"failure", "failure", "success", 1},
		{"failure", "", "skipped", 1},
		{"cancelled", "", "skipped", 1},
		{"success", "", "success", 1},
		{"success", "skipped", "success", 1},
		{"success", "cancelled", "success", 1},
		{"success", "success", "skipped", 1},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, "step.sh")
		if err := os.WriteFile(p, []byte(step), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "--noprofile", "--norc", "-e", p) // #nosec G204 -- the workflow's own step text
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SCAN_RESULT=" + c.scan, "GATE=" + c.gate,
			"REPAIR_RESULT=" + c.repair, "GITHUB_STEP_SUMMARY=" + filepath.Join(dir, "summary")}
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		if code != c.want {
			t.Errorf("verdict for %s", fmt.Sprintf("scan %q gate %q repair %q: exit %d, want %d\n%s", c.scan, c.gate, c.repair, code, c.want, out))
		}
	}
}

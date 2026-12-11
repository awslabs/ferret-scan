// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package apisnapshot

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fixtureEnv keeps the fixture modules under testdata off the network and out of any go.work.
// They import only the standard library, apart from the one that must fail to resolve.
var fixtureEnv = []string{"GOWORK=off", "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local"}

func generate(t *testing.T, dir, pattern string) *Snapshot {
	t.Helper()
	s, err := Generate(Options{Dir: dir, Pattern: pattern, Env: fixtureEnv})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// copyFixture copies the files of one fixture module into a temporary directory, so a test can
// write api.txt next to it.
func copyFixture(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func prefixed(prefix string, lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = prefix + l
	}
	return out
}

func failuresContaining(out Outcome, s string) int {
	n := 0
	for _, f := range out.Failures {
		if strings.Contains(f, s) {
			n++
		}
	}
	return n
}

// TestOracle runs every mutation of #1127's oracle (details 4) and its decoys through the
// generator and through Check against the base's snapshot: each incompatible change removes a
// line and fails, each addition only adds lines (and fails until recorded), and each no-change case
// produces the base's lines exactly.
func TestOracle(t *testing.T) {
	const pkg = "pkg example.com/oracle, "
	base := generate(t, filepath.Join("testdata", "oracle", "base"), "")
	baseFile := FormatSnapshot(base.Lines)
	cases := []struct {
		dir            string
		removed, added []string
	}{
		// The ten incompatible mutations.
		{"field-removed", []string{"type Finding struct, Score float64"}, nil},
		{"parameter-added",
			[]string{"func Scan(context.Context, string) ([]Finding, error)"},
			[]string{"func Scan(context.Context, string, int) ([]Finding, error)"}},
		{"func-removed", []string{"func Count([]Finding) int"}, nil},
		{"field-type-changed", []string{"type Finding struct, Line int"}, []string{"type Finding struct, Line int64"}},
		{"value-to-pointer-receiver", []string{"method (Finding) Band() Level"}, nil},
		{"slice-field-added", []string{"type Finding struct, comparable"}, []string{"type Finding struct, Members []Finding"}},
		{"const-value-changed", []string{`const LevelHigh Level = "HIGH"`}, []string{`const LevelHigh Level = "high"`}},
		{"iota-reordered",
			[]string{"const ModeA Mode = 0", "const ModeB Mode = 1"},
			[]string{"const ModeA Mode = 1", "const ModeB Mode = 0"}},
		{"interface-method-added",
			[]string{"type Source interface { Read }"},
			[]string{"type Source interface { Close, Read }", "type Source interface, Close() error"}},
		{"result-type-changed", []string{"func Count([]Finding) int"}, []string{"func Count([]Finding) int64"}},
		// An unexported []byte field makes a comparable struct non-comparable.
		{"unexported-bytes-field", []string{"type Finding struct, comparable"}, nil},

		// The two additions, and a pointer receiver that becomes a value receiver.
		{"field-added", nil, []string{"type Finding struct, Label string"}},
		{"func-added", nil, []string{"func Version() string"}},
		{"pointer-to-value-receiver", nil, []string{"method (Finding) Reset()"}},

		// The two no-change cases, and edits that change no API: comments, declaration and field
		// order, a second file, any for interface{} and uint8 for byte, an unexported int field.
		{"parameter-renamed", nil, nil},
		{"unchanged", nil, nil},
		{"doc-reorder-move", nil, nil},
		{"unexported-int-field", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			t.Parallel()
			dir := copyFixture(t, filepath.Join("testdata", "oracle", tc.dir))
			got := generate(t, dir, "")
			c := Compare(base.Lines, got.Lines, nil)
			if !slices.Equal(c.Removed, prefixed(pkg, tc.removed)) {
				t.Errorf("removed:\n got %q\nwant %q", c.Removed, prefixed(pkg, tc.removed))
			}
			if !slices.Equal(c.Added, prefixed(pkg, tc.added)) {
				t.Errorf("added:\n got %q\nwant %q", c.Added, prefixed(pkg, tc.added))
			}

			// The same change through Check, as TestExportedAPISnapshot sees it.
			if err := os.WriteFile(filepath.Join(dir, SnapshotFile), baseFile, 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := Check(Package{Dir: dir, Generate: Options{Env: fixtureEnv}}, false)
			if err != nil {
				t.Fatal(err)
			}
			removedFailures := failuresContaining(out, "no longer provides")
			addedFailures := failuresContaining(out, "does not record yet")
			switch {
			case len(tc.removed) > 0 && removedFailures != 1:
				t.Errorf("an incompatible change must fail as a removal; failures: %q", out.Failures)
			case len(tc.removed) == 0 && removedFailures != 0:
				t.Errorf("a compatible change failed as a removal: %q", out.Failures)
			case len(tc.added) > 0 && addedFailures != 1:
				t.Errorf("an unrecorded addition must fail until recorded; failures: %q", out.Failures)
			case len(tc.removed) == 0 && len(tc.added) == 0 && len(out.Failures) != 0:
				t.Errorf("a no-change case failed: %q", out.Failures)
			}
		})
	}
}

// TestTwoPackagesWithOneNameDoNotMaskEachOther is #1127's trap 1: two packages named finding
// both declare a comparable Finding, and one of them loses comparability. Lines keyed by the
// import path keep the loss; keyed by the package name, the other package's line would hide it.
func TestTwoPackagesWithOneNameDoNotMaskEachOther(t *testing.T) {
	lines := func(state string) []string {
		var all []string
		for _, pattern := range []string{"./one/finding", "./two/finding"} {
			all = append(all, generate(t, filepath.Join("testdata", "decoy", state), pattern).Lines...)
		}
		return all
	}
	before, after := lines("before"), lines("after")
	c := Compare(before, after, nil)
	wantRemoved := []string{"pkg example.com/decoy/two/finding, type Finding struct, comparable"}
	wantAdded := []string{"pkg example.com/decoy/two/finding, type Finding struct, Tags []string"}
	if !slices.Equal(c.Removed, wantRemoved) || !slices.Equal(c.Added, wantAdded) {
		t.Fatalf("removed %q, added %q; want %q and %q", c.Removed, c.Added, wantRemoved, wantAdded)
	}

	byName := func(lines []string) []string {
		out := make([]string, len(lines))
		for i, l := range lines {
			l = strings.Replace(l, "pkg example.com/decoy/one/finding, ", "pkg finding, ", 1)
			out[i] = strings.Replace(l, "pkg example.com/decoy/two/finding, ", "pkg finding, ", 1)
		}
		return out
	}
	if masked := Compare(byName(before), byName(after), nil); len(masked.Removed) != 0 {
		t.Fatalf("the decoy does not test the trap: keyed by package name the loss still shows (%q)", masked.Removed)
	}
}

// TestGenerateRefuses covers what the generator must not render: an error is the only safe
// answer, because an empty or partial snapshot would compare equal to the code (#1127, trap 2).
func TestGenerateRefuses(t *testing.T) {
	cases := []struct {
		dir  string
		want []string
	}{
		{"generic", []string{"Map: type parameters are not supported", "Zero: type parameters are not supported"}},
		{"typeset", []string{"Number: a type-set interface (a constraint) is not supported"}},
		{"unresolvable", []string{"go list", "example.com/nowhere/missing"}},
		// Linux and macOS exclude goos_windows.go and Windows compiles it; either way it is refused.
		{"goos", []string{"goos_windows.go", "must compile the same files on every platform"}},
		{"constraint", []string{"constraint.go has a build constraint"}},
		{"promoted", []string{"Record.base", "exported fields promoted through the unexported embedded field base"}},
		{"empty", []string{"example.com/empty has no exported API"}},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			t.Parallel()
			s, err := Generate(Options{Dir: filepath.Join("testdata", "errors", tc.dir), Env: fixtureEnv})
			if err == nil {
				t.Fatalf("Generate succeeded with %d lines; want an error", len(s.Lines))
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
	t.Run("no go command", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "no-such-go")
		_, err := Generate(Options{Dir: filepath.Join("testdata", "oracle", "base"), GoCommand: missing, Env: fixtureEnv})
		if err == nil || !strings.Contains(err.Error(), "go list") {
			t.Fatalf("Generate with no go command: err = %v; want an error from running go list", err)
		}
	})
	t.Run("two packages", func(t *testing.T) {
		_, err := Generate(Options{Dir: filepath.Join("testdata", "decoy", "before"), Pattern: "./...", Env: fixtureEnv})
		if err == nil || !strings.Contains(err.Error(), "matches more than one package") {
			t.Fatalf("err = %v; want a refusal to render two packages as one", err)
		}
	})
}

// TestGenerateKeepsTheEnvironmentTheRunStartedWith is what a TestMain that points HOME and the
// config directories at empty directories (#1204, #1205) does to the go command Generate runs: it
// must still find the caches the run started with, and write nothing into the redirected ones.
func TestGenerateKeepsTheEnvironmentTheRunStartedWith(t *testing.T) {
	redirected := t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "APPDATA",
		"LOCALAPPDATA", "GOCACHE", "GOPATH", "GOMODCACHE", "GOENV"} {
		dir := filepath.Join(redirected, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, dir)
	}
	// The render fixture imports io and time, whose export data a fresh cache would rebuild.
	generate(t, filepath.Join("testdata", "render"), "")
	var left []string
	err := filepath.WalkDir(redirected, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			left = append(left, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(left) > 0 {
		t.Fatalf("the go command wrote %d files into the redirected directories, e.g. %s", len(left), left[0])
	}
}

// TestRenderWritesEveryKindOfType pins the line of each kind of type against testdata/render/want.txt:
// any for interface{}, uint8 and int32 for byte and rune, exact constant values, variadic and
// unnamed results, channel directions, struct tags in a literal, aliases, promoted methods (through
// an embedded pointer, interface and unexported type) and an interface with unexported methods.
func TestRenderWritesEveryKindOfType(t *testing.T) {
	got := generate(t, filepath.Join("testdata", "render"), "").Lines
	data, err := os.ReadFile(filepath.Join("testdata", "render", "want.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want, problems := ParseSnapshot(data, "example.com/render")
	if len(problems) > 0 {
		t.Fatalf("want.txt: %q", problems)
	}
	if c := Compare(want, got, nil); len(c.Removed) > 0 || len(c.Added) > 0 {
		t.Fatalf("rendering changed:\nmissing:\n\t%s\nunexpected:\n\t%s", strings.Join(c.Removed, "\n\t"), strings.Join(c.Added, "\n\t"))
	}
}

func readHistory(t *testing.T, tag, pkg string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "history", tag, "pkg-"+pkg+".api.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines, problems := ParseSnapshot(data, "github.com/awslabs/ferret-scan/v2/pkg/"+pkg)
	if len(problems) > 0 {
		t.Fatalf("%s %s: %q", tag, pkg, problems)
	}
	return lines
}

// TestReleaseHistory replays the two API breaks that shipped before the snapshot existed, from the
// snapshots of the releases on either side (testdata/history/README.md).
func TestReleaseHistory(t *testing.T) {
	t.Run("v2.4.5 made scan.Finding non-comparable", func(t *testing.T) {
		const pkg = "pkg github.com/awslabs/ferret-scan/v2/pkg/scan, "
		c := Compare(readHistory(t, "v2.4.4", "scan"), readHistory(t, "v2.4.5", "scan"), nil)
		if want := []string{pkg + "type Finding struct, comparable"}; !slices.Equal(c.Removed, want) {
			t.Errorf("removed %q, want %q", c.Removed, want)
		}
		if want := []string{pkg + "type Finding struct, ClusterMembers []Finding"}; !slices.Equal(c.Added, want) {
			t.Errorf("added %q, want %q", c.Added, want)
		}
	})
	t.Run("v2.2.0 removed SOCIAL_MEDIA from redact.ValidCheckNames", func(t *testing.T) {
		const line = "pkg github.com/awslabs/ferret-scan/v2/pkg/redact, checkname SOCIAL_MEDIA"
		before, after := readHistory(t, "v2.1.3", "redact"), readHistory(t, "v2.2.0", "redact")
		c := Compare(before, after, nil)
		if !slices.Equal(c.Removed, []string{line}) || len(c.Added) != 0 {
			t.Fatalf("removed %q, added %q; want only %q removed", c.Removed, c.Added, line)
		}
		if _, err := ParseExceptions([]byte("line: " + line + "\n")); err == nil {
			t.Error("an exception with no reason was accepted")
		}
		if _, err := ParseExceptions([]byte("line: " + line + "\nreason: deliberate\n")); err == nil {
			t.Error("a reason that names no issue or pull request was accepted")
		}
		exceptions, err := ParseExceptions([]byte("line: " + line + "\nreason: no in-memory validator produces it (#211)\n"))
		if err != nil {
			t.Fatal(err)
		}
		c = Compare(before, after, exceptions)
		if len(c.Removed) != 0 || len(c.Excepted) != 1 || len(c.Stale) != 0 {
			t.Fatalf("with a reasoned exception: removed %q, excepted %v, stale %v", c.Removed, c.Excepted, c.Stale)
		}
	})
}

func committedSnapshot(t *testing.T, pkg string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "pkg", pkg, SnapshotFile))
	if err != nil {
		t.Fatal(err)
	}
	lines, problems := ParseSnapshot(data, "github.com/awslabs/ferret-scan/v2/pkg/"+pkg)
	if len(problems) > 0 {
		t.Fatalf("pkg/%s/%s: %q", pkg, SnapshotFile, problems)
	}
	return lines
}

// TestCommittedSnapshotsKeepEveryReleasedLine fails when a line of v2.5.3 or v2.8.0 is missing
// from pkg/scan/api.txt or pkg/redact/api.txt. UPDATE_API=1 never drops a line, so only a hand
// edit can; a deliberate break keeps its line and records an exception instead.
func TestCommittedSnapshotsKeepEveryReleasedLine(t *testing.T) {
	for _, pkg := range []string{"scan", "redact"} {
		current := setOf(committedSnapshot(t, pkg)...)
		for _, tag := range []string{"v2.5.3", "v2.8.0"} {
			var missing []string
			for _, line := range readHistory(t, tag, pkg) {
				if !current[line] {
					missing = append(missing, line)
				}
			}
			if len(missing) > 0 {
				t.Errorf("pkg/%s/%s no longer has %d lines of %s:\n\t%s", pkg, SnapshotFile, len(missing), tag, strings.Join(missing, "\n\t"))
			}
		}
	}
}

// TestDroppingAnyRecordedLineFails is the non-vacuity check on the real snapshots: with any one
// line deleted from a copy of api.txt, the comparison reports exactly that line as unrecorded.
func TestDroppingAnyRecordedLineFails(t *testing.T) {
	for _, pkg := range []string{"scan", "redact"} {
		t.Run(pkg, func(t *testing.T) {
			recorded := committedSnapshot(t, pkg)
			// The package's own test adds its check names; this package does not import the
			// package, so the recorded checkname lines stand in for them.
			snap, err := Generate(Options{Dir: filepath.Join("..", "..", "pkg", pkg)})
			if err != nil {
				t.Fatal(err)
			}
			produced := slices.Clone(snap.Lines)
			for _, l := range recorded {
				if strings.Contains(l, ", checkname ") {
					produced = append(produced, l)
				}
			}
			if c := Compare(recorded, produced, nil); len(c.Removed) != 0 || len(c.Added) != 0 {
				t.Fatalf("pkg/%s does not match its snapshot: removed %q, added %q", pkg, c.Removed, c.Added)
			}
			for i, line := range recorded {
				copied := slices.Delete(slices.Clone(recorded), i, i+1)
				c := Compare(copied, produced, nil)
				if !slices.Equal(c.Added, []string{line}) || len(c.Removed) != 0 {
					t.Fatalf("without %q: removed %q, added %q", line, c.Removed, c.Added)
				}
			}
		})
	}
}

// TestCheckAndUpdate walks Check through the life of a snapshot on a copy of the oracle's base.
func TestCheckAndUpdate(t *testing.T) {
	dir := copyFixture(t, filepath.Join("testdata", "oracle", "base"))
	p := Package{Dir: dir, CheckNames: []string{"BETA", "ALPHA"}, Generate: Options{Env: fixtureEnv}}
	snapshotPath := filepath.Join(dir, SnapshotFile)
	exceptionsPath := filepath.Join(dir, ExceptionsFile)
	check := func(update bool) Outcome {
		t.Helper()
		out, err := Check(p, update)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func() []byte {
		t.Helper()
		data, err := os.ReadFile(snapshotPath)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	if out := check(false); failuresContaining(out, "is missing") != 1 {
		t.Fatalf("no api.txt: %q", out.Failures)
	}
	if _, err := os.Stat(snapshotPath); err == nil {
		t.Fatal("a check without UPDATE_API wrote api.txt")
	}
	if out := check(true); len(out.Failures) != 0 {
		t.Fatalf("UPDATE_API=1 on a new package: %q", out.Failures)
	}
	recorded := read()
	if !bytes.Contains(recorded, []byte("pkg example.com/oracle, checkname ALPHA\npkg example.com/oracle, checkname BETA\n")) {
		t.Fatalf("api.txt has no sorted checkname lines:\n%s", recorded)
	}
	if out := check(false); len(out.Failures) != 0 || len(out.Notes) != 0 {
		t.Fatalf("a recorded package: failures %q, notes %q", out.Failures, out.Notes)
	}
	if out := check(true); len(out.Failures) != 0 || !bytes.Equal(read(), recorded) {
		t.Fatalf("UPDATE_API=1 with nothing new changed api.txt or failed: %q", out.Failures)
	}

	// A recorded line the package does not provide: a removal. UPDATE_API=1 refuses it and
	// leaves the file byte for byte.
	const gone = "pkg example.com/oracle, func Gone()"
	withGone := FormatSnapshot(append(strings.Split(strings.TrimSpace(string(recorded)), "\n"), gone))
	write(snapshotPath, string(withGone))
	if out := check(false); failuresContaining(out, gone) != 1 || failuresContaining(out, "no longer provides 1 line of") != 1 {
		t.Fatalf("a removed line: %q", out.Failures)
	}
	if out := check(true); failuresContaining(out, "left "+snapshotPath+" unchanged") != 1 || !bytes.Equal(read(), withGone) {
		t.Fatalf("UPDATE_API=1 with a removed line: failures %q", out.Failures)
	}

	// An exception with a reason allows it, prints on every run, and keeps the line recorded.
	write(exceptionsPath, "# a comment\n\nline: "+gone+"\nreason: removed on purpose in #1127's test\n")
	if out := check(false); len(out.Failures) != 0 || len(out.Notes) != 1 || !strings.Contains(out.Notes[0], gone) {
		t.Fatalf("an excepted removal: failures %q, notes %q", out.Failures, out.Notes)
	}
	if out := check(true); len(out.Failures) != 0 || !bytes.Equal(read(), withGone) {
		t.Fatalf("UPDATE_API=1 with an excepted removal: %q", out.Failures)
	}

	// Exceptions that allow nothing, and one with no reason.
	const provided = "pkg example.com/oracle, func Count([]Finding) int"
	write(exceptionsPath, "line: "+gone+"\nreason: #1127\nline: "+provided+"\nreason: #1127\nline: pkg example.com/oracle, func Never()\nreason: #1127\n")
	if out := check(false); failuresContaining(out, "stale exception") != 2 {
		t.Fatalf("stale exceptions: %q", out.Failures)
	}
	write(exceptionsPath, "line: "+gone+"\n")
	if out := check(false); failuresContaining(out, "has no reason") != 1 || failuresContaining(out, gone) != 2 {
		t.Fatalf("an exception with no reason: %q", out.Failures)
	}
	if err := os.Remove(exceptionsPath); err != nil {
		t.Fatal(err)
	}
	write(snapshotPath, string(recorded))

	// A line missing from api.txt is an unrecorded addition until UPDATE_API=1 records it.
	lines := strings.Split(strings.TrimSpace(string(recorded)), "\n")
	write(snapshotPath, string(FormatSnapshot(lines[1:])))
	if out := check(false); failuresContaining(out, "does not record yet") != 1 || failuresContaining(out, lines[0]) != 1 {
		t.Fatalf("an unrecorded line: %q", out.Failures)
	}
	if out := check(true); len(out.Failures) != 0 || !bytes.Equal(read(), recorded) {
		t.Fatalf("UPDATE_API=1 did not record the line: %q", out.Failures)
	}

	// A hand-edited file fails; UPDATE_API=1 puts it back in order without changing a line.
	reversed := slices.Clone(lines)
	slices.Reverse(reversed)
	write(snapshotPath, strings.Join(reversed, "\n")+"\n\n")
	if out := check(false); failuresContaining(out, "edited by hand") == 0 || failuresContaining(out, "no longer provides") != 0 {
		t.Fatalf("an unsorted api.txt: %q", out.Failures)
	}
	if out := check(true); len(out.Failures) != 0 || !bytes.Equal(read(), recorded) {
		t.Fatalf("UPDATE_API=1 on an unsorted api.txt: %q", out.Failures)
	}

	// The code changes: a field is removed. The check fails, and UPDATE_API=1 refuses to follow.
	src, err := os.ReadFile(filepath.Join("testdata", "oracle", "field-removed", "oracle.go"))
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "oracle.go"), string(src))
	if out := check(false); failuresContaining(out, "type Finding struct, Score float64") != 1 {
		t.Fatalf("a removed field: %q", out.Failures)
	}
	if out := check(true); failuresContaining(out, "unchanged") != 1 || !bytes.Equal(read(), recorded) {
		t.Fatalf("UPDATE_API=1 after a removed field: %q", out.Failures)
	}
}

func TestUpdateModeRefusesOtherValues(t *testing.T) {
	for v, want := range map[string]bool{"": false, "1": true} {
		if got, err := updateMode(v); err != nil || got != want {
			t.Errorf("updateMode(%q) = %v, %v; want %v", v, got, err, want)
		}
	}
	for _, v := range []string{"0", "true", "yes", " 1"} {
		if _, err := updateMode(v); err == nil {
			t.Errorf("updateMode(%q) accepted a value that is not 1", v)
		}
	}
}

func TestUpdateNeverDropsOrChangesALine(t *testing.T) {
	recorded := []string{"pkg p, func A()", "pkg p, func B()", "pkg p, func C()"}
	for _, tc := range []struct {
		name               string
		produced           []string
		exceptions         []Exception
		wantUpdated        []string
		wantRefused        []string
		wantUpdatedIsInput bool
	}{
		{"addition", []string{"pkg p, func A()", "pkg p, func B()", "pkg p, func C()", "pkg p, func D()"}, nil,
			[]string{"pkg p, func A()", "pkg p, func B()", "pkg p, func C()", "pkg p, func D()"}, nil, false},
		{"change refused", []string{"pkg p, func A()", "pkg p, func B(int)", "pkg p, func C()"}, nil,
			recorded, []string{"pkg p, func B()"}, true},
		{"excepted removal kept", []string{"pkg p, func A()", "pkg p, func C()"}, []Exception{{"pkg p, func B()", "#1"}},
			recorded, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updated, refused := Update(recorded, tc.produced, tc.exceptions)
			if !slices.Equal(updated, tc.wantUpdated) || !slices.Equal(refused, tc.wantRefused) {
				t.Fatalf("Update = %q, %q; want %q, %q", updated, refused, tc.wantUpdated, tc.wantRefused)
			}
			for _, line := range recorded {
				if !slices.Contains(updated, line) {
					t.Fatalf("Update dropped %q", line)
				}
			}
		})
	}
}

func TestParseSnapshotReportsHandEdits(t *testing.T) {
	const p = "pkg example.com/x, "
	lines, problems := ParseSnapshot([]byte(p+"func A()\r\n"+p+"func B()\r\n"), "example.com/x")
	if len(problems) != 0 || !slices.Equal(lines, []string{p + "func A()", p + "func B()"}) {
		t.Fatalf("a CRLF checkout: %q, %q", lines, problems)
	}
	if lines, problems := ParseSnapshot(nil, "example.com/x"); len(lines) != 0 || len(problems) != 0 {
		t.Fatalf("an empty file: %q, %q", lines, problems)
	}
	for _, tc := range []struct{ text, want string }{
		{p + "func B()\n" + p + "func A()\n", "out of order"},
		{p + "func A()\n" + p + "func A()\n", "repeats"},
		{p + "func A()\n\n" + p + "func B()\n", "is blank"},
		{"pkg example.com/y, func A()\n", "does not start with"},
		{"func A()\n", "does not start with"},
		{p + "func A()", "has no newline"},
	} {
		_, problems := ParseSnapshot([]byte(tc.text), "example.com/x")
		if len(problems) != 1 || !strings.Contains(problems[0], tc.want) {
			t.Errorf("%q: problems %q, want one that says %q", tc.text, problems, tc.want)
		}
	}
}

func TestParseExceptions(t *testing.T) {
	got, err := ParseExceptions([]byte("# header\n\nline: pkg p, func A()\nreason: gone in #12\n  line:   pkg p, func B()  \n  reason: see #13\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Exception{{"pkg p, func A()", "gone in #12"}, {"pkg p, func B()", "see #13"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for name, text := range map[string]string{
		"no reason":          "line: pkg p, func A()\n",
		"no reference":       "line: pkg p, func A()\nreason: because\n",
		"reason first":       "reason: #12\nline: pkg p, func A()\nreason: #12\n",
		"two in a row":       "line: pkg p, func A()\nline: pkg p, func B()\nreason: #12\n",
		"twice":              "line: pkg p, func A()\nreason: #12\nline: pkg p, func A()\nreason: #12\n",
		"empty line":         "line:\nreason: #12\n",
		"unknown entry":      "line: pkg p, func A()\nreason: #12\nnote: x\n",
		"reason with no ref": "line: pkg p, func A()\nreason:\n",
	} {
		if _, err := ParseExceptions([]byte(text)); err == nil {
			t.Errorf("%s: accepted %q", name, text)
		}
	}
}

func TestCheckNameLines(t *testing.T) {
	got := CheckNameLines("example.com/x", []string{"SSN", "EMAIL", "SSN"})
	want := []string{"pkg example.com/x, checkname EMAIL", "pkg example.com/x, checkname SSN"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPlatformFileName(t *testing.T) {
	for name, want := range map[string]bool{
		"scan.go": false, "linux.go": false, "scan_linux.go": true, "scan_amd64.go": true,
		"scan_windows_arm64.go": true, "scan_unix.go": false, "scan_linux_test.go": true,
		"format_string.go": false,
	} {
		if got := platformFileName(name); got != want {
			t.Errorf("platformFileName(%q) = %v, want %v", name, got, want)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/formatters"
)

// #1211: a suppressed finding is excluded from redaction, so with --stdin --enable-redaction its value
// is written to stdout in cleartext, as it stays in the --file run's redacted copy. The --file run says
// so on stderr ("Note: 1 suppressed finding(s) were left in the redacted output ..."); the --stdin run
// said nothing, and with every finding suppressed its stderr was empty: 0 bytes in every format, under
// --quiet and in pre-commit mode, measured on main 58aebb1a.
//
// The tests below run the built CLI, because the defect was a caller that never printed the note, which
// a unit test of the wording passes with. Every file is under t.TempDir() and every run names its rules
// with --suppression-file.

const (
	noteSuppressedSSN = "449-87-4100" // the value the rules suppress
	noteReportedSSN   = "219-09-9998" // a second SSN that no rule covers
)

// noteRun is one run of the CLI with its two streams kept apart.
type noteRun struct {
	rc     int
	stdout string
	stderr string
}

func runForSuppressedNote(t *testing.T, bin, dir, input string, args ...string) noteRun {
	t.Helper()
	c := exec.Command(bin, args...) // #nosec G204 -- bin is the test's own build; every argument is a literal or a temp path
	c.Dir = dir
	c.Stdin = strings.NewReader(input)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if c.ProcessState == nil {
		t.Fatalf("running the CLI with %q: %v", args, err)
	}
	return noteRun{rc: c.ProcessState.ExitCode(), stdout: out.String(), stderr: errb.String()}
}

// expectedSuppressedNote is the note's line for a count, from the one function both paths call.
func expectedSuppressedNote(count int) string {
	var b strings.Builder
	writeSuppressedLeftInRedactionNote(&b, count)
	return strings.TrimSuffix(b.String(), "\n")
}

// suppressedNoteLines returns every line of stderr that is the note.
func suppressedNoteLines(stderr string) []string {
	var lines []string
	for _, l := range strings.Split(stderr, "\n") {
		if strings.Contains(l, "suppressed finding(s) were left in the redacted output") {
			lines = append(lines, strings.TrimRight(l, "\r"))
		}
	}
	return lines
}

// writeNoteFile writes a file under dir and returns its path.
func writeNoteFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// valueRulesFor writes an enabled value rule for each SSN, as in the issue's reproduction.
func valueRulesFor(t *testing.T, dir, name string, ssns ...string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: \"1.0\"\nrules:\n")
	for i, v := range ssns {
		fmt.Fprintf(&b, "  - id: VAL-%04d\n    value_type: SSN\n    value_text: %s\n", i+1, v)
		b.WriteString("    reason: \"verification fixture\"\n    enabled: true\n    created_at: 2026-12-03T12:00:00Z\n")
	}
	return writeNoteFile(t, dir, name, b.String())
}

// hashRulesFor generates the rules for input on the stdin path itself, whose rule identity carries the
// stdin label, and enables them. It fails unless the file holds a disabled hash rule and no value rule.
func hashRulesFor(t *testing.T, bin, dir, input string) string {
	t.Helper()
	rules := filepath.Join(dir, "hash-rules.yaml")
	r := runForSuppressedNote(t, bin, dir, input, "--stdin", "--config", os.DevNull, "--checks", "SSN",
		"--format", "json", "--generate-suppressions", "--suppression-file", rules)
	raw, err := os.ReadFile(rules) // #nosec G304 -- a path under t.TempDir()
	if err != nil {
		t.Fatalf("generating the hash rules: %v\nstderr: %s", err, r.stderr)
	}
	text := string(raw)
	if !strings.Contains(text, "hash: ") || strings.Contains(text, "value_text") || !strings.Contains(text, "enabled: false") {
		t.Fatalf("the generated file is not a disabled hash rule:\n%s", text)
	}
	return writeNoteFile(t, dir, "hash-rules.yaml", strings.ReplaceAll(text, "enabled: false", "enabled: true"))
}

func stdinRedactionArgs(rules string, extra ...string) []string {
	return append([]string{"--stdin", "--enable-redaction", "--config", os.DevNull, "--checks", "SSN",
		"--suppression-file", rules}, extra...)
}

// TestStdinRedactionNotesASuppressedValue is the issue's first and fourth acceptance boxes: with every
// finding suppressed, by a value rule or by a hash rule, the stream on stdout is the input unchanged and
// stderr carries the note with its count, in every format, under --quiet and in pre-commit mode. The exit
// code is main's, 0, under --fail-on-incomplete too: the rule was written on purpose.
func TestStdinRedactionNotesASuppressedValue(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	input := "Customer SSN: " + noteSuppressedSSN + "\n"
	rules := map[string]string{
		"value rule": valueRulesFor(t, dir, "value-rules.yaml", noteSuppressedSSN),
		"hash rule":  hashRulesFor(t, bin, dir, input),
	}
	formats := formatters.List()
	if len(formats) < 7 {
		t.Fatalf("formatters.List() = %q; the registry is not populated, so this would test no format", formats)
	}
	want := expectedSuppressedNote(1)
	if !strings.HasPrefix(want, "Note: 1 suppressed finding(s) were left in the redacted output") {
		t.Fatalf("the wording changed: %q", want)
	}

	for kind, file := range rules {
		for _, format := range formats {
			for _, mode := range []string{"", "--quiet", "--fail-on-incomplete"} {
				extra := []string{"--format", format}
				name := kind + "/" + format
				if mode != "" {
					extra = append(extra, mode)
					name += "/" + strings.TrimPrefix(mode, "--")
				}
				t.Run(name, func(t *testing.T) {
					r := runForSuppressedNote(t, bin, dir, input, stdinRedactionArgs(file, extra...)...)
					if r.rc != 0 {
						t.Errorf("exit code %d, want 0 (main's; the note must not change it)\nstderr: %s", r.rc, r.stderr)
					}
					if r.stdout != input {
						t.Errorf("stdout %q, want the input unchanged %q: the rule did not suppress, or the stream changed",
							r.stdout, input)
					}
					if got := suppressedNoteLines(r.stderr); len(got) != 1 || got[0] != want {
						t.Errorf("stderr holds %d note line(s) %q, want exactly %q\nstderr: %s", len(got), got, want, r.stderr)
					}
				})
			}
		}
	}

	t.Run("pre-commit mode", func(t *testing.T) {
		r := runForSuppressedNote(t, bin, dir, input, stdinRedactionArgs(rules["value rule"], "--pre-commit-mode")...)
		if r.rc != 0 || r.stdout != input {
			t.Errorf("rc %d stdout %q, want 0 and the input unchanged", r.rc, r.stdout)
		}
		if got := suppressedNoteLines(r.stderr); len(got) != 1 || got[0] != want {
			t.Errorf("pre-commit mode: note lines %q, want exactly %q\nstderr: %s", got, want, r.stderr)
		}
	})
}

// noteMixedInput holds one SSN the rules suppress and one they do not.
const noteMixedInput = "Customer SSN: " + noteSuppressedSSN + "\nEmployee SSN: " + noteReportedSSN + "\n"

// TestStdinRedactionNoteCountsTheSuppressedFindings is the issue's second box in the text format: with one
// SSN suppressed and one reported, the note follows the text report and says 1.
func TestStdinRedactionNoteCountsTheSuppressedFindings(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	rules := valueRulesFor(t, dir, "value-rules.yaml", noteSuppressedSSN)

	for _, tc := range []struct {
		name       string
		input      string
		extra      []string
		suppressed int
		reported   bool
	}{
		{name: "two SSNs, one suppressed", input: noteMixedInput, suppressed: 1, reported: true},
		{
			// Two suppressed and one reported, so a count of the reported findings cannot pass for it.
			name: "the suppressed value twice, one SSN reported",
			input: "Customer SSN: " + noteSuppressedSSN + "\nSpouse SSN: " + noteSuppressedSSN +
				"\nEmployee SSN: " + noteReportedSSN + "\n",
			suppressed: 2,
			reported:   true,
		},
		{
			name:       "every finding suppressed, --show-suppressed",
			input:      "Customer SSN: " + noteSuppressedSSN + "\n",
			extra:      []string{"--show-suppressed"},
			suppressed: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runForSuppressedNote(t, bin, dir, tc.input, stdinRedactionArgs(rules, append([]string{"--format", "text"}, tc.extra...)...)...)
			if r.rc != 0 {
				t.Errorf("exit code %d, want 0\nstderr: %s", r.rc, r.stderr)
			}
			if n := strings.Count(r.stdout, noteSuppressedSSN); n != tc.suppressed {
				t.Errorf("the suppressed value is in the stream %d time(s), want %d:\n%s", n, tc.suppressed, r.stdout)
			}
			if strings.Contains(r.stdout, noteReportedSSN) {
				t.Errorf("the unsuppressed value was not redacted:\n%s", r.stdout)
			}
			if tc.reported && !strings.Contains(r.stderr, "SSN") {
				t.Errorf("no text report on stderr, so the note was not measured beside one:\n%s", r.stderr)
			}
			want := expectedSuppressedNote(tc.suppressed)
			if got := suppressedNoteLines(r.stderr); len(got) != 1 || got[0] != want {
				t.Errorf("note lines %q, want exactly %q\nstderr: %s", got, want, r.stderr)
			}
		})
	}
}

// TestStdinRedactionKeepsAFindingsDocumentWhole: with --enable-redaction and no --output, stderr is the
// findings document, and docs/user-guides/README-Stdin.md says `2> findings.json` parses cleanly. So when a
// machine-readable document is written there, the note is left out and the document states the count
// itself. Every format but text is held to that, and each one's place for the count is named; csv has none.
func TestStdinRedactionKeepsAFindingsDocumentWhole(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	rules := valueRulesFor(t, dir, "value-rules.yaml", noteSuppressedSSN)
	badConfig := writeNoteFile(t, dir, "bad.yaml", lookbehindConfig)

	// Where each format's document states that one finding was suppressed.
	countIn := map[string]string{
		"json":        `"suppressed": 1`,
		"yaml":        "suppressed: 1",
		"sarif":       `"ferretScanSuppressed": 1`,
		"junit":       `name="ferret-scan.suppressed" value="1"`,
		"gitlab-sast": "ferret-scan: 1 finding(s) were suppressed by suppression rules",
		"csv":         "",
	}
	for _, format := range formatters.List() {
		if format == "text" {
			continue
		}
		want, known := countIn[format]
		if !known {
			t.Errorf("format %q: say where its document states the suppressed count, or that it has no place for it", format)
			continue
		}
		t.Run(format, func(t *testing.T) {
			r := runForSuppressedNote(t, bin, dir, noteMixedInput, stdinRedactionArgs(rules, "--format", format)...)
			if r.rc != 0 || strings.Count(r.stdout, noteSuppressedSSN) != 1 || strings.Contains(r.stdout, noteReportedSSN) {
				t.Fatalf("rc %d stdout %q: want 0, the suppressed SSN in clear and the other redacted", r.rc, r.stdout)
			}
			if got := suppressedNoteLines(r.stderr); len(got) != 0 {
				t.Errorf("a prose line was written into the %s document on stderr: %q", format, got)
			}
			if !strings.Contains(r.stderr, want) {
				t.Errorf("the %s document does not state the suppressed count (%q):\n%s", format, want, r.stderr)
			}
		})
	}

	// The json document parses as one value: the gateway's `2> findings.json`, with the reported finding,
	// with --show-suppressed listing the suppressed one, and with the empty-result document a dropped
	// config pattern writes (#903).
	for _, tc := range []struct {
		name  string
		input string
		args  []string
	}{
		{"one reported", noteMixedInput, stdinRedactionArgs(rules, "--format", "json")},
		{"--show-suppressed", "Customer SSN: " + noteSuppressedSSN + "\n",
			stdinRedactionArgs(rules, "--format", "json", "--show-suppressed")},
		{"config warning, nothing reported", "Customer SSN: " + noteSuppressedSSN + "\n",
			[]string{"--stdin", "--enable-redaction", "--config", badConfig, "--checks", "SSN,CLOUD_RESOURCES",
				"--suppression-file", rules, "--format", "json"}},
	} {
		t.Run("json parses/"+tc.name, func(t *testing.T) {
			r := runForSuppressedNote(t, bin, dir, tc.input, tc.args...)
			var doc struct {
				Stats struct {
					Suppressed     int      `json:"suppressed"`
					ConfigWarnings []string `json:"config_warnings"`
				} `json:"stats"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(r.stderr)), &doc); err != nil {
				t.Fatalf("stderr is not one JSON document: %v\nstderr: %s", err, r.stderr)
			}
			if doc.Stats.Suppressed != 1 {
				t.Errorf("stats.suppressed = %d, want 1", doc.Stats.Suppressed)
			}
			if strings.HasPrefix(tc.name, "config") && len(doc.Stats.ConfigWarnings) == 0 {
				t.Errorf("no config warning in the document, so the empty-result document was not measured")
			}
		})
	}

	// The same dropped pattern in text: the warning is prose, no document is written, and the note is.
	r := runForSuppressedNote(t, bin, dir, "Customer SSN: "+noteSuppressedSSN+"\n", "--stdin", "--enable-redaction",
		"--config", badConfig, "--checks", "SSN,CLOUD_RESOURCES", "--suppression-file", rules, "--format", "text")
	if len(configWarningLines(r.stderr)) != 1 || len(suppressedNoteLines(r.stderr)) != 1 {
		t.Errorf("text, config warning, every finding suppressed: want one warning and one note\nstderr: %s", r.stderr)
	}
}

// TestStdinRedactionWithNothingSuppressedPrintsNoNote is the issue's third box: the control with no rule,
// a rule that matches nothing, and a scan without redaction print no note.
func TestStdinRedactionWithNothingSuppressedPrintsNoNote(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	input := "Customer SSN: " + noteSuppressedSSN + "\n"
	noRules := writeNoteFile(t, dir, "no-rules.yaml", "version: \"1.0\"\nrules: []\n")
	otherValue := valueRulesFor(t, dir, "other-value.yaml", noteReportedSSN)
	suppressing := valueRulesFor(t, dir, "value-rules.yaml", noteSuppressedSSN)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no rule, text", stdinRedactionArgs(noRules)},
		{"no rule, json", stdinRedactionArgs(noRules, "--format", "json")},
		{"a rule that matches nothing", stdinRedactionArgs(otherValue, "--format", "json")},
		{"suppressed, but no redaction", []string{"--stdin", "--config", os.DevNull, "--checks", "SSN",
			"--suppression-file", suppressing, "--format", "json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runForSuppressedNote(t, bin, dir, input, tc.args...)
			if got := suppressedNoteLines(r.stderr); len(got) != 0 {
				t.Errorf("the note was printed with nothing to disclose: %q", got)
			}
			if r.rc != 0 {
				t.Errorf("exit code %d, want 0\nstderr: %s", r.rc, r.stderr)
			}
		})
	}
	// The positive control for the redaction rows above: the value is masked when nothing suppresses it.
	r := runForSuppressedNote(t, bin, dir, input, stdinRedactionArgs(noRules)...)
	if strings.Contains(r.stdout, noteSuppressedSSN) || !strings.Contains(r.stdout, "Customer SSN: ") {
		t.Errorf("with no rule the SSN is not redacted, so the rows above measure nothing:\n%s", r.stdout)
	}
}

// TestBothRedactionPathsPrintTheSameSuppressedNote holds the two paths to one wording: the same input and
// the same rule give the same note line through --file and through --stdin.
func TestBothRedactionPathsPrintTheSameSuppressedNote(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	input := "Customer SSN: " + noteSuppressedSSN + "\n"
	in := writeNoteFile(t, dir, "in.txt", input)
	rules := valueRulesFor(t, dir, "value-rules.yaml", noteSuppressedSSN)
	outDir := filepath.Join(dir, "out")

	file := runForSuppressedNote(t, bin, dir, "", "--file", in, "--enable-redaction", "--redaction-output-dir", outDir,
		"--config", os.DevNull, "--checks", "SSN", "--suppression-file", rules)
	stdin := runForSuppressedNote(t, bin, dir, input, stdinRedactionArgs(rules)...)

	fl, sl := suppressedNoteLines(file.stderr), suppressedNoteLines(stdin.stderr)
	if len(fl) != 1 {
		t.Fatalf("--file printed %d notes, want 1:\n%s", len(fl), file.stderr)
	}
	if len(sl) != 1 || sl[0] != fl[0] {
		t.Errorf("--stdin's note %q, want --file's %q", sl, fl[0])
	}
	if fl[0] != expectedSuppressedNote(1) {
		t.Errorf("--file's note %q is not writeSuppressedLeftInRedactionNote's %q", fl[0], expectedSuppressedNote(1))
	}
}

// TestWriteSuppressedLeftInRedactionNote pins the wording and that a count of zero writes nothing.
func TestWriteSuppressedLeftInRedactionNote(t *testing.T) {
	for _, n := range []int{0, -1} {
		var b strings.Builder
		writeSuppressedLeftInRedactionNote(&b, n)
		if b.Len() != 0 {
			t.Errorf("count %d wrote %q, want nothing", n, b.String())
		}
	}
	var b strings.Builder
	writeSuppressedLeftInRedactionNote(&b, 3)
	want := "Note: 3 suppressed finding(s) were left in the redacted output — suppressing a finding " +
		"excludes it from redaction as well as from the report. Unsuppress it to have the value " +
		"rewritten, or use --show-suppressed to see which findings these are.\n"
	if b.String() != want {
		t.Errorf("wrote %q, want %q", b.String(), want)
	}
}

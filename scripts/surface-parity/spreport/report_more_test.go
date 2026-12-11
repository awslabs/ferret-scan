// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The tests in this file drive the report the way main does, over work directories laid out as
// scripts/surface-parity.sh writes them: one input set whose four surfaces agree, and one whose
// surfaces disagree in every way the report checks. They cover the functions main_test.go does not
// reach (#1092).

// fixture writes the files of one work directory.
type fixture struct {
	t    *testing.T
	root string
}

// file writes body (a string, bytes, or a value encoded as JSON) at the slash-separated rel.
func (f fixture) file(rel string, body any) {
	f.t.Helper()
	var data []byte
	switch b := body.(type) {
	case string:
		data = []byte(b)
	case []byte:
		data = b
	default:
		var err error
		if data, err = json.Marshal(b); err != nil {
			f.t.Fatal(err)
		}
	}
	path := filepath.Join(f.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func result(filename, typ string, line int, text string, confidence float64) map[string]any {
	return map[string]any{"filename": filename, "line_number": line, "type": typ, "text": text, "confidence": confidence}
}

// zipOf returns a zip archive holding the given parts.
func zipOf(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(parts))
	for name := range parts {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(parts[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// writeAgreeingSet writes the set "golden" under work: two inputs, one finding inside an embedded
// attachment, the four surfaces in agreement, redacted copies that keep no value, and a container
// CLI 2.5 times slower than the host's, which warns and does not fail.
func writeAgreeingSet(t *testing.T, work string) set {
	t.Helper()
	inputs := filepath.Join(work, "inputs", "golden")
	in := fixture{t, inputs}
	in.file("txt/a.txt", "SSN 449-87-4100 on file\nCall 555-0100\n")
	in.file("pptx/deck.pptx", "a deck")

	w := fixture{t, filepath.Join(work, "raw", "golden")}
	w.file("files.tsv", "00000\ttxt/a.txt\n00001\tpptx/deck.pptx\n")
	cli := func(root string) map[string]any {
		return map[string]any{
			"stats": map[string]any{"total_files": 2, "files_not_examined": 0, "duration_seconds": 1.25},
			"results": []any{
				result(root+"/txt/a.txt", "SSN", 1, "449-87-4100", 100),
				result(root+"/txt/a.txt", "PHONE", 2, "555-0100", 30),
				result("deck.pptx -> image3.png", "EMAIL", 3, "jane.doe@example.com", 75.5),
			},
		}
	}
	w.file("cli.json", cli(filepath.ToSlash(inputs)))
	w.file("cli.meta", "exit=0\nseconds=2\n")
	w.file("container-cli.json", cli(containerRoot))
	w.file("container-cli.meta", "exit=0\nseconds=5\n")
	for sf, ids := range map[string][2]string{"web": {"71d43fd3", "a3b1c2d4"}, "container-web": {"c57ef314", "09fdbe11"}} {
		w.file(sf+"/00000.json", map[string]any{"scan_id": ids[0], "success": true, "results": []any{
			result("a.txt", "SSN", 1, "449-87-4100", 100), result("a.txt", "PHONE", 2, "555-0100", 30)}})
		w.file(sf+"/00001.json", map[string]any{"scan_id": ids[1], "success": true, "results": []any{
			result("deck.pptx", "EMAIL", 3, "jane.doe@example.com", 75.5)}})
	}
	w.file("web.times.tsv", "00000\t0.10\t200\n00001\t0.30\t200\n")
	w.file("web.meta", "seconds=1\n")
	w.file("container-web.times.tsv", "00000\t0.25\t200\n00001\t0.70\t200\n")
	w.file("container-web.meta", "seconds=1.5\n")
	for sf, duration := range map[string]string{"web": "0.9", "container-web": "0.4"} {
		d := "export/" + sf + "/"
		w.file(d+"0000.expect", "3\n")
		w.file(d+"0000.false.json", `{"results":[{"type":"SSN"},{"type":"PHONE"},{"type":"EMAIL"}],"stats":{"total_findings":3,"duration_seconds":`+duration+`}}`)
		w.file(d+"0000.false.json.code", "200\n")
		w.file(d+"0000.false.csv", "type\nSSN\nPHONE\nEMAIL\n")
		w.file(d+"0000.false.csv.code", "200\n")
	}
	run := "redact/simple__tmp/"
	w.file(run+"run.meta", "exit=0\n")
	w.file(run+"run.json", `{"stats":{"files_not_redacted":0},"unredacted":[]}`)
	w.file(run+"extracted/out/home/ferret/in/txt/a.txt", "SSN [SSN-REDACTED] on file\nCall [PHONE-REDACTED]\n")
	w.file(run+"extracted/out/home/ferret/in/pptx/deck.pptx", zipOf(t, map[string]string{"ppt/slides/slide1.xml": "<a:t>[EMAIL-REDACTED]</a:t>"}))
	return set{name: "golden", hostRoot: inputs}
}

// longText is a value whose line in a normalised report is longer than lineDiff prints.
var longText = strings.Repeat("x", 200)

// writeDisagreeingSet writes the set "broken" under work, in which every comparison of the report
// has something to say.
func writeDisagreeingSet(t *testing.T, work string) set {
	t.Helper()
	inputs := filepath.Join(work, "inputs", "broken")
	in := fixture{t, inputs}
	in.file("doc/b.txt", "id 123-45-6789\n")
	in.file("doc/c.txt", "mail ann@example.org\n")

	w := fixture{t, filepath.Join(work, "raw", "broken")}
	w.file("files.tsv", "00000\tdoc/b.txt\n00001\tdoc/c.txt\n")
	root := filepath.ToSlash(inputs)
	// The host CLI walked one file of two; the container CLI found a third value and exited 1.
	w.file("cli.json", map[string]any{
		"stats": map[string]any{"total_files": 1, "files_not_examined": 0},
		"results": []any{
			result(root+"/doc/b.txt", "SSN", 1, "123-45-6789", 100),
			result(root+"/doc/c.txt", "EMAIL", 1, "ann@example.org", 95),
		},
	})
	w.file("cli.meta", "exit=0\nseconds=1\n")
	w.file("container-cli.json", map[string]any{
		"stats": map[string]any{"total_files": 2, "files_not_examined": 0},
		"results": []any{
			result(containerRoot+"/doc/b.txt", "SSN", 1, "123-45-6789", 100),
			result(containerRoot+"/doc/c.txt", "EMAIL", 1, "ann@example.org", 95),
			result(containerRoot+"/doc/b.txt", "PERSON_NAME", 1, longText, 40),
		},
	})
	w.file("container-cli.meta", "exit=1\nseconds=1\n")
	// The host web found a phone number the CLI did not, called its scan incomplete, and lost the
	// second response; the container web found only the SSN.
	w.file("web/00000.json", map[string]any{"scan_id": "e1", "success": true, "incomplete": true, "results": []any{
		result("b.txt", "SSN", 1, "123-45-6789", 100), result("b.txt", "PHONE", 2, "555-0199", 70)}})
	w.file("web.times.tsv", "00000\t0.2\t200\n00001\t0.0\t500\n")
	w.file("web.meta", "seconds=1\n")
	w.file("container-web/00000.json", map[string]any{"scan_id": "e2", "success": true, "results": []any{
		result("b.txt", "SSN", 1, "123-45-6789", 100)}})
	w.file("container-web/00001.json", map[string]any{"scan_id": "e3", "success": true, "results": []any{}})
	w.file("container-web.times.tsv", "00000\t0.2\t200\n00001\t0.1\t200\n")
	w.file("container-web.meta", "seconds=1\n")
	// Exports: a short JSON body that also differs between the servers, a refusal on both, and a
	// body only the host web returned.
	w.file("export/web/0000.expect", "2\n")
	w.file("export/web/0000.false.json", `{"results":[{"type":"SSN"}],"stats":{"total_findings":1}}`)
	w.file("export/web/0000.false.json.code", "200\n")
	w.file("export/container-web/0000.expect", "2\n")
	w.file("export/container-web/0000.false.json", `{"results":[{"type":"SSN"},{"type":"PHONE"}],"stats":{"total_findings":2}}`)
	w.file("export/container-web/0000.false.json.code", "200\n")
	w.file("export/web/0001.false.json", `{"error":"scan_ids is required"}`)
	w.file("export/web/0001.false.json.code", "400\n")
	w.file("export/container-web/0001.false.json", `{"error":"scan_ids is required"}`)
	w.file("export/container-web/0001.false.json.code", "400\n")
	w.file("export/web/0002.false.yaml", "results: []\n")
	w.file("export/web/0002.false.yaml.code", "200\n")
	// The redaction run exited 1, kept the SSN, and wrote no copy of c.txt without saying so.
	run := "redact/simple__tmp/"
	w.file(run+"run.meta", "exit=1\n")
	w.file(run+"run.json", `{"stats":{"files_not_redacted":0},"unredacted":[]}`)
	w.file(run+"extracted/out/home/ferret/in/doc/b.txt", "id 123-45-6789\n")
	return set{name: "broken", hostRoot: inputs}
}

func allSurfaces() map[string]bool {
	return map[string]bool{"cli": true, "web": true, "container-cli": true, "container-web": true}
}

func newReport(work string, surfaces map[string]bool) (*report, *bytes.Buffer) {
	var buf bytes.Buffer
	return &report{work: work, surfaces: surfaces, out: bufio.NewWriter(&buf)}, &buf
}

// row is one line of the report's table, in table's own layout.
func row(surface string, files, findings, high, medium, low, notExam int, exit string, wall float64, p50, peak string) string {
	return fmt.Sprintf("%-14s %6d %9d %6d %6d %6d %8d %6s %9.2f %9s %9s\n", surface, files, findings, high, medium, low, notExam, exit, wall, p50, peak)
}

func TestReportPassesFourAgreeingSurfaces(t *testing.T) {
	work := t.TempDir()
	s := writeAgreeingSet(t, work)
	fixture{t, work}.file("raw/facts.tsv", "OK\tnon-root user\tuid=10001\n")
	r, buf := newReport(work, allSurfaces())
	r.facts()
	r.set(s)
	r.printAllowlist()
	r.out.Flush()
	out := buf.String()

	if len(r.failures) != 0 {
		t.Errorf("failures %q, want none\n%s", r.failures, out)
	}
	wantWarning := "golden: container-cli/cli wall-clock ratio 2.50 (5.00s / 2.00s) (above 2.0)"
	if !slices.Equal(r.warnings, []string{wantWarning}) {
		t.Errorf("warnings %q, want only %q", r.warnings, wantWarning)
	}
	for _, want := range []string{
		fmt.Sprintf("%-6s %-34s %s\n", "OK", "non-root user", "uid=10001"),
		"=== input set: golden ===\n",
		row("cli", 2, 3, 1, 1, 1, 0, "0", 2, "-", "-"),
		row("web", 2, 3, 1, 1, 1, 0, "-", 1, "0.100", "0.300"),
		row("container-cli", 2, 3, 1, 1, 1, 0, "0", 5, "-", "-"),
		row("container-web", 2, 3, 1, 1, 1, 0, "-", 1.5, "0.250", "0.700"),
		`note: cli reports 1 finding(s) inside embedded attachments as "<container> -> <member>"`,
		`note: container-cli reports 1 finding(s) inside embedded attachments`,
		"cli == container-cli: identical after normalisation (",
		"web == container-web: identical after normalisation (",
		"cli vs web: identical finding sets (3 findings)\n",
		"container-cli vs container-web: identical finding sets (3 findings)\n",
		"exports web vs container-web: 2 bodies over 2 format(s) [csv json], 0 differ, 0 refused on both\n",
		"exit=0 copies=2 rewritten=2 values-checked=3 survived=0 skipped(<4B)=0 simple-tokens=3 refused+disclosed=0 missing+undisclosed=0\n",
		"golden: container-cli/cli wall-clock ratio 2.50 (5.00s / 2.00s)\n",
		"golden: container-web/web wall-clock ratio 1.50 (1.50s / 1.00s), per-file p50 ratio 2.50\n",
		"=== allowlist in effect (scripts/surface-parity/allowlist.tsv) ===\n(empty)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "walked") {
		t.Errorf("a note says a CLI walked a different number of files:\n%s", out)
	}
}

func TestReportFailsEveryDisagreement(t *testing.T) {
	work := t.TempDir()
	s := writeDisagreeingSet(t, work)
	fixture{t, work}.file("raw/facts.tsv", "OK\tnon-root user\tuid=10001\nFAIL\tread-only root\tthe root file system is writable\nnot a fact\n")
	allow := filepath.Join(work, "allow.tsv")
	if err := os.WriteFile(allow, []byte("cli-web\t^doc/b\\.txt\\tPHONE\\t\ta web-only phone (#907)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := loadAllowlist(allow)
	if err != nil {
		t.Fatal(err)
	}
	r, buf := newReport(work, allSurfaces())
	r.allowlist = entries
	r.facts()
	r.set(s)
	r.printAllowlist()
	r.out.Flush()
	out := buf.String()

	wantFailures := []string{
		"runtime fact: read-only root: the root file system is writable",
		"broken/web: 1 of 2 /scan requests did not answer 200",
		"broken: cli exited 0, container-cli exited 1",
		"broken/cli != container-cli after normalisation",
		"broken/web != container-web after normalisation",
		"broken: cli vs web: 2 unexplained difference(s)",
		"broken: container-cli vs container-web: 2 unexplained difference(s)",
		"broken: export 0000.false.json on web holds 1 finding(s), the /scan responses it names held 2",
		"broken: export 0000.false.json differs between web and container-web after normalisation",
		"broken: export 0001.false.json answered 400 on web and 400 on container-web",
		"broken: export 0002.false.yaml missing from container-web",
		"broken: redaction simple__tmp exited 1 in the container",
		"broken: redaction simple__tmp: 1 surviving value(s), 1 file(s) with findings and neither a copy nor a disclosure",
	}
	if !slices.Equal(r.failures, wantFailures) {
		t.Errorf("failures:\n  %s\nwant:\n  %s", strings.Join(r.failures, "\n  "), strings.Join(wantFailures, "\n  "))
	}
	if len(r.warnings) != 0 {
		t.Errorf("warnings %q, want none", r.warnings)
	}
	for _, want := range []string{
		fmt.Sprintf("%-6s %-34s %s\n", "FAIL", "read-only root", "the root file system is writable"),
		"note: cli walked 1 file(s); the set lists 2 (the web surfaces post all 2)\n",
		"cli != container-cli after normalisation:\n",
		"    + " + `      "text": "` + strings.Repeat("x", 145) + "…\n", // the long line, cut at 160 bytes
		"cli vs web: 1 only in cli, 1 only in web, 2 unexplained\n",
		"  UNEXPLAINED only-cli doc/c.txt EMAIL 1 95.00 value=" + shortHash("ann@example.org") + "\n",
		"  allowlisted only-web doc/b.txt PHONE 2 70.00  (a web-only phone (#907))\n",
		"  UNEXPLAINED not-examined count cli=0 web=1\n",
		"container-cli vs container-web: 2 only in container-cli, 0 only in container-web, 2 unexplained\n",
		"exports web vs container-web: 3 bodies over 2 format(s) [json yaml], 3 differ, 1 refused on both\n",
		"exit=1 copies=1 rewritten=0 values-checked=1 survived=1 skipped(<4B)=0 simple-tokens=0 refused+disclosed=0 missing+undisclosed=1\n",
		"  the arithmetic does not close: the unredacted list holds 0 entries, not the 50-entry cap",
		"  no redacted copy and not disclosed: doc/c.txt\n",
		"  doc/b.txt keeps a reported value (sha256 " + shortHash("123-45-6789") + ", 11 bytes)\n",
		"broken: container-cli/cli wall-clock ratio 1.00 (1.00s / 1.00s)\n",
		"broken: container-web/web wall-clock ratio 1.00 (1.00s / 1.00s)\n", // host p50 is 0: no per-file ratio
		"cli-web\t^doc/b\\.txt\\tPHONE\\t\ta web-only phone (#907)\t(used 1)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, longText) {
		t.Errorf("the long line was printed whole:\n%s", out)
	}
}

// Without the container, the host web's exports are checked alone: every body must answer 200.
func TestReportChecksHostOnlyExports(t *testing.T) {
	work := t.TempDir()
	s := writeAgreeingSet(t, work)
	r, buf := newReport(work, map[string]bool{"cli": true, "web": true})
	r.set(s)
	r.out.Flush()
	if len(r.failures) != 0 || !strings.Contains(buf.String(), "exports web: 2 bodies, 0 refused\n") {
		t.Fatalf("failures %q\n%s", r.failures, buf.String())
	}
	if strings.Contains(buf.String(), "container-cli") || strings.Contains(buf.String(), "container-web") {
		t.Errorf("a surface that did not run is reported:\n%s", buf.String())
	}

	fixture{t, filepath.Join(work, "raw", "golden", "export", "web")}.file("0001.false.csv.code", "500\n")
	fixture{t, filepath.Join(work, "raw", "golden", "export", "web")}.file("0001.false.csv", "")
	r, buf = newReport(work, map[string]bool{"cli": true, "web": true})
	r.set(s)
	r.out.Flush()
	if want := []string{"golden: export 0001.false.csv answered 500 on web"}; !slices.Equal(r.failures, want) {
		t.Errorf("failures %q, want %q", r.failures, want)
	}
	if !strings.Contains(buf.String(), "exports web: 3 bodies, 1 refused\n") {
		t.Errorf("report lacks the export count:\n%s", buf.String())
	}
}

// A set without a readable file index fails rather than reporting nothing; a malformed index line
// is an error too.
func TestReportFailsASetWithoutAFileIndex(t *testing.T) {
	work := t.TempDir()
	r, _ := newReport(work, allSurfaces())
	r.set(set{name: "gone"})
	if len(r.failures) != 1 || !strings.HasPrefix(r.failures[0], "gone: cannot read the file index: ") {
		t.Errorf("failures %q, want the missing file index", r.failures)
	}
	index := filepath.Join(work, "files.tsv")
	if err := os.WriteFile(index, []byte("00000\ta.txt\n\n00001 no tab\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := fileIndex(index); err == nil || !strings.Contains(err.Error(), `malformed line "00001 no tab"`) {
		t.Errorf("fileIndex error = %v, want the malformed line", err)
	}
}

// An aggregate (private) set prints counts by type and how many lines differ, never a line.
func TestAggregateSetPrintsCountsOnly(t *testing.T) {
	r, buf := newReport(t.TempDir(), allSurfaces())
	runs := map[string]*surfaceRun{"cli": {files: 3, exit: "0", seconds: 1, findings: []finding{
		{typ: "SSN", conf: "100.00"}, {typ: "EMAIL", conf: "70.00"}, {typ: "SSN", conf: "10.00"}}}}
	private := set{name: "private", aggregate: true}
	r.table(private, runs)
	r.lineDiff(private, []byte("a\nb\nc"), []byte("a\nB\nC\nd"))
	r.out.Flush()
	out := buf.String()
	for _, want := range []string{
		row("cli", 3, 3, 1, 1, 1, 0, "0", 1, "-", "-"),
		"  cli by type: EMAIL=1 SSN=2\n",
		"  3 line(s) differ (normalised files are under raw/private/ with --keep)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "  line ") {
		t.Errorf("an aggregate set printed a differing line:\n%s", out)
	}
	if got := relOrHidden(private, "hr/salaries.xlsx"); got != "<private file>" {
		t.Errorf("relOrHidden(aggregate) = %q", got)
	}
	if got := relOrHidden(set{name: "golden"}, "txt/a.txt"); got != "txt/a.txt" {
		t.Errorf("relOrHidden(golden) = %q", got)
	}
}

func TestLoadSets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sets.tsv")
	if err := os.WriteFile(path, []byte("golden\t/in/golden\t0\nprivate\t/in/private\t1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := loadSets(path)
	want := []set{{name: "golden", hostRoot: "/in/golden"}, {name: "private", hostRoot: "/in/private", aggregate: true}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("loadSets = %+v, %v; want %+v", got, err, want)
	}
	if err := os.WriteFile(path, []byte("golden\t/in/golden\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSets(path); err == nil || !strings.Contains(err.Error(), "malformed line") {
		t.Errorf("a line with two fields: err = %v", err)
	}
	if _, err := loadSets(filepath.Join(dir, "absent.tsv")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: err = %v", err)
	}
}

func TestReadTimesCountsEveryNon200(t *testing.T) {
	path := filepath.Join(t.TempDir(), "web.times.tsv")
	if err := os.WriteFile(path, []byte("00000\t0.5\t200\n00001\t1.5\t500\nshort\tline\n00002\t0.25\t000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	times, failures := readTimes(path)
	if !slices.Equal(times, []float64{0.5, 1.5, 0.25}) || failures != 2 {
		t.Errorf("readTimes = %v, %d; want [0.5 1.5 0.25], 2", times, failures)
	}
	if times, failures := readTimes(filepath.Join(t.TempDir(), "absent")); times != nil || failures != 0 {
		t.Errorf("a missing file: %v, %d", times, failures)
	}
}

func TestQuantiles(t *testing.T) {
	for _, tc := range []struct {
		xs        []float64
		p50, peak float64
	}{
		{nil, 0, 0},
		{[]float64{3}, 3, 3},
		{[]float64{4, 1, 3}, 3, 4},
		{[]float64{4, 1, 3, 2}, 2, 4}, // the lower of the two middle values
	} {
		in := slices.Clone(tc.xs)
		if p50, peak := quantiles(tc.xs); p50 != tc.p50 || peak != tc.peak {
			t.Errorf("quantiles(%v) = %v, %v; want %v, %v", tc.xs, p50, peak, tc.p50, tc.peak)
		}
		if !slices.Equal(tc.xs, in) {
			t.Errorf("quantiles sorted its argument: %v", tc.xs)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("short", 5); got != "short" {
		t.Errorf("truncate at the length = %q", got)
	}
	if got := truncate("longer", 4); got != "long…" {
		t.Errorf("truncate past the length = %q", got)
	}
}

// The confidence bands are the product's: HIGH from 90, MEDIUM from 60.
func TestBandCountsAndConfString(t *testing.T) {
	var fs []finding
	for _, c := range []any{100, 90, 89.99, 60, 59.99, 0, "n/a"} {
		fs = append(fs, finding{conf: confString(map[string]any{"confidence": json.Number(fmt.Sprint(c))})})
	}
	if high, medium, low := bandCounts(fs); high != 2 || medium != 2 || low != 3 {
		t.Errorf("bandCounts = %d, %d, %d; want 2, 2, 3 (%v)", high, medium, low, fs)
	}
	if got := confString(map[string]any{"confidence": json.Number("33.5")}); got != "33.50" {
		t.Errorf("confString(33.5) = %q", got)
	}
	if got := confString(map[string]any{"confidence": "n/a"}); got != "n/a" {
		t.Errorf("confString(n/a) = %q, want it unchanged", got)
	}
	if got := shortHash("abc"); got != "ba7816bf8f01cfea" { // the first 16 hex digits of SHA-256("abc")
		t.Errorf("shortHash = %q", got)
	}
	if got := typeCounts([]finding{{typ: "SSN"}, {typ: "EMAIL"}, {typ: "SSN"}}); got != "EMAIL=1 SSN=2" {
		t.Errorf("typeCounts = %q", got)
	}
}

// readParts searches every part of an OOXML container, and the bytes themselves otherwise.
func TestReadParts(t *testing.T) {
	dir := t.TempDir()
	docx := filepath.Join(dir, "a.docx")
	if err := os.WriteFile(docx, zipOf(t, map[string]string{"word/document.xml": "<w:t>Jane</w:t>", "docProps/core.xml": "<dc:creator>Ann</dc:creator>"}), 0o644); err != nil {
		t.Fatal(err)
	}
	parts, err := readParts(docx)
	if err != nil || len(parts) != 2 || string(parts[0]) != "<dc:creator>Ann</dc:creator>" || string(parts[1]) != "<w:t>Jane</w:t>" {
		t.Errorf("readParts(docx) = %q, %v", parts, err)
	}
	for name, body := range map[string]string{"broken.XLSX": "not a zip", "a.txt": "plain text"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if parts, err := readParts(path); err != nil || len(parts) != 1 || string(parts[0]) != body {
			t.Errorf("readParts(%s) = %q, %v; want the file's own bytes", name, parts, err)
		}
	}
	if _, err := readParts(filepath.Join(dir, "absent.pptx")); err == nil {
		t.Error("a missing copy was read")
	}
}

func TestFactsAndAllowlistLines(t *testing.T) {
	r, buf := newReport(t.TempDir(), allSurfaces())
	r.facts()
	if len(r.failures) != 1 || !strings.HasPrefix(r.failures[0], "no runtime facts recorded (") {
		t.Errorf("failures %q, want the missing facts", r.failures)
	}
	r.allowlist = []allowEntry{{pair: "cli-web", raw: `^a\.txt\t`, reason: "mechanism (#907)", used: 3}}
	r.printAllowlist()
	r.out.Flush()
	if !strings.Contains(buf.String(), "cli-web\t^a\\.txt\\t\tmechanism (#907)\t(used 3)\n") {
		t.Errorf("allowlist line missing:\n%s", buf.String())
	}
}

// runMainEnv makes this test binary run main with the JSON-encoded arguments it holds.
const runMainEnv = "SPREPORT_TEST_MAIN_ARGS"

// TestMainExitStatus pins the exit status the package documents: 0 when every comparison held, 1 on
// any failure, 2 when the input cannot be read. main exits the process, so each case runs this
// test binary again as a child that calls it.
func TestMainExitStatus(t *testing.T) {
	if args, ok := os.LookupEnv(runMainEnv); ok {
		var argv []string
		if err := json.Unmarshal([]byte(args), &argv); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		os.Args = append([]string{"spreport"}, argv...)
		flag.CommandLine = flag.NewFlagSet("spreport", flag.ExitOnError)
		main()
		os.Exit(0)
	}

	pass := t.TempDir()
	writeAgreeingSet(t, pass)
	fixture{t, pass}.file("raw/facts.tsv", "OK\tnon-root user\tuid=10001\n")
	fixture{t, pass}.file("sets.tsv", "golden\t"+filepath.Join(pass, "inputs", "golden")+"\t0\n")
	fail := t.TempDir()
	writeDisagreeingSet(t, fail)
	fixture{t, fail}.file("raw/facts.tsv", "OK\tnon-root user\tuid=10001\n")
	fixture{t, fail}.file("sets.tsv", "broken\t"+filepath.Join(fail, "inputs", "broken")+"\t0\n")
	badAllow := filepath.Join(t.TempDir(), "allow.tsv")
	if err := os.WriteFile(badAllow, []byte("cli-web\t^a\tno issue named\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		args       []string
		code       int
		stdout     string // the end of stdout
		stderrPart string
	}{
		{"pass", []string{"-work", pass}, 0, "PASS: every comparison held (1 warning(s))\n", ""},
		{"fail", []string{"-work", fail}, 1, "FAIL: broken: redaction simple__tmp: 1 surviving value(s), 1 file(s) with findings and neither a copy nor a disclosure\n", ""},
		{"no work directory", nil, 2, "", "spreport: -work is required"},
		{"no sets.tsv", []string{"-work", t.TempDir()}, 2, "", "sets.tsv"},
		{"allowlist without an issue", []string{"-work", pass, "-allowlist", badAllow}, 2, "", "the reason must name an issue"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argv, err := json.Marshal(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			c := exec.Command(os.Args[0], "-test.run=^TestMainExitStatus$")
			c.Env = append(os.Environ(), runMainEnv+"="+string(argv))
			if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
				// Under -cover the child writes its counters where this test binary writes its own.
				dir, err := filepath.Abs(f.Value.String())
				if err != nil {
					t.Fatal(err)
				}
				c.Env = append(c.Env, "GOCOVERDIR="+dir)
			}
			var stdout, stderr bytes.Buffer
			c.Stdout, c.Stderr = &stdout, &stderr
			err = c.Run()
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.code || !strings.HasSuffix(stdout.String(), tc.stdout) || !strings.Contains(stderr.String(), tc.stderrPart) {
				t.Errorf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tc.code, stdout.String(), stderr.String())
			}
		})
	}
}

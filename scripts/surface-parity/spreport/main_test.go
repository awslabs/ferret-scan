// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/formatters"
)

// The redaction check counts a value only as a token of its own. The decoy case is the one measured
// on the golden inputs: the reported member ID BEEF1234567 also sits inside 0xDEADBEEF12345678.
func TestContainsTokenIgnoresAValueInsideALongerRun(t *testing.T) {
	for _, tc := range []struct {
		hay, needle string
		want        bool
	}{
		{"cache blob 0xDEADBEEF12345678 evicted", "BEEF1234567", false},
		{"member id: BEEF1234567\n", "BEEF1234567", true},
		{"BEEF1234567", "BEEF1234567", true},
		{"id=BEEF1234567;", "BEEF1234567", true},
		{"xBEEF1234567 and BEEF1234567.", "BEEF1234567", true}, // the second occurrence stands alone
		{"mail me at a.b@example.com!", "a.b@example.com", true},
		{"SSN 449-87-4100 on file", "449-87-4100", true},
		{"SSN 1449-87-41000 on file", "449-87-4100", false},
		{"[SSN-REDACTED]", "449-87-4100", false},
	} {
		if got := containsToken([]byte(tc.hay), []byte(tc.needle), 1); got != tc.want {
			t.Errorf("containsToken(%q, %q) = %v, want %v", tc.hay, tc.needle, got, tc.want)
		}
	}
	// UTF-16LE, as the legacy Office formats store text.
	if !containsToken(utf16LE("id: E1122334455 end"), utf16LE("E1122334455"), 2) {
		t.Error("a UTF-16LE value standing alone was not found")
	}
	if containsToken(utf16LE("idE1122334455x"), utf16LE("E1122334455"), 2) {
		t.Error("a UTF-16LE value glued to letters on both sides was counted")
	}
}

func TestSurvivesSearchesEveryForm(t *testing.T) {
	v := `a<b&c>d@example.com`
	if !survives([][]byte{[]byte("<w:t>a&lt;b&amp;c&gt;d@example.com</w:t>")}, v) {
		t.Error("the XML-escaped form was not found")
	}
	if survives([][]byte{[]byte("<w:t>[EMAIL-REDACTED]</w:t>")}, v) {
		t.Error("a redacted part was reported as keeping the value")
	}
}

// Normalisation removes the set root and the clock, and nothing else.
func TestNormalizeCLIStripsRootsAndClocksOnly(t *testing.T) {
	raw := []byte(`{"stats":{"total_files":1,"duration_seconds":0.5},"results":[
		{"filename":"b.txt","line_number":2,"type":"SSN","text":"x","confidence":100,
		 "metadata":{"source_file":"/home/ferret/in/b.txt","reconstruction_timestamp":"1794061970"}},
		{"filename":"a.txt","line_number":1,"type":"EMAIL","text":"y","confidence":33.5}]}`)
	got, _, err := normalizeCLI(raw, "/home/ferret/in")
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, gone := range []string{"duration_seconds", "/home/ferret/in", "1794061970"} {
		if strings.Contains(s, gone) {
			t.Errorf("normalised output still holds %q:\n%s", gone, s)
		}
	}
	for _, kept := range []string{`"total_files": 1`, `"source_file": "b.txt"`, `"confidence": 33.5`, `"reconstruction_timestamp": "<TIMESTAMP>"`} {
		if !strings.Contains(s, kept) {
			t.Errorf("normalised output lost %q:\n%s", kept, s)
		}
	}
	if strings.Index(s, `"a.txt"`) > strings.Index(s, `"b.txt"`) {
		t.Errorf("results are not in file order:\n%s", s)
	}
}

func TestAllowlistRefusesAnEntryWithoutAnIssue(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "allow.tsv")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := loadAllowlist(write("cli-web\t^a\\.txt\tthe web differs\n")); err == nil {
		t.Error("an entry with no issue reference was accepted")
	}
	if _, err := loadAllowlist(write("cli-container-cli\t^a\tmechanism (#907)\n")); err == nil {
		t.Error("an entry for a pair that must be identical was accepted")
	}
	// The pattern spells the tab between fields as the regular-expression escape \t, because a literal
	// tab ends the field.
	got, err := loadAllowlist(write("# comment\n\ncli-web\t^content/x\\.txt\\tSSN\\t\tmechanism (#907)\n"))
	if err != nil || len(got) != 1 {
		t.Fatalf("a well-formed entry did not load: %v %+v", err, got)
	}
	if !got[0].pattern.MatchString("content/x.txt\tSSN\t3\t100.00") || got[0].pattern.MatchString("content/x.txt\tEMAIL\t3\t100.00") {
		t.Errorf("pattern %q does not select the SSN difference alone", got[0].raw)
	}
}

// The CLI names a finding inside an embedded attachment "<container basename> -> <member>"; /scan
// names it by the upload. Measured on a real .pptx: 58 findings in 14 embedded images.
func TestContainerResolverAttributesMembersToTheirContainer(t *testing.T) {
	resolve := containerResolver([][2]string{
		{"00001", "pptx/deck.pptx"},
		{"00002", "docx/a.docx"},
		{"00003", "other/a.docx"},
		{"00004", "txt/arrow -> in name.txt"},
	})
	for _, tc := range []struct {
		in, want string
		moved    bool
	}{
		{"deck.pptx -> image3.png", "pptx/deck.pptx", true},
		{"pptx/deck.pptx -> image3.png", "pptx/deck.pptx", true},
		{"a.docx -> embedded.doc", "a.docx -> embedded.doc", false}, // two inputs are called a.docx
		{"pptx/deck.pptx", "pptx/deck.pptx", false},
		{"txt/arrow -> in name.txt", "txt/arrow -> in name.txt", false}, // a real file name
	} {
		got, moved := resolve(tc.in)
		if got != tc.want || moved != tc.moved {
			t.Errorf("resolve(%q) = %q, %v; want %q, %v", tc.in, got, moved, tc.want, tc.moved)
		}
	}
}

func TestMultisetDiffCountsDuplicates(t *testing.T) {
	f := finding{rel: "a", typ: "SSN", line: "1", conf: "100.00", sha: "x"}
	g := finding{rel: "a", typ: "SSN", line: "2", conf: "100.00", sha: "y"}
	onlyA, onlyB := multisetDiff([]finding{f, f, g}, []finding{f, g, g})
	if len(onlyA) != 1 || onlyA[0] != f || len(onlyB) != 1 || onlyB[0] != g {
		t.Errorf("onlyA=%v onlyB=%v, want one f and one g", onlyA, onlyB)
	}
}

// #984: the product caps the "unredacted" list at 50 entries and keeps the full count in
// stats.files_not_redacted. 60 refused files with 50 listed are all disclosed when the total says 60;
// the same run with a total of 55 leaves 5 files nobody counted, and that still fails.
func TestRedactionCountsRefusedFilesPastTheListCap(t *testing.T) {
	if unredactedCap != formatters.MaxUnredactedEntries {
		t.Fatalf("unredactedCap = %d, the product caps at %d", unredactedCap, formatters.MaxUnredactedEntries)
	}
	for _, tc := range []struct {
		name          string
		listed, total int
		omitTotal     bool
		wantFail      bool
		wantLine      string
	}{
		{"total closes", 50, 60, false, false, "10 refused file(s) beyond the 50-entry unredacted list; the total matches stats.files_not_redacted=60"},
		{"total short", 50, 55, false, true, "the arithmetic does not close: stats.files_not_redacted=55"},
		{"total over", 50, 61, false, true, "the arithmetic does not close: stats.files_not_redacted=61"},
		{"list below the cap", 49, 60, false, true, "the arithmetic does not close: the unredacted list holds 49 entries, not the 50-entry cap"},
		{"no total", 50, 0, true, true, "missing+undisclosed=10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			runDir := filepath.Join(base, "redact", "simple__tmp")
			if err := os.MkdirAll(filepath.Join(runDir, "extracted"), 0o755); err != nil {
				t.Fatal(err)
			}
			values := map[string][]string{}
			var list []string
			for i := 1; i <= 60; i++ {
				rel := fmt.Sprintf("pdf/f%02d.pdf", i)
				values[rel] = []string{"jane.doe@example.com"}
				if i <= tc.listed {
					list = append(list, fmt.Sprintf(`{"path":"%s/%s","cause":"no redactor for this file type","reported_values":1}`, containerRoot, rel))
				}
			}
			stats := fmt.Sprintf(`"files_not_redacted":%d`, tc.total)
			if tc.omitTotal {
				stats = `"total_files":60`
			}
			doc := fmt.Sprintf(`{"stats":{%s},"results":[],"unredacted":[%s]}`, stats, strings.Join(list, ","))
			if err := os.WriteFile(filepath.Join(runDir, "run.json"), []byte(doc), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(runDir, "run.meta"), []byte("exit=0\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			r := &report{out: bufio.NewWriter(&buf)}
			r.redaction(set{name: "corpus", hostRoot: base}, base, values)
			r.out.Flush()
			out := buf.String()
			if got := len(r.failures) > 0; got != tc.wantFail {
				t.Errorf("failed = %v, want %v; failures %q\n%s", got, tc.wantFail, r.failures, out)
			}
			if !strings.Contains(out, tc.wantLine) {
				t.Errorf("report lacks %q:\n%s", tc.wantLine, out)
			}
			undisclosed := strings.Count(out, "no redacted copy and not disclosed")
			if want := 60 - tc.listed; tc.wantFail && undisclosed != want || !tc.wantFail && undisclosed != 0 {
				t.Errorf("%d file(s) named as undisclosed:\n%s", undisclosed, out)
			}
		})
	}
}

// A JSON export is held to the number of findings its /scan responses held: an empty or short 200
// body, and the 400 an old results-posting client got after #988, must fail rather than pass.
// Two servers that scan the same file agree on everything in a /scan response except scan_id, the
// random handle each returns for /export. With it left in, `web == container-web` failed on every
// file (113 of 113 on the golden inputs) while the findings were identical.
func TestNormalizeWebDropsTheScanIDAndNothingElse(t *testing.T) {
	body := func(id string) string {
		return `{"scan_id":"` + id + `","success":true,"results":[
			{"filename":"a.txt","line_number":1,"type":"EMAIL","confidence":33.5,
			 "metadata":{"reconstruction_timestamp":"1794061970"}}]}`
	}
	norm := func(id string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "00000.json"), []byte(body(id)), 0o644); err != nil {
			t.Fatal(err)
		}
		got, _ := normalizeWeb(dir, [][2]string{{"00000", "a.txt"}})
		return string(got)
	}
	a, b := norm("71d43fd3687971cedb676e4f13795d28"), norm("c57ef314513dbf200920558d48dcf32f")
	if a != b {
		t.Errorf("two scans that differ only in scan_id normalise differently:\n%s\n%s", a, b)
	}
	if strings.Contains(a, "scan_id") || strings.Contains(a, "71d43fd3") {
		t.Errorf("normalised /scan still holds the scan id:\n%s", a)
	}
	for _, kept := range []string{`"success": true`, `"type": "EMAIL"`, `"confidence": 33.5`, `"reconstruction_timestamp": "<TIMESTAMP>"`} {
		if !strings.Contains(a, kept) {
			t.Errorf("normalised /scan lost %q:\n%s", kept, a)
		}
	}
	// A real difference still shows: the normaliser must not hide a finding that changed.
	dir := t.TempDir()
	changed := strings.Replace(body("71d43fd3687971cedb676e4f13795d28"), `"confidence":33.5`, `"confidence":90`, 1)
	if err := os.WriteFile(filepath.Join(dir, "00000.json"), []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := normalizeWeb(dir, [][2]string{{"00000", "a.txt"}}); string(got) == a {
		t.Error("a changed confidence normalised to the same document")
	}
}

// json and yaml /export bodies carry stats.duration_seconds since #1055. It is that server's own
// timing, so it failed `web == container-web` for both formats on every export (8 of 28 bodies on
// the golden inputs) while every other byte matched.
func TestNormalizeExportDropsTheScanDurationAndNothingElse(t *testing.T) {
	for _, tc := range []struct {
		format, a, b, kept string
	}{
		{"json", `{"results":[{"type":"SSN"}],"stats":{"total_findings":1,"duration_seconds":0.9625045910000002}}`,
			`{"results":[{"type":"SSN"}],"stats":{"total_findings":1,"duration_seconds":0.959317123}}`, `"total_findings": 1`},
		{"yaml", "stats:\n    total_findings: 1\n    duration_seconds: 0.9625045910000002\nresults:\n    - type: SSN\n",
			"stats:\n    total_findings: 1\n    duration_seconds: 0.959317123\nresults:\n    - type: SSN\n", "total_findings: 1"},
		{"yaml", "stats:\n    duration_seconds: 1.5e-05\n", "stats:\n    duration_seconds: 2\n", "stats:"},
	} {
		na, nb := string(normalizeExport(tc.format, []byte(tc.a))), string(normalizeExport(tc.format, []byte(tc.b)))
		if na != nb {
			t.Errorf("%s: bodies that differ only in the duration normalise differently:\n%s\n%s", tc.format, na, nb)
		}
		if strings.Contains(na, "0.9625") || strings.Contains(na, "1.5e-05") {
			t.Errorf("%s: normalised body still holds the duration:\n%s", tc.format, na)
		}
		if !strings.Contains(na, tc.kept) {
			t.Errorf("%s: normalised body lost %q:\n%s", tc.format, tc.kept, na)
		}
	}
	// A real difference still shows, in both formats.
	if bytes.Equal(normalizeExport("json", []byte(`{"stats":{"total_findings":1,"duration_seconds":1}}`)),
		normalizeExport("json", []byte(`{"stats":{"total_findings":2,"duration_seconds":1}}`))) {
		t.Error("json: a changed finding count normalised to the same body")
	}
	if bytes.Equal(normalizeExport("yaml", []byte("stats:\n    total_findings: 1\n    duration_seconds: 1\n")),
		normalizeExport("yaml", []byte("stats:\n    total_findings: 2\n    duration_seconds: 1\n"))) {
		t.Error("yaml: a changed finding count normalised to the same body")
	}
	// A finding whose text merely names the key is not a duration line and is left alone.
	const inText = "results:\n    - text: 'duration_seconds: 12 is in the log'\n"
	if got := string(normalizeExport("yaml", []byte(inText))); got != inText {
		t.Errorf("yaml: a value that only mentions the key was rewritten:\n%s", got)
	}
}

func TestExportCountHoldsTheJSONBodyToTheScans(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "0000.expect"), []byte("3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, format, body string
		wantFail           bool
	}{
		{"all three", "json", `{"results":[1,2,3],"stats":{"total_findings":3}}`, false},
		{"no stats block (#904)", "json", `{"results":[1,2,3]}`, true},
		{"stats disagree with the results (#904)", "json", `{"results":[1,2,3],"stats":{"total_findings":2}}`, true},
		{"short", "json", `{"results":[1,2]}`, true},
		{"refusal body", "json", `{"error":"scan_ids is required"}`, true},
		{"other formats are not counted", "csv", `a,b`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &report{out: bufio.NewWriter(&bytes.Buffer{})}
			r.exportCount(set{name: "t"}, dir, "0000.false."+tc.format, tc.format, []byte(tc.body), "web")
			if got := len(r.failures) > 0; got != tc.wantFail {
				t.Fatalf("failures=%v, want fail=%v", r.failures, tc.wantFail)
			}
		})
	}
}

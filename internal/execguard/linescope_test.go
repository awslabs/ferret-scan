// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package execguard

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/tabular"
)

// lineProbe is a validator for the line-scope tests. It reports every ASCII "ID-ddd-ddd" on a line, and
// records every content it is handed so a test can count the lines the second pass gave it.
//
// labelAbove reports a value only when the line above holds "member id:", the shape of a label written on
// its own line. onlyBeforeEmpty reports a value only when the line below is empty or absent, a decision
// that reads a neighbour, so on a line whose neighbour the scoped copy does not hold it reports what the
// whole document does not.
type lineProbe struct {
	labelAbove      bool
	onlyBeforeEmpty bool

	mu     sync.Mutex
	handed []string
}

var probeValue = regexp.MustCompile(`ID-\d{3}-\d{3}`)

func (p *lineProbe) Validate(string) ([]detector.Match, error)             { return nil, nil }
func (p *lineProbe) CalculateConfidence(string) (float64, map[string]bool) { return 0, nil }
func (p *lineProbe) AnalyzeContext(string, detector.ContextInfo) float64   { return 0 }
func (p *lineProbe) ValidateContent(content, path string) ([]detector.Match, error) {
	p.mu.Lock()
	p.handed = append(p.handed, content)
	p.mu.Unlock()
	lines := strings.Split(content, "\n")
	var out []detector.Match
	for i, line := range lines {
		if p.labelAbove && (i == 0 || !strings.Contains(lines[i-1], "member id:")) {
			continue
		}
		if p.onlyBeforeEmpty && i+1 < len(lines) && lines[i+1] != "" {
			continue
		}
		for _, loc := range probeValue.FindAllStringIndex(line, -1) {
			out = append(out, detector.Match{Type: "PROBE", Text: line[loc[0]:loc[1]], LineNumber: i + 1,
				Confidence: 90, Filename: path, Context: detector.ContextInfo{FullLine: line}})
		}
	}
	return out, nil
}

// nonEmptyLines counts the lines of s holding anything.
func nonEmptyLines(s string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if l != "" {
			n++
		}
	}
	return n
}

// prose returns n distinct ASCII lines.
func prose(n int) []string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %d of the quarterly report covers the usual topics", i+1)
	}
	return lines
}

// The structural guard of #1114 item 4: one en dash on one line of a 10,000-line document hands the
// validator, in the second pass, that line and one line either side instead of the whole document.
// Before this change the second call held all 10,000 lines.
func TestLineScopedPassHandsTheValidatorOnlyTheChangedLines(t *testing.T) {
	lines := prose(10000)
	lines[5000] = "See ID\u2013123\u2013456 in the appendix"
	content := strings.Join(lines, "\n") + "\n"

	for _, tc := range []struct {
		name  string
		reach *LineReach
		want  int
	}{
		{"line-scoped", &LineReach{}, 3},
		{"whole document", nil, 10000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &lineProbe{}
			got, err := ValidateDocument(context.Background(), "PROBE", p, NewDocument(content), "doc.txt", tc.reach)
			if err != nil {
				t.Fatalf("ValidateDocument: %v", err)
			}
			if len(p.handed) != 2 {
				t.Fatalf("validator was called %d times, want 2 (first pass, second pass)", len(p.handed))
			}
			if n := nonEmptyLines(p.handed[0]); n != 10000 {
				t.Errorf("first pass was handed %d lines, want the whole document's 10000", n)
			}
			if n := nonEmptyLines(p.handed[1]); n != tc.want {
				t.Errorf("second pass was handed %d non-empty lines, want %d", n, tc.want)
			}
			if n := strings.Count(strings.TrimSuffix(p.handed[1], "\n"), "\n") + 1; n != tc.want {
				t.Errorf("second pass was handed %d lines in all, want %d", n, tc.want)
			}
			// The finding is on line 2 of the scoped copy; it must be reported on its document line.
			if len(got) != 1 || got[0].LineNumber != 5001 || got[0].Text != "ID\u2013123\u2013456" {
				t.Fatalf("got %+v, want one finding on line 5001 carrying the original bytes", got)
			}
		})
	}
}

// A label on its own line above the value: the normalization changes the label line (a NO-BREAK SPACE in
// "member id:"), and the value on the next line is reported because the scope takes one line each side.
func TestLineScopedPassReadsTheLabelOnTheLineAbove(t *testing.T) {
	lines := prose(400)
	lines[200] = "member\u00a0id:"
	lines[201] = "ID-123-456"
	lines[300] = "pages 10\u201312" // the document trigger: an en dash between digits
	content := strings.Join(lines, "\n")

	for _, reach := range []*LineReach{nil, {Before: 1}} {
		got, err := ValidateDocument(context.Background(), "PROBE", &lineProbe{labelAbove: true}, NewDocument(content), "doc.txt", reach)
		if err != nil {
			t.Fatalf("ValidateDocument: %v", err)
		}
		if len(got) != 1 || got[0].LineNumber != 202 || got[0].Text != "ID-123-456" {
			t.Errorf("reach %v: got %+v, want the value on line 202", reach, got)
		}
	}
}

// A match on a line at the edge of the scope read a neighbour the scoped copy does not hold, so it is not
// a finding of the whole-document pass and must not be reported: only covered lines count.
func TestLineScopedPassDropsMatchesOnUncoveredLines(t *testing.T) {
	lines := prose(300)
	lines[100] = "pages 10\u201312"
	lines[101] = "ID-333-444" // line 102: its next line, 103, is not empty in the document
	content := strings.Join(lines, "\n") + "\n"

	whole, err := ValidateDocument(context.Background(), "PROBE", &lineProbe{onlyBeforeEmpty: true}, NewDocument(content), "doc.txt", nil)
	if err != nil {
		t.Fatalf("whole: %v", err)
	}
	scoped, err := ValidateDocument(context.Background(), "PROBE", &lineProbe{onlyBeforeEmpty: true}, NewDocument(content), "doc.txt", &LineReach{After: 1})
	if err != nil {
		t.Fatalf("scoped: %v", err)
	}
	if len(whole) != 0 {
		t.Fatalf("whole-document pass reported %+v; the fixture expects nothing", whole)
	}
	if len(scoped) != 0 {
		t.Errorf("line-scoped pass reported %+v: line 102 read a neighbour the copy does not hold, so it is not covered", scoped)
	}
}

// When the normalization changes what the document reads as a table, a finding on any data row may be
// new, so the pass re-runs the whole normalized document.
func TestTableChangeRerunsTheWholeDocument(t *testing.T) {
	rows := []string{"pass\u200bport_number,name,country"} // a ZERO WIDTH SPACE inside the header cell
	for i := 0; i < 50; i++ {
		rows = append(rows, fmt.Sprintf("98765%04d,Jane Roe,US", i))
	}
	rows = append(rows, "pages 10\u201312")
	d := NewDocument(strings.Join(rows, "\n"))
	in, ok := d.secondPassInput(&LineReach{})
	if !ok {
		t.Fatal("secondPassInput: nothing changed")
	}
	if in.covered != nil || in.text != d.normalized {
		t.Errorf("a changed table header must hand over the whole normalized document")
	}
}

// The scoped copy keeps the header and the rows tabular.Analyze samples, so it reads as the same table as
// the whole normalized document, whichever row changed.
func TestScopedCopyReadsAsTheSameTable(t *testing.T) {
	header := "name,email,passport_number,phone"
	for _, changedRow := range []int{1, 5, 20, 21, 45} {
		rows := []string{"# exported 2026", "", header}
		for i := 0; i < 60; i++ {
			rows = append(rows, fmt.Sprintf("Jane Roe,jane%d@corp.example,98765%04d,206-555-01%02d", i, i, i%100))
		}
		rows[2+changedRow] = strings.ReplaceAll(rows[2+changedRow], "-", "\u2013")
		d := NewDocument(strings.Join(rows, "\n"))
		in, ok := d.secondPassInput(&LineReach{})
		if !ok {
			t.Fatalf("row %d: nothing changed", changedRow)
		}
		if in.covered == nil {
			t.Fatalf("row %d: fell back to the whole document", changedRow)
		}
		whole := tabular.Analyze(d.normalized)
		if !whole.IsTable() {
			t.Fatalf("row %d: fixture is not a table", changedRow)
		}
		if !sameTableAt(tabular.Analyze(in.text), whole, in.docLine) {
			t.Errorf("row %d: the scoped copy reads as a different table", changedRow)
		}
		if n := nonEmptyLines(in.text); n > 3+1+20+1 {
			t.Errorf("row %d: scoped copy holds %d lines, want at most the changed row, its neighbours, the header and 20 rows", changedRow, n)
		}
	}
}

// The scoped copy is checked against the whole document's table rather than trusted: if the lines kept
// for tabular.Analyze ever fell short of what it reads (here, simulated by dropping them), the copy reads
// as another table and the pass falls back to the whole document.
func TestScopedCopyFallsBackWhenItReadsAsAnotherTable(t *testing.T) {
	rows := []string{"name,email,passport_number,phone"}
	for i := 0; i < 60; i++ {
		rows = append(rows, fmt.Sprintf("Jane Roe,jane%d@corp.example,98765%04d,206-555-01%02d", i, i, i%100))
	}
	rows[45] = strings.ReplaceAll(rows[45], "-", "\u2013")
	d := NewDocument(strings.Join(rows, "\n"))
	d.prepare()
	if !d.normTable.IsTable() {
		t.Fatal("fixture is not a table")
	}
	if c := d.buildScoped(LineReach{}); c == nil {
		t.Fatal("with the table's lines kept, the scoped copy must be used")
	}
	d.tableLines = nil
	if c := d.buildScoped(LineReach{}); c != nil {
		t.Error("a scoped copy without the header reads as no table, so it must fall back to the whole document")
	}
}

// A document that is not a table keeps no header lines, so its copy must not read as a table either:
// here the changed line and its neighbours are CSV rows in the middle of prose, and their copy would
// start with a header line. The pass falls back to the whole document instead of handing the
// validators a column header the document does not have.
func TestScopedCopyThatWouldReadAsATableFallsBack(t *testing.T) {
	lines := prose(300)
	lines[200] = "name,email,phone,country"
	lines[201] = "Jane Roe,jane@corp.example,206\u2013555\u20130100,US"
	lines[202] = "John Roe,john@corp.example,206-555-0101,US"
	d := NewDocument(strings.Join(lines, "\n"))
	in, ok := d.secondPassInput(&LineReach{})
	if !ok {
		t.Fatal("secondPassInput: nothing changed")
	}
	if d.normTable.IsTable() {
		t.Fatal("fixture: the document must not read as a table")
	}
	if in.covered != nil {
		t.Errorf("the copy starts with a header-like line and reads as a table; it must fall back to the whole document")
	}
}

// The table analysis the line scope runs happens on the fan-out goroutine, outside SafeRun, so a panic in
// it must be contained: the pass falls back to the whole normalized document, which the validator then
// meets inside SafeRun exactly as before the line scope existed.
func TestTableAnalysisPanicFallsBackToTheWholeDocument(t *testing.T) {
	saved := tableAnalyzer
	tableAnalyzer = func(string) *tabular.Table { panic("table analysis bug") }
	t.Cleanup(func() { tableAnalyzer = saved })

	lines := prose(200)
	lines[100] = "See ID\u2013123\u2013456 in the appendix"
	p := &lineProbe{}
	got, err := ValidateDocument(context.Background(), "PROBE", p, NewDocument(strings.Join(lines, "\n")), "doc.txt", &LineReach{})
	if err != nil {
		t.Fatalf("ValidateDocument: %v", err)
	}
	if len(p.handed) != 2 || nonEmptyLines(p.handed[1]) != 200 {
		t.Fatalf("second pass was handed %d calls; want the whole 200-line document on the second", len(p.handed))
	}
	if len(got) != 1 || got[0].LineNumber != 101 {
		t.Errorf("got %+v, want the finding on line 101", got)
	}
}

// A document with nothing the normalization changes is validated once, as before.
func TestASCIIDocumentIsValidatedOnce(t *testing.T) {
	p := &lineProbe{}
	if _, err := ValidateDocument(context.Background(), "PROBE", p, NewDocument("ID-123-456 pages 10-12\n"), "doc.txt", &LineReach{}); err != nil {
		t.Fatalf("ValidateDocument: %v", err)
	}
	if len(p.handed) != 1 {
		t.Errorf("validator was called %d times on ASCII content, want 1", len(p.handed))
	}
}

// One Document is shared by the whole fan-out, which dispatches its validators in parallel; run under
// -race in CI.
func TestDocumentIsSafeForConcurrentUse(t *testing.T) {
	lines := prose(2000)
	for i := 10; i < 2000; i += 97 {
		lines[i] = fmt.Sprintf("See ID\u2013%03d\u2013456", i%1000)
	}
	d := NewDocument(strings.Join(lines, "\n"))
	reaches := []*LineReach{nil, {}, {Before: 1}, {Before: 2, After: 2}, {Before: 3, After: 3}}
	var wg sync.WaitGroup
	results := make([]int, 4*len(reaches))
	for k := range results {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			got, err := ValidateDocument(context.Background(), "PROBE", &lineProbe{}, d, "doc.txt", reaches[k%len(reaches)])
			if err != nil {
				t.Errorf("ValidateDocument: %v", err)
			}
			results[k] = len(got)
		}(k)
	}
	wg.Wait()
	for k, n := range results {
		if n != results[0] {
			t.Errorf("dispatch %d found %d, dispatch 0 found %d", k, n, results[0])
		}
	}
	if results[0] == 0 {
		t.Error("the fixture found nothing")
	}
}

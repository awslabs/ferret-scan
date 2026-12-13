// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"archive/zip"
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// The limit on the text of one workbook has to hold inside a worksheet, not only between worksheets,
// and a workbook cut at the limit has to say so. These tests build their workbooks as byte slices and
// lower the limit, so none of them allocates more than a few megabytes.

// setSpreadsheetTextLimit lowers the limit for one test. The tests of this package do not run in
// parallel, so the variable is restored before any other test reads it.
func setSpreadsheetTextLimit(t *testing.T, n int) {
	t.Helper()
	old := spreadsheetTextLimit
	spreadsheetTextLimit = n
	t.Cleanup(func() { spreadsheetTextLimit = old })
}

// limitSheet is one worksheet of a test workbook: the shared-string index each cell shows.
type limitSheet struct {
	cells []int
	form  string // a form control's default value, in the first row; empty for none
}

// repeatCells returns a sheet of n cells that all show shared string idx.
func repeatCells(idx, n int) limitSheet {
	s := limitSheet{cells: make([]int, n)}
	for i := range s.cells {
		s.cells[i] = idx
	}
	return s
}

// buildLimitWorkbook returns the members of an .xlsx holding the given shared strings and sheets.
// Every cell is on a row of its own.
func buildLimitWorkbook(t *testing.T, shared []string, sheets ...limitSheet) []*zip.File {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	put := func(name, body string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	var sst strings.Builder
	sst.WriteString(`<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
	for _, s := range shared {
		sst.WriteString("<si><t>" + s + "</t></si>")
	}
	sst.WriteString("</sst>")
	put("xl/sharedStrings.xml", sst.String())
	for i, sh := range sheets {
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
		for r, idx := range sh.cells {
			form := ""
			if r == 0 && sh.form != "" {
				form = `<formControlPr defaultValue="` + sh.form + `"/>`
			}
			fmt.Fprintf(&b, `<row r="%d"><c r="A%d" t="s"><v>%d</v></c>%s</row>`, r+1, r+1, idx, form)
		}
		b.WriteString("</sheetData></worksheet>")
		put(fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1), b.String())
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("zip open: %v", err)
	}
	return zr.File
}

func readLimitWorkbook(t *testing.T, files []*zip.File) *TextContent {
	t.Helper()
	c, err := ExtractTextFromFiles(files, "book.xlsx")
	if err != nil {
		t.Fatalf("ExtractTextFromFiles: %v", err)
	}
	return c
}

// TestSpreadsheetTextLimit_UnderTheLimitIsUnchanged pins the text of a workbook that is under the
// limit: every kind of cell, an empty row, a form control and two sheets. The expected text is what
// the reader produced before the limit moved inside the worksheet.
func TestSpreadsheetTextLimit_UnderTheLimitIsUnchanged(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	put := func(name, body string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	put("xl/sharedStrings.xml", `<sst><si><t>first &amp; second</t></si><si><t>third</t></si></sst>`)
	put("xl/worksheets/sheet1.xml", `<worksheet><sheetData>`+
		`<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>42</v></c><c r="C1" t="inlineStr"><is><t>inline</t></is></c></row>`+
		`<row r="2"><c r="A2"/></row>`+
		`<row r="3"><c r="A3" t="s"><v>1</v></c><formControlPr defaultValue="ctl"/></row>`+
		`</sheetData></worksheet>`)
	put("xl/worksheets/sheet2.xml", `<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row></sheetData></worksheet>`)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	c := readLimitWorkbook(t, zr.File)
	want := "--- sheet1 ---\nfirst & second\t42\tinline\t\nthird\t[FORM:ctl]\t\n\n\n" +
		"--- sheet2 ---\nthird\t\n\n\n"
	if c.Text != want {
		t.Errorf("text = %q, want %q", c.Text, want)
	}
	if c.ExtractionWarning != "" || c.ExtractionCause != coverage.CauseUnset {
		t.Errorf("a workbook under the limit carries a notice: %q (%v)", c.ExtractionWarning, c.ExtractionCause)
	}
}

// TestSpreadsheetTextLimit_StopsInsideOneSheet: one shared string shown by many cells passes the
// limit inside a single worksheet. The text stops at the limit, is the start of the text that has no
// limit, and the workbook is reported as cut.
func TestSpreadsheetTextLimit_StopsInsideOneSheet(t *testing.T) {
	shared := []string{strings.Repeat("harbour ledger note ", 50)} // 1,000 characters
	files := buildLimitWorkbook(t, shared, repeatCells(0, 400))    // 400,000 characters of text
	full := readLimitWorkbook(t, files)
	if full.ExtractionWarning != "" {
		t.Fatalf("the unlimited read carries a notice: %q", full.ExtractionWarning)
	}

	const limit = 50_000
	setSpreadsheetTextLimit(t, limit)
	got := readLimitWorkbook(t, files)
	if len(got.Text) != limit {
		t.Errorf("text is %d bytes, want exactly the limit %d", len(got.Text), limit)
	}
	if !strings.HasPrefix(full.Text, got.Text) {
		t.Errorf("the cut text is not the start of the text that has no limit")
	}
	if got.ExtractionWarning == "" || got.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("cut workbook: warning %q, cause %v; want a notice and CauseCutShort", got.ExtractionWarning, got.ExtractionCause)
	}
	if got.CharCount != limit {
		t.Errorf("CharCount = %d, want %d", got.CharCount, limit)
	}
}

// TestSpreadsheetTextLimit_AllocatesOnlyUpToTheLimit judges by allocated memory, not by time. The
// sheet shows 40 MB of text; with the limit at 1 MB the read allocates 8 MB (11 MB under -race), and
// a read that builds the whole sheet first allocates 379 MB (439 MB under -race). 48 MB sits 4.3x
// above the first and 7.9x below the second, with the detector and without it.
func TestSpreadsheetTextLimit_AllocatesOnlyUpToTheLimit(t *testing.T) {
	shared := []string{strings.Repeat("harbour ledger note ", 2000)} // 40,000 characters
	files := buildLimitWorkbook(t, shared, repeatCells(0, 1000))     // 40 MB of text
	setSpreadsheetTextLimit(t, 1<<20)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := readLimitWorkbook(t, files)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc

	if len(got.Text) != 1<<20 {
		t.Fatalf("text is %d bytes, want %d", len(got.Text), 1<<20)
	}
	const ceiling = 48 << 20
	t.Logf("allocated %d bytes for 40 MB of text with a 1 MB limit%s", allocated, raceAllocNote())
	if allocated > ceiling {
		t.Errorf("allocated %d bytes, want at most %d: text beyond the limit was built", allocated, ceiling)
	}
}

// TestSpreadsheetTextLimit_Boundary: a workbook whose text is exactly the limit is read in full and
// carries no notice; one byte over, the last byte is left out and the notice is set. Text with
// multi-byte characters is cut between characters.
func TestSpreadsheetTextLimit_Boundary(t *testing.T) {
	files := buildLimitWorkbook(t, []string{strings.Repeat("abcdefghij", 10)}, repeatCells(0, 7))
	total := len(readLimitWorkbook(t, files).Text)
	full := readLimitWorkbook(t, files).Text

	for _, tc := range []struct {
		name    string
		limit   int
		wantLen int
		wantCut bool
	}{
		{"one byte of room to spare", total + 1, total, false},
		{"exactly the limit", total, total, false},
		{"one byte over", total - 1, total - 1, true},
		{"a sheet label cut", 7, 7, true},
		{"nothing fits", 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setSpreadsheetTextLimit(t, tc.limit)
			got := readLimitWorkbook(t, files)
			if len(got.Text) != tc.wantLen || !strings.HasPrefix(full, got.Text) {
				t.Errorf("text is %d bytes (prefix of the full text: %v), want %d", len(got.Text), strings.HasPrefix(full, got.Text), tc.wantLen)
			}
			if (got.ExtractionWarning != "") != tc.wantCut {
				t.Errorf("notice = %q, want a notice: %v", got.ExtractionWarning, tc.wantCut)
			}
		})
	}
}

// TestSpreadsheetTextLimit_CutAtTheEndOfARowOrAFormValue: the limit falls on the line break that ends
// a row, and inside a form control's value. Both are cuts and both are reported.
func TestSpreadsheetTextLimit_CutAtTheEndOfARowOrAFormValue(t *testing.T) {
	label := len("--- sheet1 ---\n")
	rows := buildLimitWorkbook(t, []string{"abcdefghij"}, repeatCells(0, 3))
	setSpreadsheetTextLimit(t, label+len("abcdefghij\t")) // the first row, without its line break
	got := readLimitWorkbook(t, rows)
	if len(got.Text) != label+len("abcdefghij\t") || got.ExtractionWarning == "" {
		t.Errorf("row end: %d bytes, notice %q", len(got.Text), got.ExtractionWarning)
	}

	forms := limitSheet{cells: []int{0}, form: "control-value"}
	files := buildLimitWorkbook(t, []string{"abcdefghij"}, forms)
	setSpreadsheetTextLimit(t, label+len("abcdefghij\t")+len("[FORM:control"))
	got = readLimitWorkbook(t, files)
	if len(got.Text) != label+len("abcdefghij\t")+len("[FORM:control") || got.ExtractionWarning == "" {
		t.Errorf("form value: %d bytes, notice %q", len(got.Text), got.ExtractionWarning)
	}
	setSpreadsheetTextLimit(t, 1<<20)
	if got = readLimitWorkbook(t, files); !strings.Contains(got.Text, "[FORM:control-value]\t") || got.ExtractionWarning != "" {
		t.Errorf("form value under the limit: %q, notice %q", got.Text, got.ExtractionWarning)
	}
}

func TestSpreadsheetTextLimit_NeverSplitsACharacter(t *testing.T) {
	files := buildLimitWorkbook(t, []string{strings.Repeat("é", 100)}, repeatCells(0, 20)) // two bytes each
	for limit := 30; limit < 50; limit++ {
		setSpreadsheetTextLimit(t, limit)
		got := readLimitWorkbook(t, files)
		if !utf8.ValidString(got.Text) || len(got.Text) > limit {
			t.Errorf("limit %d: %d bytes, valid UTF-8: %v", limit, len(got.Text), utf8.ValidString(got.Text))
		}
		if got.ExtractionWarning == "" {
			t.Errorf("limit %d: no notice", limit)
		}
	}
}

// TestSpreadsheetTextLimit_SeveralSheetsTogether: each worksheet is under the limit, together they
// pass it. The sheets that fit are read in full, the one that crosses the limit is cut, the ones
// after it are not read, and the notice is set.
func TestSpreadsheetTextLimit_SeveralSheetsTogether(t *testing.T) {
	shared := []string{strings.Repeat("x", 999)}
	files := buildLimitWorkbook(t, shared,
		repeatCells(0, 30), repeatCells(0, 30), repeatCells(0, 30), repeatCells(0, 30), repeatCells(0, 30))
	full := readLimitWorkbook(t, files)

	setSpreadsheetTextLimit(t, 75_000) // two sheets and a half
	got := readLimitWorkbook(t, files)
	if len(got.Text) != 75_000 || !strings.HasPrefix(full.Text, got.Text) {
		t.Errorf("text is %d bytes, want 75000 and the start of the full text", len(got.Text))
	}
	if !strings.Contains(got.Text, "--- sheet3 ---") || strings.Contains(got.Text, "--- sheet4 ---") {
		t.Errorf("sheets read: want the third cut and the fourth absent")
	}
	if got.ExtractionWarning == "" || got.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("warning %q, cause %v", got.ExtractionWarning, got.ExtractionCause)
	}

	// A limit that ends exactly at a sheet's end leaves the next sheet unread, and says so.
	oneSheet := len("--- sheet1 ---\n") + 30*(999+len("\t\n")) + len("\n\n")
	setSpreadsheetTextLimit(t, 2*oneSheet)
	got = readLimitWorkbook(t, files)
	if len(got.Text) != 2*oneSheet || strings.Contains(got.Text, "sheet3") || got.ExtractionWarning == "" {
		t.Errorf("limit at the end of sheet 2: %d bytes, notice %q", len(got.Text), got.ExtractionWarning)
	}
}

func TestWriteWithin(t *testing.T) {
	for _, tc := range []struct {
		name     string
		have     string
		add      string
		limit    int
		want     string
		complete bool
	}{
		{"fits", "ab", "cd", 4, "abcd", true},
		{"cut", "ab", "cdef", 4, "abcd", false},
		{"already at the limit", "abcd", "e", 4, "abcd", false},
		{"already over the limit", "abcdef", "g", 4, "abcdef", false},
		{"cut before a two-byte character", "a", "éé", 2, "a", false},
		{"cut after a two-byte character", "a", "éé", 3, "aé", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString(tc.have)
			if got := writeWithin(&b, tc.add, tc.limit); got != tc.complete || b.String() != tc.want {
				t.Errorf("writeWithin = %v, text %q; want %v, %q", got, b.String(), tc.complete, tc.want)
			}
		})
	}
}

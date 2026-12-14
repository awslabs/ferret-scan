// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1277: a value the scanner reads across the cells of a worksheet ("Margaret<TAB>Thompson") was rewritten
// in the cells, each becoming an inline string, and the shared string the cell pointed to stayed in
// xl/sharedStrings.xml. No cell pointed to it any more, so the scanner's reader never read it again, and
// the copy was written at exit 0 with the text in it.

const (
	sstFirst = "Margaret"
	sstLast  = "Thompson"
	sstOther = "Okafor"
	sstNames = sstFirst + "\t" + sstLast
	sstRich  = "Daniel\t" + sstOther
)

// sstWorkbook is a two-sheet workbook as Excel writes it. Entries of the shared-string table:
//
//	0 First   1 Last   2 Margaret   3 Thompson   4 Facilities   5 Dan|iel (two runs)   6 Okafor   7 Finance
//
// Sheet 1 row 2 and row 3 hold the two reported values across cells; "Margaret" (entry 2) is also shown by
// an unreported cell of sheet 1 and by two of sheet 2, so that entry must keep its text.
func sstWorkbook(sheet2Tail string) spanFixture {
	sst := `<?xml version="1.0" encoding="UTF-8"?><sst ` + spanSheetNS + ` count="13" uniqueCount="8">` +
		`<si><t>First</t></si><si><t>Last</t></si><si><t>` + sstFirst + `</t></si><si><t>` + sstLast + `</t></si>` +
		`<si><t>Facilities</t></si>` +
		`<si><r><rPr><b/></rPr><t>Dan</t></r><r><t>iel</t></r></si>` +
		`<si><t>` + sstOther + `</t></si><si><t>Finance</t></si></sst>`
	cell := func(ref string, i int) string { return fmt.Sprintf(`<c r="%s" t="s"><v>%d</v></c>`, ref, i) }
	sheet1 := `<?xml version="1.0" encoding="UTF-8"?><worksheet ` + spanSheetNS + `><sheetData>` +
		`<row r="1">` + cell("A1", 0) + cell("B1", 1) + `</row>` +
		`<row r="2">` + cell("A2", 2) + cell("B2", 3) + cell("C2", 4) + `</row>` +
		`<row r="3">` + cell("A3", 5) + cell("B3", 6) + cell("C3", 7) + `</row>` +
		`<row r="4">` + cell("A4", 2) + `<c r="B4"><v>5</v></c></row>` +
		`</sheetData></worksheet>`
	sheet2 := `<?xml version="1.0" encoding="UTF-8"?><worksheet ` + spanSheetNS + `><sheetData>` +
		`<row r="1">` + cell("A1", 4) + cell("B1", 2) + `</row>` +
		`<row r="2">` + cell("A2", 2) + `</row>` +
		`</sheetData>` + sheet2Tail + `</worksheet>`
	return spanFixture{
		name: "xlsx shared strings",
		ext:  ".xlsx",
		parts: [][2]string{
			{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
				`<Default Extension="xml" ContentType="application/xml"/></Types>`},
			{"xl/sharedStrings.xml", sst},
			{"xl/worksheets/sheet1.xml", sheet1},
			{"xl/worksheets/sheet2.xml", sheet2},
		},
		matches: []detector.Match{
			{Text: sstNames, Type: "PERSON_NAME", Confidence: 90, LineNumber: 2, Validator: "PERSON_NAME"},
			{Text: sstRich, Type: "PERSON_NAME", Confidence: 90, LineNumber: 3, Validator: "PERSON_NAME"},
		},
		spanning: []string{sstNames, sstRich},
	}
}

var sharedCellsRe = regexp.MustCompile(`<c r="([A-Z]+[0-9]+)" t="s"><v>(\d+)</v></c>`)

// sharedCells returns "sheet!ref" -> the index of every cell of the copy that still points to a shared string.
func sharedCells(t *testing.T, path string, sheets ...string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, s := range sheets {
		for _, m := range sharedCellsRe.FindAllStringSubmatch(zipPart(t, path, s), -1) {
			out[s+"!"+m[1]] = m[2]
		}
	}
	return out
}

func sstEntries(t *testing.T, path string) []string {
	t.Helper()
	got, ok := xlsxSharedStrings([]byte(zipPart(t, path, "xl/sharedStrings.xml")))
	if !ok {
		t.Fatalf("the copy's xl/sharedStrings.xml does not tokenize")
	}
	return got
}

// TestAnOrphanedSharedStringIsRewrittenAndTheRestIsLeftAlone covers acceptance points 1 to 3 of #1277:
// no reported text stays in the table, an entry another cell still shows keeps its text, and no cell
// index moves.
func TestAnOrphanedSharedStringIsRewrittenAndTheRestIsLeftAlone(t *testing.T) {
	for _, st := range []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving} {
		t.Run(st.String(), func(t *testing.T) {
			f := sstWorkbook("")
			in := f.write(t)
			assertFixtureSpans(t, f, in)
			sheets := []string{"xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"}
			before := sharedCells(t, in, sheets...)
			entriesBefore := sstEntries(t, in)

			out := filepath.Join(t.TempDir(), "out.xlsx")
			if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, st); err != nil {
				t.Fatalf("RedactDocument refused: %v", err)
			}
			entries := sstEntries(t, out)
			if len(entries) != len(entriesBefore) {
				t.Fatalf("the table has %d entries, was %d: an index moved", len(entries), len(entriesBefore))
			}
			for _, i := range []int{3, 5, 6} { // Thompson, Dan|iel, Okafor: no cell points to them any more
				if entries[i] == entriesBefore[i] || strings.Contains(entries[i], "Thompson") || strings.Contains(entries[i], sstOther) {
					t.Errorf("entry %d still holds %q", i, entriesBefore[i])
				}
			}
			for _, i := range []int{0, 1, 2, 4, 7} { // untouched: still shown by a cell that was not rewritten
				if entries[i] != entriesBefore[i] {
					t.Errorf("entry %d changed from %q to %q", i, entriesBefore[i], entries[i])
				}
			}
			whole := zipPart(t, out, "xl/sharedStrings.xml")
			for _, gone := range []string{"Thompson", sstOther, ">Dan<", ">iel<", "<rPr>"} {
				if strings.Contains(whole, gone) {
					t.Errorf("xl/sharedStrings.xml of the copy still holds %q:\n%s", gone, whole)
				}
			}

			// No cell index changes: every cell that was not rewritten points where it did; the four that were
			// rewritten point to nothing.
			after := sharedCells(t, out, sheets...)
			rewritten := map[string]bool{
				"xl/worksheets/sheet1.xml!A2": true, "xl/worksheets/sheet1.xml!B2": true,
				"xl/worksheets/sheet1.xml!A3": true, "xl/worksheets/sheet1.xml!B3": true,
			}
			for ref, idx := range before {
				got, still := after[ref]
				switch {
				case rewritten[ref] && still:
					t.Errorf("%s was reported and still points to entry %s", ref, got)
				case !rewritten[ref] && got != idx:
					t.Errorf("%s pointed to entry %s and now points to %q", ref, idx, got)
				}
			}
			if len(after) != len(before)-len(rewritten) {
				t.Errorf("%d cells point to the table, want %d", len(after), len(before)-len(rewritten))
			}

			read := scannerReads(t, out)
			for _, v := range f.spanning {
				if strings.Contains(read, v) {
					t.Errorf("a scan of the copy still reads %q", v)
				}
			}
			// The unreported cells still show what they showed.
			for _, want := range []string{"Margaret\t5\t", "Facilities\tMargaret\t", "Margaret\t\n"} {
				if !strings.Contains(read, want) {
					t.Errorf("a scan of the copy lacks %q:\n%q", want, read)
				}
			}
		})
	}
}

// TestASharedStringUsedByThreeCellsOfWhichOneIsRewrittenKeepsItsText: the entry is pointed to by one
// rewritten cell and two that are not reported (one on another sheet), so it must stay as it is.
func TestASharedStringUsedByThreeCellsOfWhichOneIsRewrittenKeepsItsText(t *testing.T) {
	f := sstWorkbook("")
	in := f.write(t)
	out := filepath.Join(t.TempDir(), "out.xlsx")
	if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, redactors.RedactionSimple); err != nil {
		t.Fatal(err)
	}
	if got := sstEntries(t, out)[2]; got != sstFirst {
		t.Errorf("entry 2 = %q, want %q: three cells showed it and one of them was rewritten", got, sstFirst)
	}
	a := sharedCells(t, out, "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml")
	for _, ref := range []string{"xl/worksheets/sheet1.xml!A4", "xl/worksheets/sheet2.xml!B1", "xl/worksheets/sheet2.xml!A2"} {
		if a[ref] != "2" {
			t.Errorf("%s points to %q, want 2", ref, a[ref])
		}
	}
}

// TestASheetThatCannotBeReadRefusesTheCopy is the residue half: a sheet that does not tokenize may point
// to any entry, so no entry is rewritten and the reported value left in the table is refused, not written.
func TestASheetThatCannotBeReadRefusesTheCopy(t *testing.T) {
	f := sstWorkbook(`<unclosed>`)
	in := f.write(t)
	out := filepath.Join(t.TempDir(), "out.xlsx")
	_, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, redactors.RedactionSimple)
	if err == nil {
		t.Fatalf("RedactDocument wrote a copy whose shared strings it could not settle")
	}
	if !strings.Contains(err.Error(), "PERSON_NAME") {
		t.Errorf("the refusal should name the type: %v", err)
	}
	for _, v := range []string{sstFirst, sstLast, sstOther} {
		if strings.Contains(err.Error(), v) {
			t.Errorf("the refusal reprints a reported value: %v", err)
		}
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Errorf("a refused copy was left on disk")
	}
}

// TestRewriteOrphanedSharedStringsReturnsWhatItCouldNotSettle: the function's own contract, without the
// redactor around it.
func TestRewriteOrphanedSharedStringsReturnsWhatItCouldNotSettle(t *testing.T) {
	sst := `<sst ` + spanSheetNS + `><si><t>Mary</t></si><si><t>Johnson</t></si></sst>`
	sheet := `<worksheet ` + spanSheetNS + `><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>x</t></is></c></row></sheetData></worksheet>`
	rw := map[int]*sstRewrite{1: {text: "[X]", vals: map[string]bool{"Mary\tJohnson": true}}}
	newContents := func(sheetXML string) *OfficeZipContents {
		return &OfficeZipContents{
			Files: map[string][]byte{"xl/sharedStrings.xml": []byte(sst), "xl/worksheets/sheet1.xml": []byte(sheetXML)},
			Order: []string{"xl/sharedStrings.xml", "xl/worksheets/sheet1.xml"},
		}
	}

	c := newContents(sheet)
	if left := rewriteOrphanedSharedStrings(c, c.orderedNames(), rw); len(left) != 0 {
		t.Fatalf("settled entry reported as left: %v", left)
	}
	if got, _ := xlsxSharedStrings(c.Files["xl/sharedStrings.xml"]); len(got) != 2 || got[0] != "Mary" || got[1] != "[X]" {
		t.Errorf("entries = %q, want [Mary [X]]", got)
	}

	c = newContents(`<worksheet><oops></worksheet>`)
	if left := rewriteOrphanedSharedStrings(c, c.orderedNames(), rw); len(left) != 1 || left[0] != "Mary\tJohnson" {
		t.Errorf("an unreadable sheet left = %q, want the one value", left)
	}
	if got := string(c.Files["xl/sharedStrings.xml"]); got != sst {
		t.Errorf("the table was edited although a sheet could not be read: %s", got)
	}

	// An entry that reads back other than as written is not settled: a carriage return is read as a line feed.
	c = newContents(sheet)
	cr := map[int]*sstRewrite{1: {text: "x\ry", vals: map[string]bool{"Mary\tJohnson": true}}}
	if left := rewriteOrphanedSharedStrings(c, c.orderedNames(), cr); len(left) != 1 {
		t.Errorf("an entry that reads back differently was reported settled: %q", left)
	}

	// A cell of another sheet that still points to the entry keeps it, whatever the part's folder.
	for _, other := range []string{"xl/worksheets/sheet2.xml", "xl/macrosheets/sheet1.xml", "xl/dialogsheets/sheet1.xml"} {
		c = newContents(sheet)
		c.Files[other] = []byte(`<worksheet ` + spanSheetNS + `><sheetData><row r="1"><c r="A1" t="s"><v> 1 </v></c></row></sheetData></worksheet>`)
		c.Order = append(c.Order, other)
		if left := rewriteOrphanedSharedStrings(c, c.orderedNames(), rw); len(left) != 0 {
			t.Errorf("%s: left = %q", other, left)
		}
		if got, _ := xlsxSharedStrings(c.Files["xl/sharedStrings.xml"]); len(got) != 2 || got[1] != "Johnson" {
			t.Errorf("%s points to entry 1, which was rewritten: %q", other, got)
		}
	}

	// An index the table does not have is skipped, not indexed.
	c = newContents(sheet)
	far := map[int]*sstRewrite{9: {text: "[X]", vals: map[string]bool{"Mary\tJohnson": true}}}
	if left := rewriteOrphanedSharedStrings(c, c.orderedNames(), far); len(left) != 0 || string(c.Files["xl/sharedStrings.xml"]) != sst {
		t.Errorf("an index past the table changed it or was reported: %q", left)
	}

	c = newContents(sheet)
	delete(c.Files, "xl/sharedStrings.xml")
	c.Order = []string{"xl/worksheets/sheet1.xml"}
	if left := rewriteOrphanedSharedStrings(c, c.orderedNames(), rw); len(left) != 1 {
		t.Errorf("a workbook with no table left = %q, want the one value", left)
	}
}

// TestSharedStringSpansCountEntriesAsTheScannerDoes: an index means the same entry in the two readers, or the
// rewrite would blank the wrong one.
func TestSharedStringSpansCountEntriesAsTheScannerDoes(t *testing.T) {
	for name, sst := range map[string]string{
		"plain":      `<sst><si><t>a</t></si><si><t>b</t></si></sst>`,
		"rich":       `<sst><si><r><t>a</t></r><r><t>b</t></r></si><si><t>c</t></si></sst>`,
		"phonetic":   `<sst><si><t>a</t><rPh sb="0" eb="1"><t>x</t></rPh></si><si><t>c</t></si></sst>`,
		"attributed": `<sst><si><t>a</t></si><si xml:space="preserve"><t>skipped</t></si><si><t>c</t></si></sst>`,
		"empty":      `<sst></sst>`,
	} {
		spans, ok := sharedStringSpans([]byte(sst))
		entries, ok2 := xlsxSharedStrings([]byte(sst))
		if !ok || !ok2 || len(spans) != len(entries) {
			t.Errorf("%s: %d spans, %d entries", name, len(spans), len(entries))
			continue
		}
		for i, s := range spans {
			if got := sst[s[0]:s[1]]; !strings.HasPrefix(got, "<si>") || !strings.HasSuffix(got, "</si>") {
				t.Errorf("%s: span %d is %q", name, i, got)
			}
		}
	}
}

// TestManyOrphanedSharedStringsAreAllSettled: correctness at a size where a per-value pass over the table
// would show; the cost is measured in the pull request, not asserted here.
func TestManyOrphanedSharedStringsAreAllSettled(t *testing.T) {
	const entries, pairs = 600, 150
	var sst, rows strings.Builder
	sst.WriteString(`<?xml version="1.0" encoding="UTF-8"?><sst ` + spanSheetNS + `>`)
	var matches []detector.Match
	next := 0
	for i := 0; i < entries; i++ {
		fmt.Fprintf(&sst, "<si><t>Entry%04d</t></si>", i)
	}
	sst.WriteString(`</sst>`)
	for r := 1; r <= pairs; r++ {
		a, b := next, next+1
		next += 2
		fmt.Fprintf(&rows, `<row r="%d"><c r="A%d" t="s"><v>%d</v></c><c r="B%d" t="s"><v>%d</v></c></row>`, r, r, a, r, b)
		matches = append(matches, detector.Match{Text: fmt.Sprintf("Entry%04d\tEntry%04d", a, b), Type: "PERSON_NAME", Confidence: 90, LineNumber: r, Validator: "PERSON_NAME"})
	}
	f := spanFixture{ext: ".xlsx", matches: matches, parts: [][2]string{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>`},
		{"xl/sharedStrings.xml", sst.String()},
		{"xl/worksheets/sheet1.xml", `<?xml version="1.0" encoding="UTF-8"?><worksheet ` + spanSheetNS + `><sheetData>` + rows.String() + `</sheetData></worksheet>`},
	}}
	in := f.write(t)
	out := filepath.Join(t.TempDir(), "out.xlsx")
	if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, matches, redactors.RedactionSimple); err != nil {
		t.Fatal(err)
	}
	got := sstEntries(t, out)
	if len(got) != entries {
		t.Fatalf("%d entries, want %d", len(got), entries)
	}
	var left []string
	for i, e := range got {
		if i < 2*pairs && strings.HasPrefix(e, "Entry") {
			left = append(left, e)
		}
		if i >= 2*pairs && e != fmt.Sprintf("Entry%04d", i) {
			t.Errorf("entry %d outside the reported cells changed to %q", i, e)
		}
	}
	sort.Strings(left)
	if len(left) != 0 {
		t.Errorf("%d reported entries are still in the table, first %q", len(left), left[0])
	}
}

// sstSmallWorkbook is a one-sheet workbook with the given table body and sheet rows.
func sstSmallWorkbook(sst, rows string, matches []detector.Match) spanFixture {
	return spanFixture{
		ext: ".xlsx",
		parts: [][2]string{
			{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
				`<Default Extension="xml" ContentType="application/xml"/></Types>`},
			{"xl/sharedStrings.xml", `<?xml version="1.0" encoding="UTF-8"?><sst ` + spanSheetNS + `>` + sst + `</sst>`},
			{"xl/worksheets/sheet1.xml", `<?xml version="1.0" encoding="UTF-8"?><worksheet ` + spanSheetNS + `><sheetData>` + rows + `</sheetData></worksheet>`},
		},
		matches: matches,
	}
}

// TestAnEntryThatKeepsMarkupCharactersIsWrittenEscaped: the cell keeps text with "&" and "<" after the
// reported value, so the entry that is settled holds them and must be written escaped, or the table stops
// parsing and every later entry is lost.
func TestAnEntryThatKeepsMarkupCharactersIsWrittenEscaped(t *testing.T) {
	const kept = " (R&D <lead>)"
	f := sstSmallWorkbook(
		`<si><t>`+sstFirst+`</t></si><si><t>`+sstLast+`(R&amp;D &lt;lead&gt;)</t></si><si><t>After</t></si>`,
		`<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c></row>`,
		[]detector.Match{{Text: sstFirst + "\t" + sstLast, Type: "PERSON_NAME", Confidence: 90, LineNumber: 1, Validator: "PERSON_NAME"}},
	)
	in := f.write(t)
	if read := scannerReads(t, in); !strings.Contains(read, sstNames) {
		t.Fatalf("the scanner does not read the value out of the fixture: %q", read)
	}
	out := filepath.Join(t.TempDir(), "out.xlsx")
	if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, redactors.RedactionSimple); err != nil {
		t.Fatalf("RedactDocument refused: %v", err)
	}
	got := sstEntries(t, out) // fails when the table no longer parses
	if len(got) != 3 || got[2] != "After" {
		t.Fatalf("entries = %q, want three with the last untouched", got)
	}
	if strings.Contains(got[1], sstLast) {
		t.Errorf("entry 1 still holds %q", sstLast)
	}
	if got[1] != "(R&D <lead>)" {
		t.Errorf("entry 1 = %q, want the text the cell kept, read back unescaped", got[1])
	}
	if raw := zipPart(t, out, "xl/sharedStrings.xml"); !strings.Contains(raw, "R&amp;D &lt;lead&gt;") {
		t.Errorf("the entry is not written escaped:\n%s", raw)
	}
}

// TestACellThatIsNotASharedStringDoesNotSettleEntryZero: the cells rewritten here are inline strings and
// numbers, and entry 0 of the table is shown by no cell. It is not theirs, so the table stays byte for byte.
func TestACellThatIsNotASharedStringDoesNotSettleEntryZero(t *testing.T) {
	f := sstSmallWorkbook(
		`<si><t>Unused</t></si>`,
		`<row r="1"><c r="A1" t="inlineStr"><is><t>`+sstFirst+`</t></is></c><c r="B1" t="inlineStr"><is><t>`+sstLast+`</t></is></c></row>`+
			`<row r="2"><c r="A2"><v>600</v></c><c r="B2"><v>600</v></c><c r="C2"><v>1250</v></c></row>`,
		[]detector.Match{
			{Text: sstNames, Type: "PERSON_NAME", Confidence: 90, LineNumber: 1, Validator: "PERSON_NAME"},
			{Text: "600\t600\t1250", Type: "PHONE", Confidence: 85, LineNumber: 2, Validator: "phone"},
		},
	)
	in := f.write(t)
	out := filepath.Join(t.TempDir(), "out.xlsx")
	if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, redactors.RedactionSimple); err != nil {
		t.Fatalf("RedactDocument refused: %v", err)
	}
	if got, want := zipPart(t, out, "xl/sharedStrings.xml"), f.parts[1][1]; got != want {
		t.Errorf("the table changed although no rewritten cell is a shared string:\n got %s\nwant %s", got, want)
	}
	sheet := zipPart(t, out, "xl/worksheets/sheet1.xml")
	for _, gone := range []string{sstFirst, sstLast, ">600<", ">1250<"} {
		if strings.Contains(sheet, gone) {
			t.Errorf("the sheet still holds %q:\n%s", gone, sheet)
		}
	}
}

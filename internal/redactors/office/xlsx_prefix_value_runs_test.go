// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// The spreadsheet reader reads a workbook written with a namespace prefix (`<x:c>`). The redactor has
// to place what the reader reports in it: a copy with the value masked, never a copy with it in clear
// and never a refusal for a workbook the unprefixed form places. The values below are made up.

var prefixedTagRe = regexp.MustCompile(`<(/?)([A-Za-z])`)

// prefixSpanFixture writes every element of the XML parts of f under xl/ with the namespace prefix p.
func prefixSpanFixture(f spanFixture, p string) spanFixture {
	out := f
	out.name = f.name + " prefixed " + p
	out.parts = make([][2]string, len(f.parts))
	for i, part := range f.parts {
		body := part[1]
		if strings.HasPrefix(part[0], "xl/") {
			body = prefixedTagRe.ReplaceAllString(body, "<${1}"+p+":${2}")
			body = strings.Replace(body, `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`,
				`xmlns:`+p+`="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`, 1)
		}
		out.parts[i] = [2]string{part[0], body}
	}
	return out
}

// #1297 point 2: a value read across two cells of a workbook whose shared-string table and sheets carry a
// prefix is written as a copy, as the same workbook without a prefix is, and the copy reads as that copy
// does.
func TestPrefixedWorkbookPlacesAValueAcrossCells(t *testing.T) {
	for _, p := range []string{"x", "ns0", "a.b-c"} {
		for _, st := range []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving} {
			t.Run(p+"/"+st.String(), func(t *testing.T) {
				plain := sstWorkbook("")
				pf := prefixSpanFixture(plain, p)
				in := pf.write(t)
				assertFixtureSpans(t, pf, in)

				plainOut := filepath.Join(t.TempDir(), "plain.xlsx")
				if _, err := NewOfficeRedactor(nil, nil).RedactDocument(plain.write(t), plainOut, plain.matches, st); err != nil {
					t.Fatalf("the workbook without a prefix is refused: %v", err)
				}
				out := filepath.Join(t.TempDir(), "out.xlsx")
				if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, pf.matches, st); err != nil {
					t.Fatalf("a prefixed workbook is refused where the unprefixed one is not: %v", err)
				}
				if got, want := scannerReads(t, out), scannerReads(t, plainOut); got != want {
					t.Errorf("the prefixed copy reads %q, the unprefixed copy reads %q", got, want)
				}
				for _, v := range pf.spanning {
					if strings.Contains(scannerReads(t, out), v) {
						t.Errorf("a scan of the copy still reads %q", v)
					}
				}

				// Everything written into the part carries the prefix, since the part binds no other namespace.
				sst := zipPart(t, out, "xl/sharedStrings.xml")
				if strings.Contains(sst, "<si>") || strings.Contains(sst, "<t ") || strings.Contains(sst, "<t>") {
					t.Errorf("an element written into the table has no prefix: %s", sst)
				}
				if !strings.Contains(sst, "<"+p+":si><"+p+`:t xml:space="preserve">`) {
					t.Errorf("no rewritten entry carries the prefix: %s", sst)
				}
				sheet := zipPart(t, out, "xl/worksheets/sheet1.xml")
				if !strings.Contains(sheet, "<"+p+":is><"+p+`:t xml:space="preserve">`) {
					t.Errorf("no rewritten cell carries the prefix: %s", sheet)
				}
				for _, bare := range []string{"<is>", "<v>", "<t>", "<t "} {
					if strings.Contains(sheet, bare) {
						t.Errorf("an element written into the sheet has no prefix (%s): %s", bare, sheet)
					}
				}
			})
		}
	}
}

// The redactor counts the entries of a prefixed table as the scanner does, and takes the text of an
// entry from the runs the scanner reads.
func TestSharedStringTableIsReadWithAPrefix(t *testing.T) {
	plain := `<sst xmlns="m"><si><t>a</t></si><si><r><t>b</t></r><r><t xml:space="preserve">c</t></r></si><si><t>d</t></si></sst>`
	for _, p := range []string{"x", "ns0", "a.b-c"} {
		table := prefixedTagRe.ReplaceAllString(plain, "<${1}"+p+":${2}")
		got, ok := xlsxSharedStrings([]byte(table))
		if !ok || len(got) != 3 || got[0] != "a" || got[1] != "bc" || got[2] != "d" {
			t.Errorf("prefix %q: entries %q (ok %v), want [a bc d]", p, got, ok)
		}
		spans, ok := sharedStringSpans([]byte(table))
		if !ok || len(spans) != 3 {
			t.Fatalf("prefix %q: %d spans (ok %v), want 3", p, len(spans), ok)
		}
		for i, sp := range spans {
			if entry := table[sp[0]:sp[1]]; !strings.HasPrefix(entry, "<"+p+":si>") || !strings.HasSuffix(entry, "</"+p+":si>") {
				t.Errorf("prefix %q: span %d is %q", p, i, entry)
			}
		}
	}
	// An entry with an attribute is not one the scanner counts, with a prefix or without.
	counted := `<sst xmlns="m" xmlns:x="m"><si><t>a</t></si><x:si extra="1"><x:t>skipped</x:t></x:si><x:si><x:t>b</x:t></x:si></sst>`
	if got, _ := xlsxSharedStrings([]byte(counted)); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("entries = %q, want [a b]: an entry with an attribute is not counted", got)
	}
}

// tagPrefix gives the prefix of the element a start tag opens.
func TestTagPrefix(t *testing.T) {
	for in, want := range map[string]string{
		`<c r="A1">`:       "",
		`<x:c r="A1">`:     "x:",
		`<ns0:si>`:         "ns0:",
		`<x:c>`:            "x:",
		`<c r="x:y">`:      "",
		"<x:c\tr=\"A1\">":  "x:",
		`<c xmlns:x="m">`:  "",
		`<a.b-c:si></a.b>`: "a.b-c:",
	} {
		if got := tagPrefix([]byte(in)); got != want {
			t.Errorf("tagPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

// A value read across two formula results of a prefixed sheet is written back into <x:v>.
func TestPrefixedFormulaResultsAreRewrittenWithTheirPrefix(t *testing.T) {
	sheet := `<?xml version="1.0" encoding="UTF-8"?><x:worksheet xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:sheetData>` +
		`<x:row r="1"><x:c r="A1" t="str"><x:f>"Margaret"</x:f><x:v>Margaret</x:v></x:c>` +
		`<x:c r="B1" t="str"><x:f>"Thompson"</x:f><x:v>Thompson</x:v></x:c></x:row></x:sheetData></x:worksheet>`
	f := spanFixture{
		name: "prefixed formula results",
		ext:  ".xlsx",
		parts: [][2]string{
			{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
				`<Default Extension="xml" ContentType="application/xml"/></Types>`},
			{"xl/worksheets/sheet1.xml", sheet},
		},
		matches:  []detector.Match{{Text: sstNames, Type: "PERSON_NAME", Confidence: 90, LineNumber: 2, Validator: "PERSON_NAME"}},
		spanning: []string{sstNames},
	}
	in := f.write(t)
	assertFixtureSpans(t, f, in)
	out := filepath.Join(t.TempDir(), "out.xlsx")
	if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, redactors.RedactionSimple); err != nil {
		t.Fatalf("RedactDocument refused: %v", err)
	}
	if strings.Contains(scannerReads(t, out), sstFirst) || strings.Contains(scannerReads(t, out), sstLast) {
		t.Errorf("the copy still reads the value: %q", scannerReads(t, out))
	}
	sheetOut := zipPart(t, out, "xl/worksheets/sheet1.xml")
	if strings.Contains(sheetOut, "<v>") || strings.Contains(sheetOut, "<f>") {
		t.Errorf("an element written into the sheet has no prefix: %s", sheetOut)
	}
	if !strings.Contains(sheetOut, "<x:v>") {
		t.Errorf("the rewritten results are not in <x:v>: %s", sheetOut)
	}
}

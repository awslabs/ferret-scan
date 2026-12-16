// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"archive/zip"
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// The spreadsheet reader names elements by pattern, so what it reads depended on how a producer wrote
// them: a workbook with every element written under a namespace prefix (`<x:c>`, as ClosedXML and the
// Open XML SDK write) was read as empty. The values below are made up.

const (
	mainNS   = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
	strictNS = "http://purl.oclc.org/ooxml/spreadsheetml/main"

	ssnValue  = "234-56-7801"
	cardValue = "4539 1488 0343 6467"
	nameValue = "Margaret Thompson"
)

var startTagNameRe = regexp.MustCompile(`<(/?)([A-Za-z])`)

// withPrefix writes every element of xml as <p:name>, with the namespace bound to p; p empty binds the
// default namespace. The root element must carry the marker @NS@, where the binding goes.
func withPrefix(xml, p, ns string) string {
	if p == "" {
		return strings.Replace(xml, "@NS@", ` xmlns="`+ns+`"`, 1)
	}
	body := startTagNameRe.ReplaceAllString(xml, "<${1}"+p+":${2}")
	return strings.Replace(body, "@NS@", ` xmlns:`+p+`="`+ns+`"`, 1)
}

// workbookOf returns the members of an .xlsx made of the given parts, in the order given.
func workbookOf(t *testing.T, parts [][2]string) []*zip.File {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		w, err := zw.Create(p[0])
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write([]byte(p[1])); err != nil {
			t.Fatalf("zip write: %v", err)
		}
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

func readWorkbook(t *testing.T, parts [][2]string) *TextContent {
	t.Helper()
	c, err := ExtractTextFromFiles(workbookOf(t, parts), "book.xlsx")
	if err != nil {
		t.Fatalf("ExtractTextFromFiles: %v", err)
	}
	return c
}

// threeCells returns the cells of the two rows of the table: a header and a row of values.
func threeCells(mode string) (sheet, sst string) {
	head := []string{"Employee", "SSN", "Card"}
	row := []string{nameValue, ssnValue, cardValue}
	var rows, items strings.Builder
	for r, vals := range [][]string{head, row} {
		rows.WriteString(fmt.Sprintf(`<row r="%d">`, r+1))
		for c, v := range vals {
			ref := fmt.Sprintf("%c%d", 'A'+c, r+1)
			switch mode {
			case "shared":
				rows.WriteString(fmt.Sprintf(`<c r="%s" t="s"><v>%d</v></c>`, ref, r*3+c))
			case "inline":
				rows.WriteString(fmt.Sprintf(`<c r="%s" t="inlineStr"><is><t>%s</t></is></c>`, ref, v))
			case "formula":
				rows.WriteString(fmt.Sprintf(`<c r="%s" t="str"><f>"%s"</f><v>%s</v></c>`, ref, v, v))
			}
			items.WriteString("<si><t>" + v + "</t></si>")
		}
		rows.WriteString("</row>")
	}
	return `<worksheet@NS@><sheetData>` + rows.String() + `</sheetData></worksheet>`,
		`<sst@NS@ count="6" uniqueCount="6">` + items.String() + `</sst>`
}

func threeCellBook(t *testing.T, mode, sheetPrefix, sstPrefix, ns string) *TextContent {
	t.Helper()
	sheet, sst := threeCells(mode)
	parts := [][2]string{{"xl/worksheets/sheet1.xml", withPrefix(sheet, sheetPrefix, ns)}}
	if mode == "shared" {
		parts = append(parts, [2]string{"xl/sharedStrings.xml", withPrefix(sst, sstPrefix, ns)})
	}
	return readWorkbook(t, parts)
}

// #1297 point 1: the same workbook, written with a prefix of any name and without one, gives the same
// text, for shared strings, inline strings and formula results, and a prefix on one part only.
func TestXLSXNamespacePrefixGivesTheSameTextAsNone(t *testing.T) {
	want := "--- sheet1 ---\nEmployee\tSSN\tCard\t\n" + nameValue + "\t" + ssnValue + "\t" + cardValue + "\t\n\n\n"
	for _, mode := range []string{"shared", "inline", "formula"} {
		plain := threeCellBook(t, mode, "", "", mainNS)
		if !strings.HasPrefix(plain.Text, want) {
			t.Fatalf("%s: the workbook without a prefix reads %q, want it to start with %q", mode, plain.Text, want)
		}
		for _, p := range []string{"x", "ns0", "a.b-c", "x1"} {
			got := threeCellBook(t, mode, p, p, mainNS)
			if got.Text != plain.Text {
				t.Errorf("%s with prefix %q reads %q, want %q", mode, p, got.Text, plain.Text)
			}
			if got.ExtractionWarning != "" {
				t.Errorf("%s with prefix %q is reported as not fully read: %s", mode, p, got.ExtractionWarning)
			}
		}
	}
	// The prefix on one part only: the sheet's cells point into a table written the other way.
	plain := threeCellBook(t, "shared", "", "", mainNS)
	if got := threeCellBook(t, "shared", "x", "", mainNS); got.Text != plain.Text {
		t.Errorf("a prefix on the sheet only reads %q, want %q", got.Text, plain.Text)
	}
	if got := threeCellBook(t, "shared", "", "x", mainNS); got.Text != plain.Text {
		t.Errorf("a prefix on the shared strings only reads %q, want %q", got.Text, plain.Text)
	}
	// The strict namespace is read as it is without a prefix, and with one.
	for _, p := range []string{"", "x"} {
		if got := threeCellBook(t, "shared", p, p, strictNS); got.Text != plain.Text {
			t.Errorf("the strict namespace with prefix %q reads %q, want %q", p, got.Text, plain.Text)
		}
	}
}

// Each of the seven patterns has to take the prefix by itself: a workbook that is written with it on
// one kind of element only is read in full.
func TestXLSXNamespacePrefixOnEachElementAlone(t *testing.T) {
	// A prefix is bound only where an element uses it; the others stay in the default namespace.
	sst := func(si, tt string) string {
		return `<sst xmlns="` + mainNS + `" xmlns:x="` + mainNS + `"><` + si + `><` + tt + `>` + ssnValue + `</` + tt + `></` + si + `></sst>`
	}
	sheetOf := func(row, c, v, is, tx string) string {
		return `<worksheet xmlns="` + mainNS + `" xmlns:x="` + mainNS + `"><sheetData><` + row + ` r="1">` +
			`<` + c + ` r="A1" t="s"><` + v + `>0</` + v + `></` + c + `>` +
			`<` + c + ` r="B1" t="inlineStr"><` + is + `><` + tx + `>` + cardValue + `</` + tx + `></` + is + `></` + c + `>` +
			`<` + c + ` r="C1" t="str"><` + tx + `>` + nameValue + `</` + tx + `></` + c + `>` +
			`</` + row + `></sheetData></worksheet>`
	}
	want := "--- sheet1 ---\n" + ssnValue + "\t" + cardValue + "\t" + nameValue + "\t\n\n\n"
	cases := []struct{ name, row, c, v, is, tx, si, st string }{
		{"row", "x:row", "c", "v", "is", "t", "si", "t"},
		{"c", "row", "x:c", "v", "is", "t", "si", "t"},
		{"v", "row", "c", "x:v", "is", "t", "si", "t"},
		{"is", "row", "c", "v", "x:is", "t", "si", "t"},
		{"t in a cell", "row", "c", "v", "is", "x:t", "si", "t"},
		{"si", "row", "c", "v", "is", "t", "x:si", "t"},
		{"t in an entry", "row", "c", "v", "is", "t", "si", "x:t"},
	}
	for _, tc := range cases {
		got := readWorkbook(t, [][2]string{
			{"xl/worksheets/sheet1.xml", sheetOf(tc.row, tc.c, tc.v, tc.is, tc.tx)},
			{"xl/sharedStrings.xml", sst(tc.si, tc.st)},
		})
		if got.Text != want {
			t.Errorf("%s written with a prefix, the rest without, reads %q, want %q", tc.name, got.Text, want)
		}
	}
}

// A prefix is a name, and an element whose name only starts like a cell, a row or a text is not one.
func TestXLSXPrefixDoesNotMakeOtherElementsCells(t *testing.T) {
	sheet := `<worksheet xmlns="` + mainNS + `"><cols><col min="1" max="1"/></cols><sheetData>` +
		`<row r="1"><c r="A1" t="inlineStr"><is><t>kept</t></is></c></row></sheetData>` +
		`<tableParts count="1"><tablePart r:id="rId1"/></tableParts></worksheet>`
	got := readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", sheet}})
	if want := "--- sheet1 ---\nkept\t\n\n\n"; got.Text != want {
		t.Errorf("text = %q, want %q", got.Text, want)
	}
}

// #1297 point 3: a worksheet that holds cells and from which no cell is read is not an empty sheet.
// A prefix this reader does not know (a name with a letter outside a-z) is such a case, and so is any
// other shape this reader has not met.
func TestXLSXWorksheetWithCellsThatAreNotReadIsReported(t *testing.T) {
	cell := `<c r="A1" t="inlineStr"><is><t>` + ssnValue + `</t></is></c>`
	unknown := withPrefix(`<worksheet@NS@><sheetData><row r="1">`+cell+`</row></sheetData></worksheet>`, "é", mainNS)

	got := readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", unknown}})
	if strings.Contains(got.Text, ssnValue) {
		t.Fatalf("the prefix is read, so the case tests nothing: %q", got.Text)
	}
	if got.ExtractionWarning == "" {
		t.Fatalf("a worksheet with cells and no cell text read is reported as examined")
	}
	if got.ExtractionCause != coverage.CauseUnparseable {
		t.Errorf("cause = %v, want %v", got.ExtractionCause, coverage.CauseUnparseable)
	}
	if strings.Contains(got.ExtractionWarning, ssnValue) {
		t.Errorf("the warning holds a cell value: %q", got.ExtractionWarning)
	}

	// One worksheet read and one not: the workbook is reported, and the one that is read is not lost.
	good := withPrefix(`<worksheet@NS@><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>kept</t></is></c></row></sheetData></worksheet>`, "", mainNS)
	got = readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", good}, {"xl/worksheets/sheet2.xml", unknown}})
	if !strings.Contains(got.Text, "kept") || got.ExtractionWarning == "" {
		t.Errorf("text %q, warning %q: want the read sheet kept and the workbook reported", got.Text, got.ExtractionWarning)
	}
}

// What must stay silent: a sheet with no cells, a sheet of empty styled cells, a sheet of numbers, and a
// sheet whose text is read.
func TestXLSXWorksheetsThatHoldNothingAreNotReported(t *testing.T) {
	sheets := map[string]string{
		"no rows":      `<worksheet xmlns="` + mainNS + `"><sheetData/></worksheet>`,
		"empty rows":   `<worksheet xmlns="` + mainNS + `"><sheetData><row r="1"/><row r="2" spans="1:3"/></sheetData></worksheet>`,
		"styled blank": `<worksheet xmlns="` + mainNS + `"><sheetData><row r="1"><c r="A1" s="1"/><c r="B1" s="2"/></row></sheetData></worksheet>`,
		// The same blank cells written with an end tag, as some writers do: nothing inside, nothing unread.
		"styled blank, end tags": withPrefix(`<worksheet@NS@><sheetData><row r="1"><c r="A1" s="1"></c><c r="B1" s="2">`+"\n  "+`</c></row></sheetData></worksheet>`, "x", mainNS),
		"numbers":                `<worksheet xmlns="` + mainNS + `"><sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData></worksheet>`,
		"prefixed":               withPrefix(`<worksheet@NS@><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>text</t></is></c></row></sheetData></worksheet>`, "x", mainNS),
		"a value":                `<worksheet xmlns="` + mainNS + `"><sheetData><row r="1"><c r="A1" t="str"><v> a </v></c></row></sheetData></worksheet>`,
	}
	for name, sheet := range sheets {
		got := readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", sheet}})
		if got.ExtractionWarning != "" {
			t.Errorf("%s is reported: %s", name, got.ExtractionWarning)
		}
	}
}

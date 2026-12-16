// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"testing"
)

// #1299: an inline string is read in every run, as a shared string is.

// An inline string reads every run, joined as a shared string's are. One test per row of the table of
// the issue, for the inline form and the shared form of the same runs. The text of a phonetic run is
// joined as the shared-string reader has always joined it.
func TestXLSXInlineStringReadsEveryRun(t *testing.T) {
	const kana = `<rPh sb="0" eb="3"><t>エスエスエヌ</t></rPh><phoneticPr fontId="1"/>`
	cases := []struct{ name, runs, want string }{
		{"one run", `<t>SSN on file: ` + ssnValue + `</t>`, "SSN on file: " + ssnValue},
		{"two runs", `<r><rPr><b/></rPr><t>SSN on file: </t></r><r><t>` + ssnValue + `</t></r>`, "SSN on file: " + ssnValue},
		{"three runs", `<r><t>SSN on file: 234-</t></r><r><rPr><i/></rPr><t>56-</t></r><r><t>7801</t></r>`, "SSN on file: " + ssnValue},
		{"runs with an attribute", `<r><t xml:space="preserve">SSN on file: </t></r><r><t xml:space="preserve">` + ssnValue + `</t></r>`, "SSN on file: " + ssnValue},
		{"entities across runs", `<r><t>a &amp;</t></r><r><t>&#x20;b &lt;c&gt;</t></r>`, "a & b <c>"},
		{"an empty run before the text", `<r><t/></r><r><t>` + ssnValue + `</t></r>`, ssnValue},
		{"an empty run with an attribute", `<r><t xml:space="preserve"/></r><r><t>` + ssnValue + `</t></r>`, ssnValue},
		{"a phonetic run, one run", `<t>SSN on file: ` + ssnValue + `</t>` + kana, "SSN on file: " + ssnValue + "エスエスエヌ"},
		{"a phonetic run, two runs", `<r><t>SSN on file: </t></r><r><t>` + ssnValue + `</t></r>` + kana, "SSN on file: " + ssnValue + "エスエスエヌ"},
	}
	for _, tc := range cases {
		inline := `<worksheet xmlns="` + mainNS + `"><sheetData><row r="2"><c r="A2" t="inlineStr"><is>` + tc.runs + `</is></c></row></sheetData></worksheet>`
		got := readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", inline}})
		want := "--- sheet1 ---\n" + tc.want + "\t\n\n\n"
		if got.Text != want {
			t.Errorf("%s, inline: text = %q, want %q", tc.name, got.Text, want)
		}

		// The shared-string reader gives the same text for the same runs.
		shared := `<worksheet xmlns="` + mainNS + `"><sheetData><row r="2"><c r="A2" t="s"><v>0</v></c></row></sheetData></worksheet>`
		table := `<sst xmlns="` + mainNS + `"><si>` + tc.runs + `</si></sst>`
		got = readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", shared}, {"xl/sharedStrings.xml", table}})
		if got.Text != want {
			t.Errorf("%s, shared: text = %q, want %q", tc.name, got.Text, want)
		}
	}
}

// The runs of a prefixed inline string are all read too, and the three shapes together.
func TestXLSXPrefixValueAttributeAndRunsTogether(t *testing.T) {
	sheet := withPrefix(`<worksheet@NS@><sheetData><row r="1">`+
		`<c r="A1" t="inlineStr"><is><r><t>SSN on file: </t></r><r><t>`+ssnValue+`</t></r></is></c>`+
		`<c r="B1" t="str"><f>"x"</f><v xml:space="preserve">`+cardValue+` </v></c>`+
		`</row></sheetData></worksheet>`, "x", mainNS)
	got := readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", sheet}})
	if want := "--- sheet1 ---\nSSN on file: " + ssnValue + "\t" + cardValue + " \t\n\n\n"; got.Text != want {
		t.Errorf("text = %q, want %q", got.Text, want)
	}
}

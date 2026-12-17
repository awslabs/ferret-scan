// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"testing"
)

// #1298: the value of a formula cell is read whatever attributes its <v> carries.

// One test per row of the table of the issue; the cell is C2 of a sheet whose A2 and B2 are text.
func TestXLSXValueWithAttributesIsRead(t *testing.T) {
	cases := []struct {
		name, c2, want string
	}{
		{"plain", `<c r="C2" t="str"><f>"x"</f><v>` + ssnValue + `</v></c>`, ssnValue},
		{"trailing space and attribute", `<c r="C2" t="str"><f>"x"</f><v xml:space="preserve">` + ssnValue + ` </v></c>`, ssnValue + " "},
		{"leading space and attribute", `<c r="C2" t="str"><f>"x"</f><v xml:space="preserve"> ` + ssnValue + `</v></c>`, " " + ssnValue},
		{"trailing space, no attribute", `<c r="C2" t="str"><f>"x"</f><v>` + ssnValue + ` </v></c>`, ssnValue + " "},
		{"attribute, no space", `<c r="C2" t="str"><f>"x"</f><v xml:space="preserve">` + ssnValue + `</v></c>`, ssnValue},
		{"a blank before the attribute list ends", `<c r="C2" t="str"><f>"x"</f><v xml:space="preserve" >` + ssnValue + `</v></c>`, ssnValue},
		{"a prefix and an attribute", `<x:c r="C2" t="str"><x:f>"x"</x:f><x:v xml:space="preserve">` + ssnValue + ` </x:v></x:c>`, ssnValue + " "},
		{"an inline cell with a formula and an attribute on v", `<c r="C2" t="inlineStr"><f>"x"</f><v t="x">` + ssnValue + `</v></c>`, ssnValue},
	}
	for _, tc := range cases {
		sheet := `<worksheet xmlns="` + mainNS + `" xmlns:x="` + mainNS + `"><sheetData><row r="2">` +
			`<c r="A2" t="inlineStr"><is><t>Name</t></is></c><c r="B2"><v>7</v></c>` + tc.c2 + `</row></sheetData></worksheet>`
		got := readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", sheet}})
		if want := "--- sheet1 ---\nName\t7\t" + tc.want + "\t\n\n\n"; got.Text != want {
			t.Errorf("%s: text = %q, want %q", tc.name, got.Text, want)
		}
		if got.ExtractionWarning != "" {
			t.Errorf("%s: reported as not fully read: %s", tc.name, got.ExtractionWarning)
		}
	}
}

// A self-closing <v/> holds no value: it is not the start of one, and it does not take the next one's.
func TestXLSXSelfClosingValueIsNotAValue(t *testing.T) {
	for _, v := range []string{`<v/>`, `<v xml:space="preserve"/>`, `<v />`} {
		// A cell of its own, followed by a cell with a value.
		sheet := `<worksheet xmlns="` + mainNS + `"><sheetData><row r="1">` +
			`<c r="A1" t="str"><f>"x"</f>` + v + `</c><c r="B1"><v>5</v></c></row></sheetData></worksheet>`
		got := readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", sheet}})
		if want := "--- sheet1 ---\n5\t\n\n\n"; got.Text != want {
			t.Errorf("%s: text = %q, want %q", v, got.Text, want)
		}
		// In one cell, before the value the cell shows.
		sheet = `<worksheet xmlns="` + mainNS + `"><sheetData><row r="1">` +
			`<c r="A1" t="str">` + v + `<v>6</v></c></row></sheetData></worksheet>`
		got = readWorkbook(t, [][2]string{{"xl/worksheets/sheet1.xml", sheet}})
		if want := "--- sheet1 ---\n6\t\n\n\n"; got.Text != want {
			t.Errorf("%s before a value: text = %q, want %q", v, got.Text, want)
		}
	}
}

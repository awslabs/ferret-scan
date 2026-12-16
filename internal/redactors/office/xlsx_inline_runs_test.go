// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1299: a value in a later run of an inline string is placed and masked.

// A value in the second run of an inline string, or across its runs, is masked in the copy.
func TestInlineStringRunsAreMasked(t *testing.T) {
	for _, tc := range []struct{ name, is string }{
		{"two runs", `<r><rPr><b/></rPr><t>SSN on file: </t></r><r><t>` + prefSSN + `</t></r>`},
		{"three runs, the value in each", `<r><t>SSN on file: 234-</t></r><r><rPr><i/></rPr><t>56-</t></r><r><t>7801</t></r>`},
	} {
		for _, st := range []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving} {
			t.Run(tc.name+"/"+st.String(), func(t *testing.T) {
				f := onePartWorkbook(`<row r="2"><c r="A2" t="inlineStr"><is>`+tc.is+`</is></c></row>`, ssnMatch())
				in := f.write(t)
				if !strings.Contains(scannerReads(t, in), prefSSN) {
					t.Fatalf("the scanner does not read the value: %q", scannerReads(t, in))
				}
				out := filepath.Join(t.TempDir(), "out.xlsx")
				if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, st); err != nil {
					t.Fatalf("RedactDocument: %v", err)
				}
				if got := scannerReads(t, out); strings.Contains(got, prefSSN) {
					t.Errorf("a scan of the copy reads the value again: %q", got)
				}
				sheet := zipPart(t, out, "xl/worksheets/sheet1.xml")
				if strings.Contains(sheet, "234-") || strings.Contains(sheet, ">7801<") || strings.Contains(sheet, ">56-<") || strings.Contains(sheet, prefSSN) {
					t.Errorf("part of the value is left in clear in the copy: %s", sheet)
				}
				if st == redactors.RedactionFormatPreserving && !strings.Contains(scannerReads(t, out), prefMasked) {
					t.Errorf("the copy does not read %s: %q", prefMasked, scannerReads(t, out))
				}
			})
		}
	}
}

// The three shapes at once: a prefixed sheet, a second run, a result with an attribute.
func TestPrefixedWorkbookMasksRunsAndResults(t *testing.T) {
	sheet := `<x:row r="2"><x:c r="A2" t="inlineStr"><x:is><x:r><x:t>SSN on file: </x:t></x:r><x:r><x:t>` + prefSSN + `</x:t></x:r></x:is></x:c>` +
		`<x:c r="C2" t="str"><x:f>"x"</x:f><x:v xml:space="preserve">` + prefSSN + ` </x:v></x:c></x:row>`
	f := onePartWorkbook("", ssnMatch())
	f.parts[1] = [2]string{"xl/worksheets/sheet1.xml", `<?xml version="1.0" encoding="UTF-8"?><x:worksheet xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:sheetData>` +
		sheet + `</x:sheetData></x:worksheet>`}
	in := f.write(t)
	if got := strings.Count(scannerReads(t, in), prefSSN); got != 2 {
		t.Fatalf("the scanner reads the value %d times, want 2: %q", got, scannerReads(t, in))
	}
	out := filepath.Join(t.TempDir(), "out.xlsx")
	if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, redactors.RedactionFormatPreserving); err != nil {
		t.Fatalf("RedactDocument: %v", err)
	}
	if got := zipPart(t, out, "xl/worksheets/sheet1.xml"); strings.Contains(got, prefSSN) || strings.Count(got, prefMasked) != 2 {
		t.Errorf("the copy holds the value or lacks two masked ones: %s", got)
	}
}

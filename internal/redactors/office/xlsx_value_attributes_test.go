// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

const (
	prefSSN    = "234-56-7801"
	prefMasked = "***-**-7801"
)

// #1298: a cached formula result written with attributes on <v> is placed and masked.

// onePartWorkbook is a workbook of one sheet; sheetBody holds its rows.
func onePartWorkbook(sheetBody string, matches ...detector.Match) spanFixture {
	return spanFixture{
		name: "one sheet",
		ext:  ".xlsx",
		parts: [][2]string{
			{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
				`<Default Extension="xml" ContentType="application/xml"/></Types>`},
			{"xl/worksheets/sheet1.xml", `<?xml version="1.0" encoding="UTF-8"?><worksheet ` + spanSheetNS + `><sheetData>` + sheetBody + `</sheetData></worksheet>`},
		},
		matches: matches,
	}
}

func ssnMatch() detector.Match {
	return detector.Match{Text: prefSSN, Type: "SSN", Confidence: 100, LineNumber: 1, Validator: "SSN"}
}

// A cached formula result written with an attribute on <v> is masked in the copy, the attribute and the
// space kept.
func TestFormulaResultWithAnAttributeOnVIsMasked(t *testing.T) {
	for _, tc := range []struct{ name, v, want string }{
		{"trailing space", `<v xml:space="preserve">` + prefSSN + ` </v>`, `<v xml:space="preserve">` + prefMasked + ` </v>`},
		{"leading space", `<v xml:space="preserve"> ` + prefSSN + `</v>`, `<v xml:space="preserve"> ` + prefMasked + `</v>`},
		{"attribute alone", `<v xml:space="preserve">` + prefSSN + `</v>`, `<v xml:space="preserve">` + prefMasked + `</v>`},
	} {
		for _, st := range []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving} {
			t.Run(tc.name+"/"+st.String(), func(t *testing.T) {
				f := onePartWorkbook(`<row r="2"><c r="A2" t="inlineStr"><is><t>Margaret Thompson</t></is></c>`+
					`<c r="C2" t="str"><f>"x"</f>`+tc.v+`</c></row>`, ssnMatch())
				in := f.write(t)
				if !strings.Contains(scannerReads(t, in), prefSSN) {
					t.Fatalf("the scanner does not read the value: %q", scannerReads(t, in))
				}
				out := filepath.Join(t.TempDir(), "out.xlsx")
				if _, err := NewOfficeRedactor(nil, nil).RedactDocument(in, out, f.matches, st); err != nil {
					t.Fatalf("RedactDocument: %v", err)
				}
				sheet := zipPart(t, out, "xl/worksheets/sheet1.xml")
				if strings.Contains(sheet, prefSSN) {
					t.Errorf("the value is in the copy: %s", sheet)
				}
				if st == redactors.RedactionFormatPreserving && !strings.Contains(sheet, tc.want) {
					t.Errorf("the copy lacks %s: %s", tc.want, sheet)
				}
				if strings.Contains(scannerReads(t, out), prefSSN) {
					t.Errorf("a scan of the copy reads the value again")
				}
			})
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"math/rand"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// The Asia-Pacific NATIONAL_ID cases of #1118, in their own file as cases_1115.go is. The values are
// drawn from a fixed seed until nationalid.Valid accepts them (europeValue), so no source line holds a
// label beside a value the validator would report.

func dash(sizes ...int) func(string) string {
	return func(v string) string {
		var parts []string
		for _, n := range sizes {
			parts = append(parts, v[:n])
			v = v[n:]
		}
		return strings.Join(append(parts, v), "-")
	}
}

func space(sizes ...int) func(string) string {
	return func(v string) string {
		var parts []string
		for _, n := range sizes {
			parts = append(parts, v[:n])
			v = v[n:]
		}
		return strings.Join(append(parts, v), " ")
	}
}

func init() {
	rows := []europeRow{
		{nationalid.TypeAUTFN, "TFN: ", "#########", space(3, 3)},
		{nationalid.TypeAUABN, "ABN: ", "###########", space(2, 3, 3)},
		{nationalid.TypeAUACN, "ACN: ", "#########", space(3, 3)},
		{nationalid.TypeNZIRD, "IRD number: ", "1#######", dash(2, 3)},
		{nationalid.TypeINAadhaar, "Aadhaar: ", "2###########", space(4, 4)},
		{nationalid.TypeINPAN, "PAN: ", "@@@P@####@", nil},
		{nationalid.TypeINGSTIN, "GSTIN: ", "27AAAPA####A1Z?", nil},
		{nationalid.TypeINEPIC, "EPIC: ", "@@@#######", nil},
		{nationalid.TypeSGNRIC, "NRIC: ", "S#######@", nil},
		{nationalid.TypeTWNationalID, "身分證字號：", "A1########", nil},
		{nationalid.TypeHKHKID, "HKID: ", "A######?", func(v string) string { return v[:7] + "(" + v[7:] + ")" }},
		{nationalid.TypeJPMyNumber, "My Number: ", "############", space(4, 4)},
		{nationalid.TypeKRRRN, "주민등록번호: ", "9001011######", dash(6)},
		{nationalid.TypeCNResidentID, "身份证号：", "11010119900101###?", nil},
		{nationalid.TypeTHNationalID, "Thai ID: ", "1############", dash(1, 4, 5, 2)},
		{nationalid.TypeMYMyKad, "MyKad: ", "90010101####", dash(6, 2)},
		{nationalid.TypePKCNIC, "CNIC: ", "3############", dash(5, 7)},
		{nationalid.TypeIDNIK, "NIK: ", "317101010190####", nil},
	}
	rng := rand.New(rand.NewSource(1118))
	var positives strings.Builder
	for _, r := range rows {
		positives.WriteString(r.label + europeValue(r, rng) + "\n")
	}
	Cases = append(Cases,
		Case{
			Name: "nationalid_apac",
			Description: "#1118: one labelled, valid value per Asia-Pacific NATIONAL_ID row (seed 1118, drawn at " +
				"init, none a published example), in the label and printed form its own documents use, " +
				"including native-script labels with a fullwidth colon. A scheme with a check digit reports " +
				"HIGH; the Korean RRN is HIGH with its legacy check; MY_MYKAD, PK_CNIC, ID_NIK, IN_PAN and " +
				"IN_EPIC have none and report MEDIUM 70 with a published ceiling; the ABN and ACN are on a " +
				"public register and report LOW 30.",
			Checks: []string{"NATIONAL_ID"},
			Input:  positives.String(),
		},
		Case{
			Name: "nationalid_apac_decoys",
			Description: "#1118 decoys that must stay EMPTY: a number with no label, a label with no value, " +
				"an acronym that ends a longer word, values a scheme never issues (a month 13, a province 99, a " +
				"leading zero) and masked values.",
			Checks: []string{"NATIONAL_ID"},
			Input: "Reference 123 456 782\n" +
				"The TFN is confidential\n" +
				"Japan: AAAPA0000A\n" +
				"Aadhaar: XXXX XXXX 1234\n" +
				"NRIC: S****000J\n" +
				"RRN: 901301-1000006\n" +
				"MyKad: 901301-01-0000\n" +
				"NIK: 9999999999999999\n" +
				"身份证号：990101199001010007\n" +
				"Thai ID: 0-0000-00000-00-0\n",
		},
	)
}

// The Asia-Pacific labels as a column header and as a key (#1118 and #1115, the piece both call piece 2).
// Values are drawn as above, from their own seed, so none is written in this file.
func init() {
	rng := rand.New(rand.NewSource(11182))
	v := func(typ, tmpl string, print func(string) string) string {
		return europeValue(europeRow{typ: typ, tmpl: tmpl, print: print}, rng)
	}
	sg1, sg2 := v(nationalid.TypeSGNRIC, "S#######@", nil), v(nationalid.TypeSGNRIC, "T#######@", nil)
	tfn1, tfn2 := v(nationalid.TypeAUTFN, "#########", space(3, 3)), v(nationalid.TypeAUTFN, "#########", nil)
	jp1, jp2 := v(nationalid.TypeJPMyNumber, "############", space(4, 4)), v(nationalid.TypeJPMyNumber, "############", nil)
	in1, in2 := v(nationalid.TypeINAadhaar, "2###########", space(4, 4)), v(nationalid.TypeINAadhaar, "3###########", space(4, 4))
	my1, my2 := v(nationalid.TypeMYMyKad, "90010101####", dash(6, 2)), v(nationalid.TypeMYMyKad, "85061514####", dash(6, 2))
	cn := v(nationalid.TypeCNResidentID, "11010119900101###?", nil)
	tw := v(nationalid.TypeTWNationalID, "A1########", nil)
	epic := v(nationalid.TypeINEPIC, "@@@#######", nil)
	hk := v(nationalid.TypeHKHKID, "A######?", nil)
	th := v(nationalid.TypeTHNationalID, "1############", nil)
	pan := v(nationalid.TypeINPAN, "@@@P@####@", nil)
	fin := v(nationalid.TypeSGNRIC, "F#######@", nil)
	Cases = append(Cases,
		Case{
			Name: "nationalid_apac_headers",
			Description: "#1118 / #1115 piece 2: the issue's HR-export layout with the labels in the header " +
				"row only (nric, tfn, my_number, aadhaar_no, MyKad) and none on the data rows. Each value is " +
				"reported under the type its own column names, as it is after the header and a colon: HIGH " +
				"for a checked row, MY_MYKAD at MEDIUM 70 with its ceiling.",
			Checks: []string{"NATIONAL_ID"},
			Input: "employee,nric,tfn,my_number,aadhaar_no,MyKad\n" +
				"E-0001," + sg1 + "," + tfn1 + "," + jp1 + "," + in1 + "," + my1 + "\n" +
				"E-0002," + sg2 + "," + tfn2 + "," + jp2 + "," + in2 + "," + my2 + "\n",
		},
		Case{
			Name: "nationalid_apac_keys",
			Description: "#1118 / #1115 piece 2: Asia-Pacific labels spelled as JSON, YAML or code keys, " +
				"which the label search for prose missed: the words joined by '_' or by nothing " +
				"(taxFileNumber, tax_file_number, myNumber, residentId, national_id for Taiwan, voter_id, " +
				"thaiNationalId) and a filler word joined in camelCase (nricNo, hkIdNo, aadhaarNumber). Each " +
				"is reported as the label written as prose is; IN_EPIC has no check digit (MEDIUM 70).",
			Checks: []string{"NATIONAL_ID"},
			Input: `{"taxFileNumber": "` + tfn2 + `"}` + "\n" +
				"tax_file_number: " + tfn1 + "\n" +
				`{"nricNo": "` + sg1 + `"}` + "\n" +
				`"myNumber": "` + jp2 + `"` + "\n" +
				"residentId: " + cn + "\n" +
				"national_id: " + tw + "\n" +
				"voter_id: " + epic + "\n" +
				"hkIdNo: " + hk + "\n" +
				"thaiNationalId: " + th + "\n" +
				"aadhaarNumber: " + in1 + "\n",
		},
		Case{
			Name: "nationalid_apac_header_decoys",
			Description: "#1118 / #1115 piece 2 decoys that must stay EMPTY: valid values in a table whose " +
				"headers name no row: a header that ends in a label's letters (japan over a PAN), strict " +
				"acronyms that need a written separator (fin over a FIN, epic over a voter ID), and generic " +
				"labels (tax_id over a TFN, national_id over an NRIC, which is Taiwan's label, not Singapore's).",
			Checks: []string{"NATIONAL_ID"},
			Input: "employee,japan,fin,epic,tax_id,national_id\n" +
				"E-0001," + pan + "," + fin + "," + epic + "," + tfn2 + "," + sg1 + "\n" +
				"E-0002," + pan + "," + fin + "," + epic + "," + tfn2 + "," + sg2 + "\n",
		},
	)
}

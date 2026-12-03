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

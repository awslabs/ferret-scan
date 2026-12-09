// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scorecorpus

import (
	"math/rand"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// NATIONAL_ID, Asia-Pacific rows (#1118). As cases_nationalid_europe.go: every positive is drawn from a
// fixed seed until the package's own Valid accepts it, so ground truth is the bytes planted here. The
// band is the ratchet floor: HIGH for a scheme with a check digit, MEDIUM for one with none. The ABN and
// ACN are LOW by design (public registers) and so stay out of the recall labels; the package's tests pin them.

type apacNidRow struct {
	typ   string
	label string
	tmpl  string // '#' digit, '@' upper-case letter, '?' digit or letter; the rest literal
	print func(v string) string
	band  Band
}

func apacDashes(sizes ...int) func(string) string {
	return func(v string) string {
		var parts []string
		for _, n := range sizes {
			parts = append(parts, v[:n])
			v = v[n:]
		}
		return strings.Join(append(parts, v), "-")
	}
}

func apacGroup(sizes ...int) func(string) string {
	return func(v string) string { return nidGroup(v, sizes...) }
}

var apacNidRows = []apacNidRow{
	{nationalid.TypeAUTFN, "TFN: ", "#########", apacGroup(3, 3), BandHigh},
	{nationalid.TypeNZIRD, "IRD number: ", "1#######", apacDashes(2, 3), BandHigh},
	{nationalid.TypeINAadhaar, "Aadhaar: ", "2###########", apacGroup(4, 4), BandHigh},
	{nationalid.TypeINPAN, "PAN: ", "@@@P@####@", nidSame, BandMedium},
	{nationalid.TypeINGSTIN, "GSTIN: ", "27AAAPA####A1Z?", nidSame, BandHigh},
	{nationalid.TypeSGNRIC, "NRIC: ", "S#######@", nidSame, BandHigh},
	{nationalid.TypeTWNationalID, "身分證字號：", "A1########", nidSame, BandHigh},
	{nationalid.TypeHKHKID, "HKID: ", "A######?", func(v string) string { return v[:7] + "(" + v[7:] + ")" }, BandHigh},
	{nationalid.TypeJPMyNumber, "My Number: ", "############", apacGroup(4, 4), BandHigh},
	{nationalid.TypeKRRRN, "주민등록번호: ", "9001011######", apacDashes(6), BandHigh},
	{nationalid.TypeCNResidentID, "身份证号：", "11010119900101###?", nidSame, BandHigh},
	{nationalid.TypeTHNationalID, "Thai ID: ", "1############", apacDashes(1, 4, 5, 2), BandHigh},
	{nationalid.TypeMYMyKad, "MyKad: ", "90010101####", apacDashes(6, 2), BandMedium},
	{nationalid.TypePKCNIC, "CNIC: ", "3############", apacDashes(5, 7), BandMedium},
	{nationalid.TypeIDNIK, "NIK: ", "317101010190####", nidSame, BandMedium},
}

// apacNidValue draws the row's value from rng until the package accepts it, and returns it as printed.
func apacNidValue(r apacNidRow, rng *rand.Rand) string {
	for {
		b := []byte(r.tmpl)
		for i, c := range b {
			switch c {
			case '#':
				b[i] = byte('0' + rng.Intn(10))
			case '@':
				b[i] = byte('A' + rng.Intn(26))
			case '?':
				b[i] = "0123456789ABCDEFHJKLMNPRSTUVWXY"[rng.Intn(31)]
			}
		}
		if v := string(b); nationalid.Valid(r.typ, v) {
			return r.print(v)
		}
	}
}

func init() {
	rng := rand.New(rand.NewSource(1118))
	var input strings.Builder
	var labels []Label
	for i, r := range apacNidRows {
		v := apacNidValue(r, rng)
		input.WriteString(r.label + v + "\n")
		labels = append(labels, Label{Line: i + 1, Value: v, Types: []string{r.typ}, MinBand: r.band})
	}
	Register(checkCorpus{
		Check: "NATIONAL_ID",
		Gated: []Case{
			{
				Name:   "nationalid_apac_labelled",
				Origin: "synthetic, seed 1118 (#1118)",
				Rationale: "One labelled, valid value per Asia-Pacific scheme in the printed form and the label its " +
					"own documents use, including native-script labels with a fullwidth colon. Each must be " +
					"reported, and an APAC ID in an HR export must not reach a copy in cleartext.",
				Checks:     []string{"NATIONAL_ID"},
				Input:      input.String(),
				Labels:     labels,
				Redactable: true,
			},
			{
				Name:   "nationalid_apac_decoys",
				Origin: "synthetic (#1118)",
				Rationale: "Numbers of the right length that are not an ID: no label, a label with no value, an " +
					"acronym that ends a longer word, values the scheme never issues (a month 13, a province 99, " +
					"a leading zero), masked values. Reporting any of them at MEDIUM or above trains reviewers " +
					"to ignore the check.",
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
				Negative: true,
			},
		},
	})
}

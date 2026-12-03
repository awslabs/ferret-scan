// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"math/rand"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// The European NATIONAL_ID cases of #1115. They live in their own file and append to Cases from an
// init, so corpus.go is untouched. The values are not written in this file: each is drawn from a fixed
// seed until nationalid.Valid accepts it, so no source line holds a label beside a value the validator
// would report (the self-scan reads this file; corpus.go is excluded from it, this file is not).

// europeRow is one scheme: the label as its documents print it and a template for the value
// ('#' digit, '@' upper-case letter, '?' digit or HETU letter, anything else literal).
type europeRow struct {
	typ, label, tmpl string
	print            func(v string) string
}

func europeValue(r europeRow, rng *rand.Rand) string {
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
		v := string(b)
		if !nationalid.Valid(r.typ, v) {
			continue
		}
		if r.print != nil {
			return r.print(v)
		}
		return v
	}
}

func init() {
	rows := []europeRow{
		{nationalid.TypeESDNI, "DNI: ", "########@", func(v string) string { return v[:8] + "-" + v[8:] }},
		{nationalid.TypeESNIE, "NIE: ", "X#######@", nil},
		{nationalid.TypeITCF, "Codice Fiscale: ", "@@@@@@85T10@###@", nil},
		{nationalid.TypeFIHETU, "Henkilötunnus: ", "131052-###?", nil},
		{nationalid.TypeCHAHV, "AHV-Nr.: ", "756##########", func(v string) string { return v[:3] + "." + v[3:7] + "." + v[7:11] + "." + v[11:] }},
		{nationalid.TypePLPESEL, "PESEL: ", "900101#####", nil},
		{nationalid.TypeDESteuerID, "Steuer-IdNr.: ", "6##########", func(v string) string { return v[:2] + " " + v[2:5] + " " + v[5:8] + " " + v[8:] }},
		{nationalid.TypeFRNIR, "Numéro de sécurité sociale : ", "1900575########", func(v string) string {
			return strings.Join([]string{v[:1], v[1:3], v[3:5], v[5:7], v[7:10], v[10:13], v[13:]}, " ")
		}},
		{nationalid.TypeSEPNR, "personnummer: ", "900101-####", nil},
		{nationalid.TypeNLBSN, "BSN: ", "#########", func(v string) string { return v[:4] + "." + v[4:6] + "." + v[6:] }},
		{nationalid.TypeHROIB, "OIB: ", "###########", nil},
		{nationalid.TypeDKCPR, "CPR-nr.: ", "010190-####", nil},
		{nationalid.TypeGBNINO, "National Insurance number: ", "AB######A", func(v string) string {
			return v[:2] + " " + v[2:4] + " " + v[4:6] + " " + v[6:8] + " " + v[8:]
		}},
		{nationalid.TypeBENRN, "Rijksregisternummer: ", "850730#####", func(v string) string {
			return v[:2] + "." + v[2:4] + "." + v[4:6] + "-" + v[6:9] + "." + v[9:]
		}},
		{nationalid.TypeNOFNR, "Fødselsnummer: ", "010190#####", func(v string) string { return v[:6] + " " + v[6:] }},
		{nationalid.TypeTRKimlik, "T.C. Kimlik No: ", "1##########", nil},
		{nationalid.TypeBGEGN, "ЕГН: ", "900101####", nil},
		{nationalid.TypeROCNP, "CNP: ", "1900101" + "22####", nil},
		{nationalid.TypeEEIsikukood, "Isikukood: ", "3900101####", nil},
	}
	rng := rand.New(rand.NewSource(1115))
	var positives strings.Builder
	vals := map[string]string{}
	for _, r := range rows {
		v := europeValue(r, rng)
		vals[r.typ] = v
		positives.WriteString(r.label + v + "\n")
	}
	oib := vals[nationalid.TypeHROIB]
	pesel := vals[nationalid.TypePLPESEL]
	cf := vals[nationalid.TypeITCF]
	Cases = append(Cases,
		Case{
			Name: "nationalid_europe",
			Description: "#1115: one labelled, check-digit-valid value per European NATIONAL_ID row (seed 1115, " +
				"drawn at init, none a published example), in the label and printed form its own documents use. " +
				"DK_CPR and GB_NINO have no check digit and report at MEDIUM 70 with a published ceiling; every " +
				"other row reports HIGH.",
			Checks: []string{"NATIONAL_ID"},
			Input:  positives.String(),
		},
		Case{
			Name: "nationalid_europe_decoys",
			Description: "#1115 decoys that must stay EMPTY: valid values with no label or after a word that is not " +
				"one, labels with no value, a lowercase acronym that is also a word, a float exponent after a DNI " +
				"shape, a National Insurance prefix HMRC never issues, impossible birth dates and a value glued to " +
				"a longer number.",
			Checks: []string{"NATIONAL_ID"},
			Input: "order " + pesel + "\n" +
				"build " + oib + " finished\n" +
				"the cf " + cf + " tag\n" +
				"Der Steuer-IdNr. ist vertraulich\n" +
				"PESEL jest wymagany\n" +
				"DNI: 12345678E+12\n" +
				"NINO: QQ123456C\n" +
				"PESEL: 44131401359\n" +
				"CPR: 310290-1234\n" +
				"OIB: " + oib + "7\n" +
				"PESEL: " + pesel + "-1234\n",
		},
	)
}

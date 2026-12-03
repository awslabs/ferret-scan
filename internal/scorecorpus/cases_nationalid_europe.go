// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scorecorpus

import (
	"math/rand"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// NATIONAL_ID, European rows (#1115). Every positive is a synthetic value drawn from a fixed seed
// until the package's own Valid accepts it, so ground truth is the bytes planted here, never what the
// scanner reports; none is a real person's number. A label's band is the ratchet floor: HIGH for a
// scheme with a check digit, MEDIUM for DK_CPR and GB_NINO, which have none.

type nidRow struct {
	typ    string
	label  string
	tmpl   string // '#' digit, '@' upper-case letter, '?' digit or hetu letter; the rest literal
	print  func(v string) string
	capped bool // no check digit: MEDIUM
}

func nidGroup(v string, sizes ...int) string {
	var parts []string
	for _, n := range sizes {
		parts = append(parts, v[:n])
		v = v[n:]
	}
	return strings.Join(append(parts, v), " ")
}

func nidSame(v string) string { return v }

var nidRows = []nidRow{
	{nationalid.TypeESDNI, "DNI: ", "########@", func(v string) string { return v[:8] + "-" + v[8:] }, false},
	{nationalid.TypeESNIE, "NIE: ", "X#######@", nidSame, false},
	{nationalid.TypeITCF, "Codice Fiscale: ", "@@@@@@85T10@###@", nidSame, false},
	{nationalid.TypeFIHETU, "Henkilötunnus: ", "131052-###?", nidSame, false},
	{nationalid.TypeCHAHV, "AHV-Nr.: ", "756##########", func(v string) string { return v[:3] + "." + v[3:7] + "." + v[7:11] + "." + v[11:] }, false},
	{nationalid.TypePLPESEL, "PESEL: ", "900101#####", nidSame, false},
	{nationalid.TypeDESteuerID, "Steuer-IdNr.: ", "6##########", func(v string) string { return nidGroup(v, 2, 3, 3) }, false},
	{nationalid.TypeFRNIR, "Numéro de sécurité sociale : ", "1900575########", func(v string) string { return nidGroup(v, 1, 2, 2, 2, 3, 3) }, false},
	{nationalid.TypeSEPNR, "personnummer: ", "900101-####", nidSame, false},
	{nationalid.TypeNLBSN, "BSN: ", "#########", func(v string) string { return v[:4] + "." + v[4:6] + "." + v[6:] }, false},
	{nationalid.TypeHROIB, "OIB: ", "###########", nidSame, false},
	{nationalid.TypeDKCPR, "CPR-nr.: ", "010190-####", nidSame, true},
	{nationalid.TypeGBNINO, "National Insurance number: ", "AB######A", func(v string) string { return nidGroup(v, 2, 2, 2, 2) }, true},
	{nationalid.TypeBENRN, "Rijksregisternummer: ", "850730#####", func(v string) string { return v[:2] + "." + v[2:4] + "." + v[4:6] + "-" + v[6:9] + "." + v[9:] }, false},
	{nationalid.TypeNOFNR, "Fødselsnummer: ", "010190#####", func(v string) string { return v[:6] + " " + v[6:] }, false},
	{nationalid.TypeTRKimlik, "T.C. Kimlik No: ", "1##########", nidSame, false},
	{nationalid.TypeBGEGN, "ЕГН: ", "900101####", nidSame, false},
	{nationalid.TypeROCNP, "CNP: ", "190010122####", nidSame, false},
	{nationalid.TypeEEIsikukood, "Isikukood: ", "3900101####", nidSame, false},
}

// nidValue draws the row's value from rng until the package accepts it, and returns it as printed.
func nidValue(r nidRow, rng *rand.Rand) string {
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
		if strings.Contains(v, "-") {
			return v // the hyphen is part of the printed form (HETU, personnummer, CPR)
		}
		return r.print(v)
	}
}

func init() {
	rng := rand.New(rand.NewSource(1115))
	var input strings.Builder
	var labels []Label
	for i, r := range nidRows {
		v := nidValue(r, rng)
		input.WriteString(r.label + v + "\n")
		band := BandHigh
		if r.capped {
			band = BandMedium
		}
		labels = append(labels, Label{Line: i + 1, Value: v, Types: []string{r.typ}, MinBand: band})
	}
	// A second document in running text and JSON, three rows, each under its other spelling.
	rng2 := rand.New(rand.NewSource(11150))
	pesel, bsn, cf := nidValue(nidRows[5], rng2), nidValue(nidRows[9], rng2), nidValue(nidRows[2], rng2)
	prose := "Pracownik, numer PESEL " + pesel + ", zatrudniony w 2020.\n" +
		"{\"bsn\": \"" + bsn + "\"}\n" +
		"Cliente: C.F. " + cf + " fattura 12\n"
	Register(checkCorpus{
		Check: "NATIONAL_ID",
		Gated: []Case{
			{
				Name:   "nationalid_europe_labelled",
				Origin: "synthetic, seed 1115 (#1115)",
				Rationale: "One labelled, check-digit-valid value per European scheme, in the printed form and the " +
					"local-language label its own documents use. Each must be reported, and a European ID in a " +
					"payroll or onboarding file must not reach a copy in cleartext.",
				Checks:     []string{"NATIONAL_ID"},
				Input:      input.String(),
				Labels:     labels,
				Redactable: true,
			},
			{
				Name:   "nationalid_europe_prose_and_json",
				Origin: "synthetic, seed 11150 (#1115)",
				Rationale: "The same schemes in a Polish sentence, a JSON key and an Italian invoice line: the label " +
					"may sit in running text, with a filler word or an abbreviation with dots.",
				Checks: []string{"NATIONAL_ID"},
				Input:  prose,
				Labels: []Label{
					{Line: 1, Value: pesel, Types: []string{nationalid.TypePLPESEL}, MinBand: BandHigh},
					{Line: 2, Value: bsn, Types: []string{nationalid.TypeNLBSN}, MinBand: BandHigh},
					{Line: 3, Value: cf, Types: []string{nationalid.TypeITCF}, MinBand: BandHigh},
				},
				Redactable: true,
			},
			{
				Name:   "nationalid_europe_decoys",
				Origin: "synthetic, seed 1115 (#1115)",
				Rationale: "Values of the right length and even of a valid check digit that are not an ID: no label, a " +
					"label with no value, a float exponent after a DNI shape, a prefix HMRC never issues, an " +
					"impossible birth date, a lowercase acronym that is also a word. Reporting any of them at " +
					"MEDIUM or above trains reviewers to ignore the check.",
				Checks: []string{"NATIONAL_ID"},
				Input: func() string {
					rng := rand.New(rand.NewSource(7))
					pe := nidValue(nidRows[5], rng)
					oi := nidValue(nidRows[10], rng)
					cfv := nidValue(nidRows[2], rng)
					return "order " + pe + "\n" +
						"build " + oi + " finished\n" +
						"the cf " + cfv + " tag\n" +
						"Der Steuer-IdNr. ist vertraulich\n" +
						"DNI: 12345678E+12\n" +
						"NINO: QQ123456C\n" +
						"PESEL: 44131401359\n" +
						"CPR: 310290-1234\n" +
						"1900575123456789 reference\n"
				}(),
				Negative: true,
			},
		},
	})
}

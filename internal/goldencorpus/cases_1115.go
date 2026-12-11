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

// The European labels as a column header and as a key (#1115 and #1118, the piece both call piece 2).
// Values are drawn as above, from their own seed, so none is written in this file.
func init() {
	rng := rand.New(rand.NewSource(11152))
	v := func(typ, tmpl string) string { return europeValue(europeRow{typ: typ, tmpl: tmpl}, rng) }
	pl1, pl2 := v(nationalid.TypePLPESEL, "900101#####"), v(nationalid.TypePLPESEL, "850615#####")
	de1, de2 := v(nationalid.TypeDESteuerID, "6##########"), v(nationalid.TypeDESteuerID, "5##########")
	cf1, cf2 := v(nationalid.TypeITCF, "@@@@@@85T10@###@"), v(nationalid.TypeITCF, "@@@@@@90A01@###@")
	bsn1, bsn2 := v(nationalid.TypeNLBSN, "#########"), v(nationalid.TypeNLBSN, "#########")
	cpr1, cpr2 := v(nationalid.TypeDKCPR, "010190-####"), v(nationalid.TypeDKCPR, "150385-####")
	nino := v(nationalid.TypeGBNINO, "AB######A")
	tr := v(nationalid.TypeTRKimlik, "1##########")
	ahv := v(nationalid.TypeCHAHV, "756##########")
	Cases = append(Cases,
		Case{
			Name: "nationalid_europe_headers",
			Description: "#1115 / #1118 piece 2: a CSV whose header row carries the labels (pesel, steuer_id, " +
				"codiceFiscale, BSN Nr, cpr) and whose data rows carry none. Each value is reported under the " +
				"type its own column names, as it is after the header and a colon: HIGH for a checked row, " +
				"DK_CPR at MEDIUM 70 with its ceiling. A value that also fits another row's shape is not that " +
				"row's type, because its column does not name it.",
			Checks: []string{"NATIONAL_ID"},
			Input: "record,pesel,steuer_id,codiceFiscale,BSN Nr,cpr\n" +
				"1," + pl1 + "," + de1 + "," + cf1 + "," + bsn1 + "," + cpr1 + "\n" +
				"2," + pl2 + "," + de2 + "," + cf2 + "," + bsn2 + "," + cpr2 + "\n",
		},
		Case{
			Name: "nationalid_europe_keys",
			Description: "#1115 / #1118 piece 2: European labels spelled as JSON, YAML or code keys, which " +
				"the label search for prose missed: the words joined by '_' or by nothing (codice_fiscale, " +
				"codiceFiscale, steuer_id, steuerIdNr, nationalInsuranceNumber), a label ending a camelCase " +
				"key (employeePesel, numeroAvs) and a filler word joined in camelCase (peselNumber, cprNummer, " +
				"tcKimlikNo). Each is reported as the label written as prose is.",
			Checks: []string{"NATIONAL_ID"},
			Input: `{"steuerIdNr": "` + de1 + `"}` + "\n" +
				"steuer_id=" + de2 + "\n" +
				"peselNumber: " + pl1 + "\n" +
				`"employeePesel": "` + pl2 + `",` + "\n" +
				"codice_fiscale: " + cf1 + "\n" +
				`{"codiceFiscale": "` + cf2 + `"}` + "\n" +
				"cprNummer: " + cpr1 + "\n" +
				"nationalInsuranceNumber: " + nino + "\n" +
				"tcKimlikNo: " + tr + "\n" +
				"numeroAvs: " + ahv + "\n",
		},
		Case{
			Name: "nationalid_europe_header_decoys",
			Description: "#1115 / #1118 piece 2 decoys that must stay EMPTY: valid values in a table whose " +
				"headers name no European row: a plural (pesels), an unrelated column (order_no), generic " +
				"labels (national_id over a PESEL, tax_id over a Steuer-ID) and a label followed by a word " +
				"that is not filler (pesel_hash).",
			Checks: []string{"NATIONAL_ID"},
			Input: "record,pesels,order_no,national_id,tax_id,pesel_hash\n" +
				"1," + pl1 + "," + pl2 + "," + pl1 + "," + de1 + "," + pl2 + "\n" +
				"2," + pl2 + "," + pl1 + "," + pl2 + "," + de2 + "," + pl1 + "\n",
		},
	)
}

// Chile's RUN in keys and column names, where "run" is an everyday word (#1217 review): neither new path
// reads it. Every value passes the RUT check digit, drawn as above from its own seed, and the rut
// controls beside them are reported, so these goldens show the label refused, not the value.
func init() {
	rng := rand.New(rand.NewSource(11153))
	v := func() string { return europeValue(europeRow{typ: nationalid.TypeCLRUT, tmpl: "1########"}, rng) }
	r1, r2, r3, r4, r5, r6 := v(), v(), v(), v(), v(), v()
	Cases = append(Cases,
		Case{
			Name: "nationalid_word_label_keys",
			Description: "#1115 / #1118 piece 2: keys that end in the everyday word run (lastRun, dryRun, " +
				"testRun, lastRunNumber, employeeRUN) over values that pass the RUT check digit report " +
				"nothing: a key spelling does not read a label that is an everyday word. The controls, the " +
				"key clienteRut and an inline RUT label, report CL_RUT HIGH.",
			Checks: []string{"NATIONAL_ID"},
			Input: `{"job": "nightly", "lastRun": ` + r1 + `, "ok": true}` + "\n" +
				"dryRun: " + r2 + "\n" +
				"testRun=" + r3 + "\n" +
				`"lastRunNumber": "` + r4 + `"` + "\n" +
				"employeeRUN " + r5 + "\n" +
				`{"clienteRut": "` + r6 + `"}` + "\n" +
				"RUT: " + r1 + "\n",
		},
		Case{
			Name: "nationalid_word_label_headers",
			Description: "#1115 / #1118 piece 2: a table whose run, test run and lastRun columns hold values " +
				"that pass the RUT check digit reports nothing in them, since a column named by an everyday " +
				"word names no type; its rut column reports CL_RUT HIGH.",
			Checks: []string{"NATIONAL_ID"},
			Input: "id,run,test run,lastRun,rut\n" +
				"1," + r1 + "," + r2 + "," + r3 + "," + r4 + "\n" +
				"2," + r5 + "," + r6 + "," + r1 + "," + r2 + "\n",
		},
	)
}

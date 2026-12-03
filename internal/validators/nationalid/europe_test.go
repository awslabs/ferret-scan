// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid_test

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/replacement"
	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// The European rows (#1115). Values are published examples (the first table), or built at test time
// from a template and the package's own Valid, so no source line holds a label beside a value the
// validator would report except the published ones, and those sit in a _test.go file, which the
// self-scan reads for SECRETS only.

// published are check-digit-valid examples taken from each scheme's public documentation (Wikipedia
// and the issuing authority's page for each): they pin the algorithm to its published arithmetic.
// NO_FNR has no published example here: its weights are checked by TestEuropeanSelfConsistency only.
var published = []struct{ typ, value string }{
	{nationalid.TypePLPESEL, "44051401359"},
	{nationalid.TypeNLBSN, "111222333"},
	{nationalid.TypeESDNI, "12345678Z"},
	{nationalid.TypeESNIE, "X1234567L"},
	{nationalid.TypeHROIB, "69435151530"},
	{nationalid.TypeITCF, "RSSMRA85T10A562S"},
	{nationalid.TypeFIHETU, "131052-308T"},
	{nationalid.TypeCHAHV, "756.1234.5678.97"},
	{nationalid.TypeDESteuerID, "65929970489"},
	{nationalid.TypeFRNIR, "184127645108946"},
	{nationalid.TypeSEPNR, "811218-9876"},
	{nationalid.TypeTRKimlik, "10000000146"},
	{nationalid.TypeBENRN, "85.07.30-033.28"},
	{nationalid.TypeBGEGN, "7523169263"},
	{nationalid.TypeEEIsikukood, "37605030299"},
	{nationalid.TypeGBNINO, "AB123456C"},
}

func TestEuropeanPublishedExamples(t *testing.T) {
	for _, p := range published {
		if !nationalid.Valid(p.typ, p.value) {
			t.Errorf("%s: published example %q is not valid", p.typ, p.value)
		}
		// Every other European type refuses it unless its own algorithm happens to accept the
		// digits too; a single-digit change must never keep a checksummed value valid.
		if p.typ == nationalid.TypeGBNINO || p.typ == nationalid.TypeEEIsikukood {
			// GB_NINO has no check digit. EE_ISIKUKOOD's second pass of weights replaces the first when
			// the first remainder is 10, so one changed digit can land on a value that passes: its blind
			// spot is the scheme's, not the code's.
			continue
		}
		b := []byte(p.value)
		for i, c := range b {
			if c < '0' || c > '9' {
				continue
			}
			for d := byte('0'); d <= '9'; d++ {
				if d == c {
					continue
				}
				m := append([]byte(nil), b...)
				m[i] = d
				if nationalid.Valid(p.typ, string(m)) {
					t.Errorf("%s: %q with digit %d changed to %c is still valid", p.typ, p.value, i, d)
				}
			}
		}
	}
}

// rowSpec drives one row's generated matrix.
type rowSpec struct {
	typ string
	// tmpl: '#' random digit, '@' random upper-case letter, '?' random digit or letter, anything
	// else literal. The value is redrawn until Valid.
	tmpl string
	// label is the local-language label printed before the value.
	label string
	// print writes the generated canonical value in its display form.
	print func(v string) string
	// capped marks a row with no check digit.
	capped bool
}

func group(v string, sizes ...int) string {
	var parts []string
	for _, n := range sizes {
		parts = append(parts, v[:n])
		v = v[n:]
	}
	return strings.Join(append(parts, v), " ")
}

func same(v string) string { return v }

var rows = []rowSpec{
	{nationalid.TypeESDNI, "########@", "DNI: ", func(v string) string { return "" }, false}, // replaced below
	{nationalid.TypeESNIE, "X#######@", "NIE: ", same, false},
	{nationalid.TypeITCF, "@@@@@@85T10@###@", "Codice Fiscale: ", same, false},
	{nationalid.TypeFIHETU, "131052-###?", "Henkilötunnus: ", same, false},
	{nationalid.TypeCHAHV, "756##########", "AHV-Nr.: ", func(v string) string { return v[:3] + "." + v[3:7] + "." + v[7:11] + "." + v[11:] }, false},
	{nationalid.TypePLPESEL, "900101#####", "PESEL: ", same, false},
	{nationalid.TypeDESteuerID, "6##########", "Steuer-IdNr.: ", func(v string) string { return group(v, 2, 3, 3) }, false},
	{nationalid.TypeFRNIR, "1900575########", "numéro de sécurité sociale : ", func(v string) string { return group(v, 1, 2, 2, 2, 3, 3) }, false},
	{nationalid.TypeSEPNR, "900101-####", "personnummer: ", same, false},
	{nationalid.TypeNLBSN, "#########", "BSN: ", func(v string) string { return v[:4] + "." + v[4:6] + "." + v[6:] }, false},
	{nationalid.TypeHROIB, "###########", "OIB: ", same, false},
	{nationalid.TypeDKCPR, "010190-####", "CPR-nr.: ", same, true},
	{nationalid.TypeGBNINO, "AB######A", "National Insurance number: ", func(v string) string { return group(v, 2, 2, 2, 2) }, true},
	{nationalid.TypeBENRN, "850730#####", "Rijksregisternummer: ", func(v string) string { return v[:2] + "." + v[2:4] + "." + v[4:6] + "-" + v[6:9] + "." + v[9:] }, false},
	{nationalid.TypeNOFNR, "010190#####", "Fødselsnummer: ", func(v string) string { return v[:6] + " " + v[6:] }, false},
	{nationalid.TypeTRKimlik, "1##########", "T.C. Kimlik No: ", same, false},
	{nationalid.TypeBGEGN, "900101####", "ЕГН: ", same, false},
	{nationalid.TypeROCNP, "190010122####", "CNP: ", same, false},
	{nationalid.TypeEEIsikukood, "3900101####", "isikukood: ", same, false},
}

func init() {
	// The DNI prints with a hyphen before its letter.
	rows[0].print = func(v string) string { return v[:8] + "-" + v[8:] }
}

// gen draws values for a row from rng until one is Valid. The spaces and dots of a display form
// are written by print; tmpl names the value as the validator reads it (hyphens included).
func (r rowSpec) gen(t *testing.T, rng *rand.Rand) string {
	t.Helper()
	for tries := 0; tries < 100000; tries++ {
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
		if nationalid.Valid(r.typ, string(b)) {
			return string(b)
		}
	}
	t.Fatalf("%s: no valid value from template %q", r.typ, r.tmpl)
	return ""
}

func scanOne(t *testing.T, line string) []detector.Match {
	t.Helper()
	ms, err := nationalid.NewValidator().ValidateContent(line, "x.txt")
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// TestEuropeanSeededMatrix: 40 generated values per row. Under its own label every value is reported
// as its type (95 or 90 when the scheme has a check digit; 70 and a published ceiling when it has
// none); with no label none is; a labelled value whose check digit fails is LOW with
// checksum_valid=false; and under another row's label it is not that row's type.
func TestEuropeanSeededMatrix(t *testing.T) {
	rng := rand.New(rand.NewSource(1115))
	if len(rows) != len(nationalid.Types)-6-len(apacRows) {
		t.Fatalf("matrix covers %d rows, the package has %d European types", len(rows), len(nationalid.Types)-6-len(apacRows))
	}
	for _, r := range rows {
		r := r
		t.Run(r.typ, func(t *testing.T) {
			for i := 0; i < 40; i++ {
				v := r.gen(t, rng)
				printed := r.print(strings.ReplaceAll(strings.ReplaceAll(v, "-", ""), " ", ""))
				if strings.Contains(v, "-") && r.typ != nationalid.TypeBENRN {
					printed = v // the sign and hyphen belong to the printed form (HETU, personnummer, CPR)
				}
				ms := scanOne(t, r.label+printed)
				if len(ms) != 1 || ms[0].Type != r.typ || ms[0].Text != printed {
					t.Fatalf("labelled %q: got %v", r.label+printed, summarize(ms))
				}
				m := ms[0]
				if r.capped {
					if m.Confidence != 70 || m.Metadata["confidence_ceiling"] != 70.0 {
						t.Fatalf("%s: capped row at %v, metadata %v", r.typ, m.Confidence, m.Metadata)
					}
				} else if m.Confidence < 90 || m.Metadata["check_digit_valid"] != true {
					t.Fatalf("%s: checked row at %v, metadata %v", r.typ, m.Confidence, m.Metadata)
				}
				if m.Metadata["country"] != r.typ[:2] {
					t.Fatalf("%s: country %v", r.typ, m.Metadata["country"])
				}
				if got := scanOne(t, "Ref "+printed); len(got) != 0 {
					t.Fatalf("unlabelled %q reported: %v", printed, summarize(got))
				}
				if r.capped {
					continue
				}
				// Replace the last symbol with every other one: each candidate that is not Valid is
				// either dropped (its shape fails) or reported at LOW 40 with checksum_valid=false,
				// never above; and at least one candidate is reported, so the branch is not vacuous.
				reported := 0
				for _, c := range "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
					cand := printed[:len(printed)-1] + string(c)
					if cand == printed || nationalid.Valid(r.typ, strings.NewReplacer(" ", "", ".", "", "-", "").Replace(cand)) {
						continue
					}
					for _, m := range scanOne(t, r.label+cand) {
						if m.Type != r.typ {
							continue
						}
						reported++
						if m.Confidence != 40 || m.Metadata["checksum_valid"] != false || m.Metadata["confidence_ceiling"] != 40.0 {
							t.Fatalf("check-failing %q: %v %v", r.label+cand, m.Confidence, m.Metadata)
						}
					}
				}
				if reported == 0 {
					t.Fatalf("%s: no check-failing variant of %q was reported at LOW", r.typ, printed)
				}
			}
		})
	}
}

func summarize(ms []detector.Match) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Type+" "+m.Text)
	}
	return out
}

// TestEuropeanLabelForms: the labels each row accepts, in the local language, with the separators and
// filler words a real document uses. Values are built from the matrix generator.
func TestEuropeanLabelForms(t *testing.T) {
	rng := rand.New(rand.NewSource(11150))
	byType := map[string]rowSpec{}
	for _, r := range rows {
		byType[r.typ] = r
	}
	cases := []struct{ typ, label string }{
		{nationalid.TypeESDNI, "DNI "}, {nationalid.TypeESDNI, "NIF: "}, {nationalid.TypeESDNI, "Documento Nacional de Identidad nº "},
		{nationalid.TypeESNIE, "NIE "}, {nationalid.TypeESNIE, "Número de Identidad de Extranjero: "},
		{nationalid.TypeITCF, "C.F.: "}, {nationalid.TypeITCF, "CF "}, {nationalid.TypeITCF, "Codice fiscale: "},
		{nationalid.TypeFIHETU, "HETU: "}, {nationalid.TypeFIHETU, "Henkilötunnus "},
		{nationalid.TypeCHAHV, "AHV-Nummer: "}, {nationalid.TypeCHAHV, "No AVS "}, {nationalid.TypeCHAHV, "AVS: "},
		{nationalid.TypePLPESEL, "PESEL "}, {nationalid.TypePLPESEL, "numer PESEL: "},
		{nationalid.TypeDESteuerID, "Steueridentifikationsnummer: "}, {nationalid.TypeDESteuerID, "Steuer-ID: "}, {nationalid.TypeDESteuerID, "IdNr. "},
		{nationalid.TypeFRNIR, "NIR : "}, {nationalid.TypeFRNIR, "Numéro de sécurité sociale "}, {nationalid.TypeFRNIR, "N° INSEE : "},
		{nationalid.TypeSEPNR, "Personnummer: "}, {nationalid.TypeSEPNR, "Samordningsnummer "}, {nationalid.TypeSEPNR, "PNR: "},
		{nationalid.TypeNLBSN, "Burgerservicenummer: "}, {nationalid.TypeNLBSN, "BSN nummer "}, {nationalid.TypeNLBSN, "sofinummer: "},
		{nationalid.TypeHROIB, "OIB "}, {nationalid.TypeHROIB, "Osobni identifikacijski broj: "},
		{nationalid.TypeDKCPR, "CPR "}, {nationalid.TypeDKCPR, "CPR-nummer: "},
		{nationalid.TypeGBNINO, "NINO: "}, {nationalid.TypeGBNINO, "NI number "}, {nationalid.TypeGBNINO, "National Insurance No. "},
		{nationalid.TypeBENRN, "Numéro de registre national : "}, {nationalid.TypeBENRN, "RRN "},
		{nationalid.TypeNOFNR, "Fødselsnr. "}, {nationalid.TypeNOFNR, "FNR: "}, {nationalid.TypeNOFNR, "D-nummer: "},
		{nationalid.TypeTRKimlik, "TC Kimlik No: "}, {nationalid.TypeTRKimlik, "Kimlik Numarası: "}, {nationalid.TypeTRKimlik, "TCKN "},
		{nationalid.TypeBGEGN, "EGN "}, {nationalid.TypeBGEGN, "ЕГН: "}, {nationalid.TypeBGEGN, "Единен граждански номер: "},
		{nationalid.TypeROCNP, "Cod numeric personal: "}, {nationalid.TypeROCNP, "CNP "},
		{nationalid.TypeEEIsikukood, "Isikukood: "},
	}
	for _, c := range cases {
		r := byType[c.typ]
		v := r.gen(t, rng)
		printed := r.print(strings.ReplaceAll(strings.ReplaceAll(v, "-", ""), " ", ""))
		if strings.Contains(v, "-") && c.typ != nationalid.TypeBENRN {
			printed = v
		}
		got := scanOne(t, "Employee data. "+c.label+printed+" end")
		if len(got) != 1 || got[0].Type != c.typ || got[0].Text != printed {
			t.Errorf("%q + %q: got %v", c.label, printed, summarize(got))
		}
	}
}

// TestEuropeanDecoys: values that must report nothing, even beside a label.
func TestEuropeanDecoys(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	byType := map[string]rowSpec{}
	for _, r := range rows {
		byType[r.typ] = r
	}
	dni := byType[nationalid.TypeESDNI].gen(t, rng)
	cf := byType[nationalid.TypeITCF].gen(t, rng)
	pesel := byType[nationalid.TypePLPESEL].gen(t, rng)
	oib := byType[nationalid.TypeHROIB].gen(t, rng)
	nino := byType[nationalid.TypeGBNINO].gen(t, rng)
	lines := []string{
		// a label with no value, a value after a word that is not a label, a lowercase acronym with no colon
		"Der Steuer-IdNr. ist vertraulich", "PESEL jest wymagany", "order " + pesel, "pesel " + pesel + "0",
		"the cf " + cf + " tag", "rc " + pesel, "math.sin(" + oib + ")",
		// glued to a letter or a longer number
		"OIB: x" + oib, "OIB: " + oib + "7", "OIB: " + oib + ".5", "PESEL: " + pesel + "-1234",
		// float exponents and GUID fragments after a DNI shape
		"DNI: " + dni[:8] + "E+12", "DNI: " + dni[:8] + "E-3 mm", "NIE: X0000010C-0000-0000-0000",
		// prefixes HMRC never issues, a state-less sentence
		"NINO: QQ" + nino[2:], "NINO: GB" + nino[2:], "NINO: BG" + nino[2:], "NINO: AB123456E",
		// a wrong letter that exists in no table, an impossible date
		"DNI: 12345678I", "Codice Fiscale: RSSMRA85Z10A562S", "PESEL: 44131401359", "OIB: 00000000000",
		"CPR: 310290-1234", "CPR: 011390-1234", "personnummer: 901301-1234", "BSN: 000000000",
		"Steuer-IdNr.: 11111111111", "Steuer-IdNr.: 01234567890", "NIR: 084127645108946",
	}
	for _, l := range lines {
		if got := scanOne(t, l); len(got) != 0 {
			t.Errorf("%q reported %v", l, summarize(got))
		}
	}
}

// TestEuropeanRowsDoNotCrossLabels: a value printed under another row's label is only ever reported as
// the type that label names (a same-length row, such as PESEL and OIB, is told apart by its label).
func TestEuropeanRowsDoNotCrossLabels(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	byType := map[string]rowSpec{}
	for _, r := range rows {
		byType[r.typ] = r
	}
	for _, a := range rows {
		v := a.gen(t, rng)
		for _, b := range rows {
			if a.typ == b.typ {
				continue
			}
			for _, m := range scanOne(t, b.label+v) {
				if m.Type != b.typ {
					t.Errorf("%q reported as %s", b.label+v, m.Type)
				}
			}
		}
	}
}

// TestEuropeanRedaction: under every strategy no symbol of the value survives; format_preserving and
// synthetic keep the separators; a synthetic copy fails the SHAPE of its type (so a labelled copy is
// not even reported at LOW) and re-scans clean; 300 draws per type.
func TestEuropeanRedaction(t *testing.T) {
	rng := rand.New(rand.NewSource(1116))
	for _, r := range rows {
		v := r.gen(t, rng)
		printed := r.print(strings.ReplaceAll(strings.ReplaceAll(v, "-", ""), " ", ""))
		if strings.Contains(v, "-") && r.typ != nationalid.TypeBENRN {
			printed = v
		}
		simple, err := replacement.Generate(printed, r.typ, redactors.RedactionSimple, nil)
		if err != nil || simple != "["+r.typ+"-REDACTED]" {
			t.Errorf("%s simple: %q %v", r.typ, simple, err)
		}
		fp, err := replacement.Generate(printed, r.typ, redactors.RedactionFormatPreserving, nil)
		if err != nil || len(fp) != len(printed) {
			t.Fatalf("%s format_preserving: %q %v", r.typ, fp, err)
		}
		for i := 0; i < len(printed); i++ {
			if isAlnum(printed[i]) && fp[i] != '*' || !isAlnum(printed[i]) && fp[i] != printed[i] {
				t.Errorf("%s format_preserving %q -> %q at byte %d", r.typ, printed, fp, i)
				break
			}
		}
		scope := redactors.NewSyntheticScope()
		for n := 0; n < 300; n++ {
			syn, err := replacement.Generate(printed, r.typ, redactors.RedactionSynthetic, redactors.NewSyntheticScope())
			if err != nil || len(syn) != len(printed) {
				t.Fatalf("%s synthetic %q -> %q: %v", r.typ, printed, syn, err)
			}
			for i := 0; i < len(printed); i++ {
				if isAlnum(printed[i]) != isAlnum(syn[i]) || !isAlnum(printed[i]) && syn[i] != printed[i] {
					t.Fatalf("%s synthetic %q -> %q: shape changed at byte %d", r.typ, printed, syn, i)
				}
			}
			if nationalid.Valid(r.typ, syn) {
				t.Fatalf("%s synthetic %q -> %q is a valid value", r.typ, printed, syn)
			}
			if got := scanOne(t, r.label+syn); len(got) != 0 {
				t.Fatalf("%s synthetic %q re-detects: %v", r.typ, syn, summarize(got))
			}
		}
		a, _ := replacement.Generate(printed, r.typ, redactors.RedactionSynthetic, scope)
		bare := strings.Map(func(c rune) rune {
			if c < 0x80 && isAlnum(byte(c)) {
				return c
			}
			return -1
		}, printed)
		b, _ := replacement.Generate(bare, r.typ, redactors.RedactionSynthetic, scope)
		if nationalid.Key(a) != nationalid.Key(b) {
			t.Errorf("%s: %q and %q took different replacements %q, %q", r.typ, printed, bare, a, b)
		}
	}
}

// TestEuropeanTableIsComplete: every European type has a country, labels and a help pattern, and the
// type list has no duplicate.
func TestEuropeanTableIsComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, typ := range nationalid.Types {
		if seen[typ] {
			t.Errorf("duplicate type %s", typ)
		}
		seen[typ] = true
		if !nationalid.IsType(typ) {
			t.Errorf("IsType(%q) is false", typ)
		}
	}
	info := nationalid.NewValidator().GetCheckInfo()
	help := strings.Join(info.Patterns, "\n")
	for _, typ := range nationalid.Types {
		if !strings.Contains(help, typ+":") {
			t.Errorf("%s has no help pattern", typ)
		}
	}
	if nationalid.IsType("SSN") {
		t.Error("IsType accepted SSN")
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid_test

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/replacement"
	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// The Asia-Pacific rows (#1118). Values are published examples (the first table) or built at test
// time from a template and the package's own Valid, as the European rows do (europe_test.go).

// kind is how a row scores.
type kind int

const (
	checked  kind = iota // a check digit: valid is HIGH, a failing one is LOW 40 with checksum_valid=false
	noCheck              // no check digit: MEDIUM 70, ceiling 70
	register             // a public register (ABN, ACN, a company's GSTIN): LOW 30 either way
	soft                 // a legacy check (KR RRN): valid is HIGH, a failing one MEDIUM 70
)

type apacRow struct {
	rowSpec
	kind kind
}

func apacOf(typ, tmpl, label string, print func(string) string, k kind) apacRow {
	return apacRow{rowSpec{typ: typ, tmpl: tmpl, label: label, print: print}, k}
}

func dashes(sizes ...int) func(string) string {
	return func(v string) string {
		var parts []string
		for _, n := range sizes {
			parts = append(parts, v[:n])
			v = v[n:]
		}
		return strings.Join(append(parts, v), "-")
	}
}

var apacRows = []apacRow{
	apacOf(nationalid.TypeAUTFN, "#########", "TFN: ", func(v string) string { return group(v, 3, 3) }, checked),
	apacOf(nationalid.TypeAUABN, "###########", "ABN: ", func(v string) string { return group(v, 2, 3, 3) }, register),
	apacOf(nationalid.TypeAUACN, "#########", "ACN: ", func(v string) string { return group(v, 3, 3) }, register),
	apacOf(nationalid.TypeNZIRD, "1#######", "IRD number: ", dashes(2, 3), checked),
	apacOf(nationalid.TypeINAadhaar, "2###########", "Aadhaar: ", func(v string) string { return group(v, 4, 4) }, checked),
	apacOf(nationalid.TypeINPAN, "@@@P@####@", "PAN: ", same, noCheck),
	apacOf(nationalid.TypeINGSTIN, "27AAAPA####A1Z?", "GSTIN: ", same, checked),
	apacOf(nationalid.TypeINEPIC, "@@@#######", "EPIC: ", same, noCheck),
	apacOf(nationalid.TypeSGNRIC, "S#######@", "NRIC: ", same, checked),
	apacOf(nationalid.TypeTWNationalID, "A1########", "身分證字號：", same, checked),
	apacOf(nationalid.TypeHKHKID, "A######?", "HKID: ", func(v string) string { return v[:7] + "(" + v[7:] + ")" }, checked),
	apacOf(nationalid.TypeJPMyNumber, "############", "My Number: ", func(v string) string { return group(v, 4, 4) }, checked),
	apacOf(nationalid.TypeKRRRN, "9001011######", "RRN: ", dashes(6), soft),
	apacOf(nationalid.TypeCNResidentID, "11010119900101###?", "身份证号：", same, checked),
	apacOf(nationalid.TypeTHNationalID, "1############", "Thai ID: ", dashes(1, 4, 5, 2), checked),
	apacOf(nationalid.TypeMYMyKad, "90010101####", "MyKad: ", dashes(6, 2), noCheck),
	apacOf(nationalid.TypePKCNIC, "3############", "CNIC: ", dashes(5, 7), noCheck),
	apacOf(nationalid.TypeIDNIK, "317101010190####", "NIK: ", same, noCheck),
}

func allRows() []rowSpec {
	out := append([]rowSpec(nil), rows...)
	for _, r := range apacRows {
		out = append(out, r.rowSpec)
	}
	return out
}

// publishedAPAC are values from each scheme's public documentation or the issue's patterned
// examples; they pin the algorithm to its arithmetic.
var publishedAPAC = []struct {
	typ, value string
	mutate     bool // a single changed digit must never stay valid
}{
	{nationalid.TypeAUTFN, "123 456 782", true},
	{nationalid.TypeAUABN, "51 824 753 556", true},
	{nationalid.TypeAUACN, "004 085 616", false}, // mod 10 with even weights: a digit change of 5 is invisible
	{nationalid.TypeNZIRD, "49-091-850", false},  // a second weight set is tried on remainder 10: blind spots
	{nationalid.TypeINAadhaar, "2000 1000 0004", true},
	{nationalid.TypeSGNRIC, "S1234567D", true},
	{nationalid.TypeHKHKID, "A123456(3)", true},
	{nationalid.TypeJPMyNumber, "1000 1000 0003", false}, // remainders 0 and 1 share a check digit
	{nationalid.TypeKRRRN, "900101-1000006", false},
	{nationalid.TypeCNResidentID, "11010519491231002X", true},
	{nationalid.TypeTWNationalID, "A123456789", false}, // mod 10 with even weights
	{nationalid.TypeTHNationalID, "1-0000-00000-00-9", false},
	{nationalid.TypeINGSTIN, "27AAAPA0000A1Z7", false},
}

func TestAPACPublishedExamples(t *testing.T) {
	for _, p := range publishedAPAC {
		if !nationalid.Valid(p.typ, p.value) {
			t.Errorf("%s: %q is not valid", p.typ, p.value)
		}
		if !p.mutate {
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

// TestAPACSeededMatrix: 40 generated values per row. Under its own label every value is reported as its
// type at the row's confidence; with no label none is; a labelled value whose check digit fails is
// reported as the row's kind says, and at least one such variant is reported (the branch is not vacuous).
func TestAPACSeededMatrix(t *testing.T) {
	rng := rand.New(rand.NewSource(1118))
	if len(apacRows) != len(nationalid.Types)-6-len(rows) {
		t.Fatalf("matrix covers %d rows, the package has %d Asia-Pacific types", len(apacRows), len(nationalid.Types)-6-len(rows))
	}
	for _, r := range apacRows {
		r := r
		t.Run(r.typ, func(t *testing.T) {
			for i := 0; i < 40; i++ {
				v := r.gen(t, rng)
				printed := r.print(v)
				ms := scanOne(t, r.label+printed)
				if len(ms) != 1 || ms[0].Type != r.typ || ms[0].Text != printed {
					t.Fatalf("labelled %q: got %v", r.label+printed, summarize(ms))
				}
				m := ms[0]
				switch r.kind {
				case checked, soft:
					if m.Confidence < 90 || m.Metadata["check_digit_valid"] != true {
						t.Fatalf("%s: checked row at %v, metadata %v", r.typ, m.Confidence, m.Metadata)
					}
				case noCheck:
					if m.Confidence != 70 || m.Metadata["confidence_ceiling"] != 70.0 {
						t.Fatalf("%s: capped row at %v, metadata %v", r.typ, m.Confidence, m.Metadata)
					}
				case register:
					if m.Confidence != 30 || m.Metadata["confidence_ceiling"] != 30.0 || m.Metadata["check_digit_valid"] != true {
						t.Fatalf("%s: register row at %v, metadata %v", r.typ, m.Confidence, m.Metadata)
					}
				}
				if m.Metadata["country"] != r.typ[:2] {
					t.Fatalf("%s: country %v", r.typ, m.Metadata["country"])
				}
				if got := scanOne(t, "Ref "+printed); len(got) != 0 {
					t.Fatalf("unlabelled %q reported: %v", printed, summarize(got))
				}
				if r.kind == noCheck {
					continue
				}
				reported := 0
				for _, c := range "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
					cand := v[:len(v)-1] + string(c)
					if cand == v || nationalid.Valid(r.typ, cand) {
						continue
					}
					for _, m := range scanOne(t, r.label+r.print(cand)) {
						if m.Type != r.typ {
							continue
						}
						reported++
						switch r.kind {
						case checked:
							if m.Confidence != 40 || m.Metadata["checksum_valid"] != false || m.Metadata["confidence_ceiling"] != 40.0 {
								t.Fatalf("check-failing %q: %v %v", r.label+r.print(cand), m.Confidence, m.Metadata)
							}
						case register:
							if m.Confidence != 30 || m.Metadata["checksum_valid"] != false {
								t.Fatalf("check-failing register %q: %v %v", r.label+r.print(cand), m.Confidence, m.Metadata)
							}
						case soft:
							if m.Confidence != 70 || m.Metadata["check_digit_valid"] != false || m.Metadata["confidence_ceiling"] != 70.0 {
								t.Fatalf("legacy-check-failing %q: %v %v", r.label+r.print(cand), m.Confidence, m.Metadata)
							}
						}
					}
				}
				if reported == 0 {
					t.Fatalf("%s: no check-failing variant of %q was reported", r.typ, printed)
				}
			}
		})
	}
}

// TestAPACIssueSection1: the issue's one-value-per-scheme lines, as printed. Each is reported as its
// own type; the ABN and ACN at LOW.
func TestAPACIssueSection1(t *testing.T) {
	cases := []struct {
		line, typ string
		low       bool
	}{
		{"Aadhaar: 2000 1000 0004", nationalid.TypeINAadhaar, false},
		{"PAN: AAAPA0000A", nationalid.TypeINPAN, false},
		{"GSTIN: 27AAAPA0000A1Z7", nationalid.TypeINGSTIN, false},
		{"TFN: 100 010 006", nationalid.TypeAUTFN, false},
		{"ABN: 22 100 010 008", nationalid.TypeAUABN, true},
		{"ACN: 100 010 008", nationalid.TypeAUACN, true},
		{"IRD number: 100-010-003", nationalid.TypeNZIRD, false},
		{"NRIC: S0000000J", nationalid.TypeSGNRIC, false},
		{"My Number: 1000 1000 0003", nationalid.TypeJPMyNumber, false},
		{"RRN: 900101-1000006", nationalid.TypeKRRRN, false},
		{"身份证号: 110101199001010007", nationalid.TypeCNResidentID, false},
		{"HKID: A000000(3)", nationalid.TypeHKHKID, false},
		{"National ID: A100000001", nationalid.TypeTWNationalID, false},
		{"Thai ID: 1-0000-00000-00-9", nationalid.TypeTHNationalID, false},
		{"MyKad: 900101-01-0000", nationalid.TypeMYMyKad, false},
		{"NIK: 3171010101900000", nationalid.TypeIDNIK, false},
		{"CNIC: 10000-0000000-0", nationalid.TypePKCNIC, false},
	}
	for _, c := range cases {
		ms := scanOne(t, c.line)
		var got []string
		for _, m := range ms {
			if m.Type == c.typ {
				got = append(got, m.Type)
				if c.low && m.Confidence > 30 {
					t.Errorf("%q: %s at %v, want LOW", c.line, m.Type, m.Confidence)
				}
				if !c.low && m.Confidence < 70 {
					t.Errorf("%q: %s at %v, want at least MEDIUM", c.line, m.Type, m.Confidence)
				}
			}
		}
		if len(ms) != 1 || len(got) != 1 {
			t.Errorf("%q: got %v", c.line, summarize(ms))
		}
	}
}

// TestAPACLabelForms: the labels each row accepts, in the scheme's own script and language, with the
// punctuation and filler words a real document uses, including a CJK label glued to the word before it.
func TestAPACLabelForms(t *testing.T) {
	rng := rand.New(rand.NewSource(11180))
	byType := map[string]apacRow{}
	for _, r := range apacRows {
		byType[r.typ] = r
	}
	cases := []struct{ typ, label string }{
		{nationalid.TypeAUTFN, "TFN "}, {nationalid.TypeAUTFN, "Tax File Number: "}, {nationalid.TypeAUTFN, "tax file number is "},
		{nationalid.TypeAUABN, "Australian Business Number: "}, {nationalid.TypeAUABN, "ABN "},
		{nationalid.TypeAUACN, "Australian Company Number: "},
		{nationalid.TypeNZIRD, "IRD: "}, {nationalid.TypeNZIRD, "IRD "},
		{nationalid.TypeINAadhaar, "Aadhaar No. "}, {nationalid.TypeINAadhaar, "आधार: "}, {nationalid.TypeINAadhaar, "Aadhar number: "},
		{nationalid.TypeINPAN, "Permanent Account Number: "}, {nationalid.TypeINPAN, "PAN "},
		{nationalid.TypeINGSTIN, "GST number: "}, {nationalid.TypeINGSTIN, "GSTIN "},
		{nationalid.TypeINEPIC, "Voter ID: "}, {nationalid.TypeINEPIC, "EPIC: "},
		{nationalid.TypeSGNRIC, "NRIC "}, {nationalid.TypeSGNRIC, "FIN: "}, {nationalid.TypeSGNRIC, "NRIC No. "},
		{nationalid.TypeTWNationalID, "身分證統一編號: "}, {nationalid.TypeTWNationalID, "National ID: "}, {nationalid.TypeTWNationalID, "員工身分證字號　"},
		{nationalid.TypeHKHKID, "HKID "}, {nationalid.TypeHKHKID, "Hong Kong identity card number: "},
		{nationalid.TypeJPMyNumber, "マイナンバー："}, {nationalid.TypeJPMyNumber, "個人番号: "}, {nationalid.TypeJPMyNumber, "My Number is "},
		{nationalid.TypeKRRRN, "주민등록번호: "}, {nationalid.TypeKRRRN, "Resident Registration Number: "}, {nationalid.TypeKRRRN, "RRN: "},
		{nationalid.TypeCNResidentID, "公民身份号码："}, {nationalid.TypeCNResidentID, "员工身份证号码："}, {nationalid.TypeCNResidentID, "Resident ID: "},
		{nationalid.TypeTHNationalID, "เลขบัตรประชาชน: "}, {nationalid.TypeTHNationalID, "Thai National ID: "},
		{nationalid.TypeMYMyKad, "MyKad "}, {nationalid.TypeMYMyKad, "Kad Pengenalan: "},
		{nationalid.TypePKCNIC, "CNIC: "},
		{nationalid.TypeIDNIK, "NIK: "}, {nationalid.TypeIDNIK, "Nomor Induk Kependudukan: "}, {nationalid.TypeIDNIK, "KTP: "},
	}
	for _, c := range cases {
		r := byType[c.typ]
		v := r.gen(t, rng)
		printed := r.print(v)
		got := scanOne(t, "Employee data. "+c.label+printed+" end")
		if len(got) != 1 || got[0].Type != c.typ || got[0].Text != printed {
			t.Errorf("%q + %q: got %v", c.label, printed, summarize(got))
		}
	}
}

// TestAPACDecoys: values that must report nothing, even beside a label.
func TestAPACDecoys(t *testing.T) {
	rng := rand.New(rand.NewSource(8))
	byType := map[string]apacRow{}
	for _, r := range apacRows {
		byType[r.typ] = r
	}
	pan := byType[nationalid.TypeINPAN].gen(t, rng)
	tfn := byType[nationalid.TypeAUTFN].gen(t, rng)
	nik := byType[nationalid.TypeIDNIK].gen(t, rng)
	lines := []string{
		// a label with no value, a lowercase acronym with no colon, an acronym that is the tail of a word
		"The TFN is confidential", "tfn " + tfn, "Japan: " + pan, "span " + pan, "EPIC games AAA1234567",
		"fin " + "S1234567D", "the nric " + "S1234567D",
		// glued to a letter or a longer number
		"TFN: x" + tfn, "TFN: " + tfn + "7", "TFN: " + tfn + ".5", "NIK: " + nik + "1",
		// masked values
		"NRIC: S****000J", "Aadhaar: XXXX XXXX 1234", "PAN: XXXXX0000X",
		// values the scheme never issues
		"TFN: 000000000", "ABN: 01824753556", "Aadhaar: 100010000004", "Aadhaar: 222222222222",
		"IRD: 9999999", "IRD: 160000000", "PAN: AAAZA0000A", "My Number: 000000000000",
		"RRN: 901301-1000006", "RRN: 900101-9000006", "RRN: 900230-1000006",
		"身份证号：110101189902300001", "身份证号：990101199001010007", "身份证号：110101190002290007",
		"MyKad: 901301-01-0000", "MyKad: 900101-99-1234", "NIK: 9999999999999999", "NIK: 3171010113900000",
		"CNIC: 00000-0000000-0", "Thai ID: 0-0000-00000-00-0", "HKID: 1234567(8)", "NRIC: Z1234567D",
		"GSTIN: 99AAAPA0000A1Z7", "GSTIN: 27AAAPA0000A1Y7",
		// a float exponent
		"TFN: 12345678E+12",
	}
	for _, l := range lines {
		if got := scanOne(t, l); len(got) != 0 {
			t.Errorf("%q reported %v", l, summarize(got))
		}
	}
}

// TestAPACRegisterAndSoftCaps: a GSTIN whose PAN class is P (an individual) is HIGH; any other class is
// held at LOW, as an ABN is. A Korean RRN is HIGH with its legacy check, MEDIUM without it.
func TestAPACRegisterAndSoftCaps(t *testing.T) {
	person := scanOne(t, "GSTIN: 27AAAPA0000A1Z7")
	if len(person) != 1 || person[0].Confidence < 90 {
		t.Errorf("individual GSTIN: %v", person)
	}
	company := scanOne(t, "GSTIN: 27AAACA0000A1Z5")
	if len(company) != 1 || company[0].Type != nationalid.TypeINGSTIN {
		t.Fatalf("company GSTIN: %v", summarize(company))
	}
	if company[0].Confidence != 30 {
		t.Errorf("company GSTIN at %v (%v), want LOW 30", company[0].Confidence, company[0].Metadata)
	}
	if got := scanOne(t, "RRN: 900101-1000007"); len(got) != 1 || got[0].Confidence != 70 {
		t.Errorf("RRN without the legacy check: %v", got)
	}
}

// TestAPACRowsDoNotCrossLabels: a value printed under another row's label (European rows included) is
// only ever reported as the type that label names.
func TestAPACRowsDoNotCrossLabels(t *testing.T) {
	rng := rand.New(rand.NewSource(98))
	all := allRows()
	for _, a := range apacRows {
		v := a.gen(t, rng)
		for _, b := range all {
			if a.typ == b.typ {
				continue
			}
			for _, m := range scanOne(t, b.label+a.print(v)) {
				if m.Type != b.typ {
					t.Errorf("%q reported as %s", b.label+a.print(v), m.Type)
				}
			}
		}
	}
}

// TestAPACRedaction: under every strategy no symbol of the value survives; format_preserving and
// synthetic keep the separators; a synthetic copy is not a valid value, fails the SHAPE of its type or
// is skipped, so a labelled copy re-scans clean; 300 draws per type.
func TestAPACRedaction(t *testing.T) {
	rng := rand.New(rand.NewSource(1119))
	for _, r := range apacRows {
		v := r.gen(t, rng)
		printed := r.print(v)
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
	}
}

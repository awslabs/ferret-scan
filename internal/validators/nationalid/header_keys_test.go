// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid_test

import (
	"math/rand"
	"reflect"
	"strconv"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
)

// Labels spelled as keys and labels heading a column (#1115, #1118). Values are drawn at test time
// until the package's Valid accepts them (rowSpec.gen), as the other tests here do.

func draw(t *testing.T, rng *rand.Rand, typ, tmpl string) string {
	t.Helper()
	return rowSpec{typ: typ, tmpl: tmpl}.gen(t, rng)
}

// failing returns v with its last digit moved by one, so its check digit fails.
func failing(v string) string {
	last := v[len(v)-1]
	if last == '9' {
		return v[:len(v)-1] + "0"
	}
	return v[:len(v)-1] + string(last+1)
}

// only returns the findings of type typ.
func only(ms []detector.Match, typ string) []detector.Match {
	var out []detector.Match
	for _, m := range ms {
		if m.Type == typ {
			out = append(out, m)
		}
	}
	return out
}

// TestKeySpelledLabels: a label written as a JSON, YAML or code key, with its words joined by '_',
// '-' or nothing, after a camelCase word, or with a camelCase filler word, is read as the label.
func TestKeySpelledLabels(t *testing.T) {
	rng := rand.New(rand.NewSource(1115))
	de := draw(t, rng, nationalid.TypeDESteuerID, "6##########")
	pl := draw(t, rng, nationalid.TypePLPESEL, "900101#####")
	tfn := draw(t, rng, nationalid.TypeAUTFN, "#########")
	cf := draw(t, rng, nationalid.TypeITCF, "@@@@@@85T10@###@")
	tw := draw(t, rng, nationalid.TypeTWNationalID, "A1########")
	sg := draw(t, rng, nationalid.TypeSGNRIC, "S#######@")
	jp := draw(t, rng, nationalid.TypeJPMyNumber, "############")
	cn := draw(t, rng, nationalid.TypeCNResidentID, "11010119900101###?")
	ca := draw(t, rng, nationalid.TypeCASIN, "1########")
	in := draw(t, rng, nationalid.TypeINAadhaar, "2###########")
	hk := draw(t, rng, nationalid.TypeHKHKID, "A######?")
	cases := []struct {
		line, typ, text string
		conf            float64
	}{
		{`{"steuerIdNr": "` + de + `"}`, nationalid.TypeDESteuerID, de, 95},
		{"steuer_id: " + de, nationalid.TypeDESteuerID, de, 95},
		{"steuerId=" + de, nationalid.TypeDESteuerID, de, 95},
		{`{"peselNumber": "` + pl + `"}`, nationalid.TypePLPESEL, pl, 95},
		{`"employeePesel": "` + pl + `",`, nationalid.TypePLPESEL, pl, 95},
		{"employeePESEL " + pl, nationalid.TypePLPESEL, pl, 90}, // capitals: the acronym counts without a colon
		{"tax_file_number: " + group(tfn, 3, 3), nationalid.TypeAUTFN, group(tfn, 3, 3), 95},
		{`{"taxFileNumber": "` + tfn + `"}`, nationalid.TypeAUTFN, tfn, 95},
		{"TAX-FILE-NUMBER " + tfn, nationalid.TypeAUTFN, tfn, 95},
		{"employeeTaxFileNumber: " + tfn, nationalid.TypeAUTFN, tfn, 95},
		{"codice_fiscale: " + cf, nationalid.TypeITCF, cf, 95},
		{`{"codiceFiscale": "` + cf + `"}`, nationalid.TypeITCF, cf, 95},
		{"national_id: " + tw, nationalid.TypeTWNationalID, tw, 95},
		{"nationalId=" + tw, nationalid.TypeTWNationalID, tw, 95},
		{`{"nricNo": "` + sg + `"}`, nationalid.TypeSGNRIC, sg, 95},
		{"customerNRIC " + sg, nationalid.TypeSGNRIC, sg, 90},
		{"my_number: " + group(jp, 4, 4), nationalid.TypeJPMyNumber, group(jp, 4, 4), 95},
		{`"myNumber": "` + jp + `"`, nationalid.TypeJPMyNumber, jp, 95},
		{"residentId: " + cn, nationalid.TypeCNResidentID, cn, 95},
		{"social_insurance_number: " + groupSINDisplay(ca), nationalid.TypeCASIN, groupSINDisplay(ca), 95},
		{"aadhaarNumber: " + group(in, 4, 4), nationalid.TypeINAadhaar, group(in, 4, 4), 95},
		{"hkIdNo: " + hk, nationalid.TypeHKHKID, hk, 95},
	}
	for _, c := range cases {
		got := only(scanOne(t, c.line), c.typ)
		if len(got) != 1 || got[0].Text != c.text || got[0].Confidence != c.conf {
			t.Errorf("%q: got %v, want one %s %q at %v", c.line, describe(got), c.typ, c.text, c.conf)
		}
	}
}

func groupSINDisplay(v string) string { return v[:3] + " " + v[3:6] + " " + v[6:] }

// describe writes each finding as "TYPE text confidence line N".
func describe(ms []detector.Match) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Type+" "+m.Text+" "+strconv.FormatFloat(m.Confidence, 'f', -1, 64)+
			" line "+strconv.Itoa(m.LineNumber))
	}
	return out
}

// TestKeySpelledLabelDecoys: what a key spelling must not read. A label that is the tail of a longer
// word, a key that only ends in a filler word, an acronym in mixed case without a colon, a strict
// acronym without one, a label followed by a word that is not filler, and a generic key.
func TestKeySpelledLabelDecoys(t *testing.T) {
	rng := rand.New(rand.NewSource(1118))
	pl := draw(t, rng, nationalid.TypePLPESEL, "900101#####")
	rut := draw(t, rng, nationalid.TypeCLRUT, "1#######?")
	tw := draw(t, rng, nationalid.TypeTWNationalID, "A1########")
	jp := draw(t, rng, nationalid.TypeJPMyNumber, "############")
	ca := draw(t, rng, nationalid.TypeCASIN, "1########")
	tfn := draw(t, rng, nationalid.TypeAUTFN, "#########")
	pan := draw(t, rng, nationalid.TypeINPAN, "@@@P@####@")
	de := draw(t, rng, nationalid.TypeDESteuerID, "6##########")
	sg := draw(t, rng, nationalid.TypeSGNRIC, "S#######@")
	lines := []string{
		"employeePesel " + pl,          // a mixed-case acronym needs a colon
		"lastrun: " + rut,              // "run" is the tail of a longer word: no camelCase hump
		"internationalId: " + tw,       // "national id" inside a longer word
		"dummyNumber: " + jp,           // "my number" inside a longer word
		"isNas " + groupSINDisplay(ca), // a strict acronym needs a colon
		"backupNAS " + groupSINDisplay(ca),
		"taxFileNumberHash: " + tfn, // the label does not end the key
		"japanNo: " + pan,           // "pan" inside a longer word, then a filler word
		"idNumber: " + de,           // a generic key: no German label
		"taxId: " + tfn,             // a generic key: no Australian label
		"national_id: " + sg,        // "national id" is Taiwan's label, not Singapore's
		"pesel_hash " + pl,          // the label does not end the key, and no colon
	}
	for _, line := range lines {
		if got := scanOne(t, line); len(got) != 0 {
			t.Errorf("%q: got %v, want nothing", line, summarize(got))
		}
	}
}

// TestKeyAndHeaderPathsLeaveExistingFindingsAlone: a value labelBefore already reads keeps the label
// it read, so its confidence and context are what they were. "AHV Nummer" is also the key spelling of
// the label "ahv-nummer"; labelBefore reads it as "ahv" and a filler word, and that must not change.
// Chile's RUN beside the value is read as before (snake_case keys and a lowercase run before a colon
// included: #1219 tracks that), although neither new path reads it (TestEverydayWordNamesNoKeyOrColumn).
func TestKeyAndHeaderPathsLeaveExistingFindingsAlone(t *testing.T) {
	rng := rand.New(rand.NewSource(1140))
	ahv := draw(t, rng, nationalid.TypeCHAHV, "756##########")
	de := draw(t, rng, nationalid.TypeDESteuerID, "6##########")
	ca := draw(t, rng, nationalid.TypeCASIN, "1########")
	run := draw(t, rng, nationalid.TypeCLRUT, "1########")
	cases := []struct {
		line, typ, keyword string
		conf               float64
	}{
		{"AHV Nummer: " + ahv, nationalid.TypeCHAHV, "ahv", 95},
		{"Steuer-ID Nr: " + de, nationalid.TypeDESteuerID, "steuer-id", 95},
		{"SIN number " + groupSINDisplay(ca), nationalid.TypeCASIN, "sin", 90},
		// A table row whose own line holds the label: the line's label, not the header's.
		{"name,dept,pesel\nJan,Ops,SIN: " + groupSINDisplay(ca), nationalid.TypeCASIN, "sin", 95},
		{"last_run: " + run, nationalid.TypeCLRUT, "run", 95},
		{"dry_run=" + run, nationalid.TypeCLRUT, "run", 95},
		{"run: " + run, nationalid.TypeCLRUT, "run", 95},
		{"RUN " + run, nationalid.TypeCLRUT, "run", 90},
	}
	for _, c := range cases {
		got := only(scanOne(t, c.line), c.typ)
		if len(got) != 1 || got[0].Confidence != c.conf ||
			!reflect.DeepEqual(got[0].Context.PositiveKeywords, []string{c.keyword}) {
			var kw [][]string
			for _, m := range got {
				kw = append(kw, m.Context.PositiveKeywords)
			}
			t.Errorf("%q: got %v with keywords %v, want one %s at %v read by %q", c.line, summarize(got), kw,
				c.typ, c.conf, c.keyword)
		}
	}
}

// TestEverydayWordNamesNoKeyOrColumn: "run" (Chile's RUN) is an everyday word in keys and column
// names, so a key that ends in it (lastRun, dryRun, testRun) and a run or test run column name nothing
// (label.word). Every value passes the RUT check digit, and the controls report the same value under
// rut, so the label is what is refused, not the value.
func TestEverydayWordNamesNoKeyOrColumn(t *testing.T) {
	rng := rand.New(rand.NewSource(1219))
	var vs []string
	for len(vs) < 3 {
		v := draw(t, rng, nationalid.TypeCLRUT, "1########")
		if !nationalid.Valid(nationalid.TypeCLRUT, v) {
			t.Fatalf("%s does not pass the RUT check digit", v)
		}
		vs = append(vs, v)
	}
	v := vs[0]
	rows := vs[0] + ",12,0.9\n" + vs[1] + ",15,0.8\n" + vs[2] + ",9,0.7\n"
	decoys := []struct{ name, doc string }{
		{"lastRun in JSON", `{"job": "nightly", "lastRun": ` + v + `, "ok": true}`},
		{"dryRun", "dryRun: " + v},
		{"testRun", "testRun=" + v},
		{"a camelCase filler word after Run", `"lastRunNumber": "` + v + `"`},
		{"RUN in capitals at a camelCase hump", "employeeRUN " + v},
		{"run column", "run,seconds,score\n" + rows},
		{"test run column", "test run,seconds,score\n" + rows},
		{"RUN column", "RUN,seconds,score\n" + rows},
		{"lastRun column", "lastRun,seconds,score\n" + rows},
	}
	for _, d := range decoys {
		if got := scanOne(t, d.doc); len(got) != 0 {
			t.Errorf("%s: got %v, want nothing", d.name, describe(got))
		}
	}
	controls := []struct{ name, doc string }{
		{"clienteRut in JSON", `{"job": "nightly", "clienteRut": ` + v + `, "ok": true}`},
		{"rut column", "rut,seconds,score\n" + rows},
		{"RUT beside the value", "RUT: " + v},
	}
	for _, c := range controls {
		got := only(scanOne(t, c.doc), nationalid.TypeCLRUT)
		if len(got) == 0 || got[0].Text != v || got[0].Confidence != 95 {
			t.Errorf("%s: got %v, want CL_RUT %s at 95 first", c.name, describe(got), v)
		}
	}
}

// TestSINAndRUTStillNameKeysAndColumns records the decision for the other two acronyms that are also
// words: sin and rut keep both new paths. In the reference corpora (Go 1.27.5 src, CPython 3.12 stdlib,
// ferret's module dependencies and the public corpus's text files: 16,944 files, 228.6 MB) a Run hump
// ends 1,072 identifiers, a Sin hump 23 (TestSin, archSin and other math names, never before a 9-digit
// value) and a Rut hump none; a SIN column and a RUT column are the layouts the header path is for.
func TestSINAndRUTStillNameKeysAndColumns(t *testing.T) {
	rng := rand.New(rand.NewSource(1220))
	ca := draw(t, rng, nationalid.TypeCASIN, "1########")
	cl := draw(t, rng, nationalid.TypeCLRUT, "1########")
	cases := []struct{ doc, typ, text string }{
		{`{"employeeSin": "` + ca + `"}`, nationalid.TypeCASIN, ca},
		{"sinNumber: " + groupSINDisplay(ca), nationalid.TypeCASIN, groupSINDisplay(ca)},
		{"name,SIN,province\nJean," + groupSINDisplay(ca) + ",QC\n", nationalid.TypeCASIN, groupSINDisplay(ca)},
		{"name,sin,province\nJean," + ca + ",QC\n", nationalid.TypeCASIN, ca},
		{`{"clienteRut": "` + cl + `"}`, nationalid.TypeCLRUT, cl},
		{"nombre,RUT,comuna\nAna," + cl + ",Maipu\n", nationalid.TypeCLRUT, cl},
	}
	for _, c := range cases {
		got := only(scanOne(t, c.doc), c.typ)
		if len(got) != 1 || got[0].Text != c.text || got[0].Confidence != 95 {
			t.Errorf("%q: got %v, want one %s %s at 95", c.doc, describe(got), c.typ, c.text)
		}
	}
}

// TestColumnHeaderLabels: a value in a CSV, TSV or Markdown column whose header is the type's label
// is reported as if the header and a colon stood before it.
func TestColumnHeaderLabels(t *testing.T) {
	rng := rand.New(rand.NewSource(1146))
	pl1 := draw(t, rng, nationalid.TypePLPESEL, "900101#####")
	pl2 := draw(t, rng, nationalid.TypePLPESEL, "850615#####")
	tfn := draw(t, rng, nationalid.TypeAUTFN, "#########")
	cf := draw(t, rng, nationalid.TypeITCF, "@@@@@@85T10@###@")
	de := draw(t, rng, nationalid.TypeDESteuerID, "6##########")
	sg := draw(t, rng, nationalid.TypeSGNRIC, "S#######@")
	dni := draw(t, rng, nationalid.TypeESDNI, "########@")
	nie := draw(t, rng, nationalid.TypeESNIE, "X#######@")
	cpr := draw(t, rng, nationalid.TypeDKCPR, "010190-####")
	type want struct {
		typ, text string
		conf      float64
		line      int
	}
	cases := []struct {
		name, doc string
		want      []want
	}{
		{"csv", "name,dept,pesel\nJan Kowalski,Ops," + pl1 + "\nAnna Nowak,Fin," + pl2 + "\n",
			[]want{{nationalid.TypePLPESEL, pl1, 95, 2}, {nationalid.TypePLPESEL, pl2, 95, 3}}},
		{"tsv", "employee\ttfn\tstatus\nE-0002\t" + group(tfn, 3, 3) + "\tactive\n",
			[]want{{nationalid.TypeAUTFN, group(tfn, 3, 3), 95, 2}}},
		{"markdown", "| nome | codice fiscale | citta |\n|---|---|---|\n| Mario | " + cf + " | Roma |\n",
			[]want{{nationalid.TypeITCF, cf, 95, 3}}},
		{"camelCase header", "record,steuerIdNr,status\n1," + de + ",active\n",
			[]want{{nationalid.TypeDESteuerID, de, 95, 2}}},
		{"camelCase prefix", "id,employeePesel,dept\n7," + pl1 + ",Ops\n",
			[]want{{nationalid.TypePLPESEL, pl1, 95, 2}}},
		{"quoted cells and a filler word", "\"name\",\"NRIC No.\",\"dept\"\n\"Tan\",\"" + sg + "\",\"Ops\"\n",
			[]want{{nationalid.TypeSGNRIC, sg, 95, 2}}},
		{"semicolons", "PESEL Nr.;Name;Ort\n" + pl1 + ";Jan;Krakow\n",
			[]want{{nationalid.TypePLPESEL, pl1, 95, 2}}},
		{"a header that names two types", "name,nif,dept\nAna," + dni[:8] + "-" + dni[8:] + ",Ops\nLuc," + nie + ",Ops\n",
			[]want{{nationalid.TypeESDNI, dni[:8] + "-" + dni[8:], 95, 2}, {nationalid.TypeESNIE, nie, 95, 3}}},
		{"a comment before the header", "# export 2026-12-10\nname,pesel\nJan," + pl1 + "\n",
			[]want{{nationalid.TypePLPESEL, pl1, 95, 3}}},
		{"no check digit", "name,cpr,dept\nJens," + cpr + ",Ops\n",
			[]want{{nationalid.TypeDKCPR, cpr, 70, 2}}},
	}
	for _, c := range cases {
		var wantS []string
		for _, w := range c.want {
			wantS = append(wantS, describe([]detector.Match{{Type: w.typ, Text: w.text, Confidence: w.conf, LineNumber: w.line}})...)
		}
		if got := describe(scanOne(t, c.doc)); !reflect.DeepEqual(got, wantS) {
			t.Errorf("%s: got %v, want %v", c.name, got, wantS)
		}
	}
}

// TestColumnHeaderCheckFailureIsLow: under its own header, a value whose check digit fails is LOW with
// checksum_valid=false and a published ceiling, as under an inline label: a mistyped number is still a
// person's number.
func TestColumnHeaderCheckFailureIsLow(t *testing.T) {
	rng := rand.New(rand.NewSource(1147))
	bad := failing(draw(t, rng, nationalid.TypePLPESEL, "900101#####"))
	if nationalid.Valid(nationalid.TypePLPESEL, bad) {
		t.Fatalf("%s still passes its check digit", bad)
	}
	got := scanOne(t, "name,dept,pesel\nJan,Ops,"+bad+"\n")
	if len(got) != 1 || got[0].Type != nationalid.TypePLPESEL || got[0].Confidence != 40 ||
		got[0].Metadata["checksum_valid"] != false || got[0].Metadata["confidence_ceiling"] != 40.0 {
		t.Fatalf("got %v %v, want one PL_PESEL at 40 with checksum_valid=false and ceiling 40", summarize(got), got)
	}
}

// TestColumnHeaderDecoys: a header that merely contains a label's letters, an unrelated header over
// valid values, a strict acronym or a generic label as the header, a label followed by a word that is
// not filler, a value outside the named column, and values above the header row.
func TestColumnHeaderDecoys(t *testing.T) {
	rng := rand.New(rand.NewSource(1148))
	pl := draw(t, rng, nationalid.TypePLPESEL, "900101#####")
	pan := draw(t, rng, nationalid.TypeINPAN, "@@@P@####@")
	rut := draw(t, rng, nationalid.TypeCLRUT, "1#######?")
	ca := draw(t, rng, nationalid.TypeCASIN, "1########")
	fin := draw(t, rng, nationalid.TypeSGNRIC, "F#######@")
	epic := draw(t, rng, nationalid.TypeINEPIC, "@@@#######")
	tfn := draw(t, rng, nationalid.TypeAUTFN, "#########")
	sg := draw(t, rng, nationalid.TypeSGNRIC, "S#######@")
	docs := map[string]string{
		"letters inside a word":    "name,japan,lastrun,business\nA," + pan + "," + rut + "," + ca + "\n",
		"plural":                   "name,pesels,dept\nA," + pl + ",Ops\n",
		"unrelated header":         "order_no,item,qty\n" + pl + ",widget,3\n",
		"strict acronyms":          "nas,fin,epic\n" + groupSINDisplay(ca) + "," + fin + "," + epic + "\n",
		"generic headers":          "employee,tax_id,national_id\nE-1," + tfn + "," + sg + "\n",
		"label then another word":  "name,pesel_hash,dept\nA," + pl + ",Ops\n",
		"value outside the column": "pesel,order,dept\n," + pl + ",Ops\n",
		"a comment above the header, in the named column": "# a,b," + pl + "\nname,dept,pesel\nJan,Ops,\n",
		"not a table": "pesel and other numbers, see " + pl + " below\n",
	}
	for name, doc := range docs {
		if got := scanOne(t, doc); len(got) != 0 {
			t.Errorf("%s: got %v, want nothing", name, summarize(got))
		}
	}
}

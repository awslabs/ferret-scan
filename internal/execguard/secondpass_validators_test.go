// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package execguard_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1241 end to end: a value written twice on one line in two spellings is two findings, and the
// redacted copy holds neither spelling, under every strategy. Through core.RedactFile, the file path the
// CLI takes, with the real validators. The values are the issue's synthetic ones.

const (
	ssnASCII   = "130-07-5728"
	cardASCII  = "4012 8888 8888 1881"
	phoneASCII = "415-555-0172"
	dobASCII   = "03-14-1985"
)

func spell(s, from, to string) string { return strings.ReplaceAll(s, from, to) }

type spellingRow struct {
	name  string
	check string
	input string
	// reported are the texts the run must report, as a multiset; each must be absent from the copy.
	reported []string
	// kept must survive in the copy byte for byte: a token the check rejected.
	kept []string
}

func spellingRows() []spellingRow {
	en, nbh, fig, minus, nbsp, zw := "\u2013", "\u2011", "\u2012", "\u2212", "\u00a0", "\u200b"
	ssnEn := spell(ssnASCII, "-", en)
	ssnFW := toFullwidth(ssnASCII)
	ssnZW := "130-07" + zw + "-5728"
	cardNB := spell(cardASCII, " ", nbsp)
	phoneEn := spell(phoneASCII, "-", en)
	dobEn := spell(dobASCII, "-", en)
	return []spellingRow{
		// The issue's failing rows.
		{"ssn en dash", "SSN", "SSN " + ssnASCII + " and SSN " + ssnEn, []string{ssnASCII, ssnEn}, nil},
		{"ssn non-breaking hyphen", "SSN", "SSN " + ssnASCII + " and SSN " + spell(ssnASCII, "-", nbh), []string{ssnASCII, spell(ssnASCII, "-", nbh)}, nil},
		{"ssn figure dash", "SSN", "SSN " + ssnASCII + " and SSN " + spell(ssnASCII, "-", fig), []string{ssnASCII, spell(ssnASCII, "-", fig)}, nil},
		{"ssn minus sign", "SSN", "SSN " + ssnASCII + " and SSN " + spell(ssnASCII, "-", minus), []string{ssnASCII, spell(ssnASCII, "-", minus)}, nil},
		{"ssn fullwidth digits", "SSN", "SSN " + ssnASCII + " and SSN " + ssnFW, []string{ssnASCII, ssnFW}, nil},
		{"ssn zero-width space", "SSN", "SSN " + ssnASCII + " and SSN " + ssnZW, []string{ssnASCII, ssnZW}, nil},
		{"card no-break spaces", "CREDIT_CARD", "Card " + cardASCII + " and card " + cardNB, []string{cardASCII, cardNB}, nil},
		{"phone en dash", "PHONE", "call " + phoneASCII + " or " + phoneEn + " now", []string{phoneASCII, phoneEn}, nil},
		{"dob en dash", "DATE_OF_BIRTH", "DOB " + dobASCII + " and DOB " + dobEn, []string{dobASCII, dobEn}, nil},
		// The wrong-bytes forms: the first copy is part of a token the check rejects.
		{"ssn after a rejected copy", "SSN", "id 1" + ssnASCII + " SSN " + ssnEn, []string{ssnEn}, []string{"1" + ssnASCII}},
		{"phone after a rejected copy", "PHONE", "ticket ABC-" + phoneASCII + " call " + phoneEn + " now", []string{phoneEn}, []string{"ABC-" + phoneASCII}},
		// Three spellings, each its own finding.
		{"ssn three spellings", "SSN", "SSN " + ssnASCII + " and SSN " + ssnEn + " and SSN " + ssnFW, []string{ssnASCII, ssnEn, ssnFW}, nil},
		{"phone three spellings", "PHONE", "call " + phoneASCII + " or " + phoneEn + " or " + spell(phoneASCII, "-", nbh), []string{phoneASCII, phoneEn, spell(phoneASCII, "-", nbh)}, nil},
		// The issue's controls, unchanged.
		{"control: two lines", "SSN", "SSN " + ssnASCII + "\nSSN " + ssnEn, []string{ssnASCII, ssnEn}, nil},
		{"control: second spelling alone", "SSN", "SSN " + ssnEn, []string{ssnEn}, nil},
		{"control: ASCII twice", "SSN", "SSN " + ssnASCII + " and SSN " + ssnASCII, []string{ssnASCII, ssnASCII}, nil},
		// A decoy: the second spelling glued to a digit is a token the check rejects, as in ASCII.
		{"decoy: glued second spelling", "SSN", "SSN " + ssnASCII + " and id 1" + ssnEn, []string{ssnASCII}, []string{"1" + ssnEn}},
	}
}

func TestEachSpellingOfAValueIsReportedAndRedacted(t *testing.T) {
	isolateConfigDirs(t)
	cfg, err := config.LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	for _, row := range spellingRows() {
		for _, strategy := range []string{"simple", "format_preserving", "synthetic"} {
			t.Run(row.name+"/"+strategy, func(t *testing.T) {
				dir := t.TempDir()
				src := filepath.Join(dir, "twin.txt")
				if err := os.WriteFile(src, []byte(row.input+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				res, err := core.RedactFile(core.RedactConfig{FilePath: src, OutputDir: filepath.Join(dir, "out"),
					Strategy: strategy, Checks: []string{row.check}, Config: cfg})
				if err != nil {
					t.Fatalf("RedactFile: %v", err)
				}
				var got []string
				for _, m := range res.Matches {
					got = append(got, m.Text)
					line := strings.Split(row.input, "\n")[m.LineNumber-1]
					if m.StartColumn < 1 || m.EndColumn-1 > len(line) || line[m.StartColumn-1:m.EndColumn-1] != m.Text {
						t.Errorf("%q at columns %d-%d, which do not name it on its line", m.Text, m.StartColumn, m.EndColumn)
					}
				}
				sort.Strings(got)
				want := append([]string(nil), row.reported...)
				sort.Strings(want)
				if strings.Join(got, "|") != strings.Join(want, "|") {
					t.Fatalf("reported %q, want %q", got, want)
				}
				body, err := os.ReadFile(res.RedactedFilePath)
				if err != nil {
					t.Fatalf("reading the redacted copy: %v", err)
				}
				for _, v := range row.reported {
					if strings.Contains(string(body), v) {
						t.Errorf("the redacted copy holds %q in cleartext: %q", v, body)
					}
				}
				for _, k := range row.kept {
					if !strings.Contains(string(body), k) {
						t.Errorf("the redacted copy changed %q, a token the check rejected: %q", k, body)
					}
				}
			})
		}
	}
}

// After the placement, every match of the normalized pass is on bytes of its line, for every built-in
// validator, on the line-scope sweep and on the rows above: in valid UTF-8 every occurrence of a matched
// text maps back to bytes that fold to it. No input here holds invalid UTF-8; gate 1 in placeGroup says
// what such content does. The one kind of match left without bytes is a summary a validator renders
// for a whole line, an INTELLECTUAL_PROPERTY notice bounded to "[+N more matches on line]", and it is
// allowed only where the first pass rendered one of the same type for the same line: redaction masks
// that line whole (redactors.RestoreBoundedMatchText), so nothing the pass read there is left. Any other
// unplaced match would be a value reported nowhere.
func TestEveryMatchOfTheSecondPassIsPlaced(t *testing.T) {
	isolateConfigDirs(t)
	inputs := append(craftedSweepInputs(), goldenSweepInputs(1)...)
	for _, row := range spellingRows() {
		inputs = append(inputs, sweepInput{name: row.name, path: "twin.txt", text: row.input + "\n"})
	}
	all := core.BuildValidatorSet(core.ParseChecksToRun([]string{"all"}), nil, nil)
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	sort.Strings(names)
	ran, wholeLine := 0, 0
	for _, in := range inputs {
		for _, name := range names {
			first, unplaced := execguard.UnplacedSecondPassMatches(all[name], name, in.text, in.path)
			for _, m := range unplaced {
				if boundedSummary(m) && renderedWholeLine(first, m.Type, m.LineNumber) {
					wholeLine++
					continue
				}
				t.Errorf("%s on %s: a match of the normalized pass on line %d (%d bytes) is placed on no bytes "+
					"of its line and no first-pass finding covers the line", name, in.name, m.LineNumber, len(m.Text))
			}
			ran++
		}
	}
	t.Logf("%d inputs x %d validators = %d runs; %d whole-line summaries covered by the first pass's", len(inputs),
		len(names), ran, wholeLine)
}

// boundedSummary reports whether m is a validator's rendered summary of a whole line, the shape
// redactors.RestoreBoundedMatchText restores to the line before masking.
func boundedSummary(m detector.Match) bool {
	truncated, _ := m.Metadata[redactors.MatchTextTruncatedKey].(bool)
	return truncated
}

// renderedWholeLine reports whether first holds a whole-line summary of typ on line.
func renderedWholeLine(first []detector.Match, typ string, line int) bool {
	for _, f := range first {
		if f.Type == typ && f.LineNumber == line && boundedSummary(f) {
			return true
		}
	}
	return false
}

func toFullwidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			r += '\uff10' - '0'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"testing"
	"unicode/utf8"
)

// RedactText returns valid UTF-8 for every input (#1255): the text as ScanText reads it, with its
// values masked. The CLI writes a file and standard input back byte for byte; a Go string a library
// returns is not the input's bytes. Values are synthetic.
const replacement = "\uFFFD"

var libraryRedactRows = []struct{ name, in, want string }{
	{"valid UTF-8",
		"note SSN 130\u201307\u20135728 on file, Dr. Jos\u00e9 Garc\u00eda signed\n",
		"note SSN [SSN-REDACTED] on file, [PERSON-NAME-REDACTED] signed\n"},
	{"UTF-8 with one invalid byte",
		"note \xff SSN 130\u201307\u20135728 on file, Dr. Jos\u00e9 Garc\u00eda signed\n",
		"note " + replacement + " SSN [SSN-REDACTED] on file, [PERSON-NAME-REDACTED] signed\n"},
	{"UTF-8 with a run of three invalid bytes",
		"note \xff\xfe\xff SSN 130\u201307\u20135728 on file, Dr. Jos\u00e9 Garc\u00eda signed\n",
		"note " + replacement + replacement + replacement + " SSN [SSN-REDACTED] on file, [PERSON-NAME-REDACTED] signed\n"},
	{"Latin-1: a name and an SSN, the letters kept",
		"Attending physician: Dr. Zo\xeb Br\xfcckner signed the form. SSN 234-56-7801 on file\ncaf\xe9 \xa350\n",
		"Attending physician: [PERSON-NAME-REDACTED] signed the form. SSN [SSN-REDACTED] on file\ncaf\u00e9 \u00a350\n"},
	{"Latin-1 with one pair that is well-formed UTF-8",
		"caf\xc3\xa9. Attending physician: Dr. Zo\xeb Marchetti signed the form. SSN 234-56-7801 on file\n",
		"caf\u00e9. Attending physician: Dr. Zo" + replacement + " Marchetti signed the form. SSN [SSN-REDACTED] on file\n"},
	{"an invalid byte next to a value, in a text with no multi-byte character",
		"SSN 234-5\xff6-7801 on file and SSN 234-56-7801 on file\n",
		"SSN 234-5\u00ff6-7801 on file and SSN [SSN-REDACTED] on file\n"},
	{"only an invalid byte and ASCII",
		"note \xff SSN 234-56-7801 on file\n",
		"note \u00ff SSN [SSN-REDACTED] on file\n"},
	{"a literal U+FFFD and a stray byte",
		"x " + replacement + " \xff SSN 130\u201307\u20135728 on file, caf\u00e9 cr\u00e8me\n",
		"x " + replacement + " " + replacement + " SSN [SSN-REDACTED] on file, caf\u00e9 cr\u00e8me\n"},
}

func TestRedactTextReturnsValidUTF8ForEveryInput(t *testing.T) {
	for _, c := range libraryRedactRows {
		t.Run(c.name, func(t *testing.T) {
			res, err := ScanText(context.Background(), c.in, TextOptions{DisableConfigDiscovery: true})
			if err != nil {
				t.Fatal(err)
			}
			red, err := RedactText(c.in, res.Findings, StrategySimple)
			if err != nil {
				t.Fatal(err)
			}
			if !utf8.ValidString(red.Text) {
				t.Fatalf("Text is not valid UTF-8: %q", red.Text)
			}
			if red.Text != c.want {
				t.Errorf("Text = %q, want %q", red.Text, c.want)
			}
			for _, strategy := range []RedactStrategy{StrategyFormatPreserving, StrategySynthetic} {
				other, err := RedactText(c.in, res.Findings, strategy)
				if err != nil {
					t.Fatalf("%v: %v", strategy, err)
				}
				if !utf8.ValidString(other.Text) {
					t.Errorf("%v: Text is not valid UTF-8: %q", strategy, other.Text)
				}
			}
		})
	}
}

// With nothing to mask the text still comes back as read, not as the input's bytes.
func TestRedactTextWithNothingToMaskReturnsValidUTF8(t *testing.T) {
	in := "note \xff\xfe plain, caf\u00e9 cr\u00e8me\n"
	want := "note " + replacement + replacement + " plain, caf\u00e9 cr\u00e8me\n"
	red, err := RedactText(in, nil, StrategySimple)
	if err != nil {
		t.Fatal(err)
	}
	if red.Text != want || red.Count != 0 {
		t.Errorf("no findings: Text %q Count %d, want %q and 0", red.Text, red.Count, want)
	}
	red, err = RedactText(in, []Finding{{Type: "SSN", LineNumber: 1, Text: ""}}, StrategySimple)
	if err != nil {
		t.Fatal(err)
	}
	if red.Text != want || red.Count != 0 {
		t.Errorf("a finding with no text: Text %q Count %d, want %q and 0", red.Text, red.Count, want)
	}
	latin := "caf\xe9 \xa350\n"
	red, err = RedactText(latin, nil, StrategySimple)
	if err != nil {
		t.Fatal(err)
	}
	if red.Text != "caf\u00e9 \u00a350\n" {
		t.Errorf("a single-byte text: %q", red.Text)
	}
}

// Text that is valid UTF-8 is redacted as it is, a byte order mark included, as it always was.
func TestRedactTextKeepsTheByteOrderMarkOfValidUTF8(t *testing.T) {
	in := "\uFEFFSSN 234-56-7801 on file, caf\u00e9\n"
	res, err := ScanText(context.Background(), in, TextOptions{DisableConfigDiscovery: true})
	if err != nil || len(res.Findings) == 0 {
		t.Fatalf("findings %v, err %v", res, err)
	}
	red, err := RedactText(in, res.Findings, StrategySimple)
	if err != nil {
		t.Fatal(err)
	}
	if want := "\uFEFFSSN [SSN-REDACTED] on file, caf\u00e9\n"; red.Text != want {
		t.Errorf("Text = %q, want %q", red.Text, want)
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package rtf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1270. A reported value that the body spells once and a group the scan does not read spells again, in
// two runs, with an escape or percent-escaped, was left in the copy at exit 0. The reader now reads field
// results, text boxes and comments, so a value in them is placed through the span map, and the residue
// check reads the whole copy: a value left in any group refuses the copy.

const (
	value1270 = "234-56-7801"
	head1270  = "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss Calibri;}}\r\n\\pard\\plain\\f0 "
)

var strategies1270 = []redactors.RedactionStrategy{
	redactors.RedactionSimple, redactors.RedactionFormatPreserving, redactors.RedactionSynthetic,
}

// run1270 redacts doc with the strategy and returns the copy (empty when refused) and the error.
func run1270(t *testing.T, doc string, matches []detector.Match, strategy redactors.RedactionStrategy) (string, error) {
	t.Helper()
	r, dir := newRedactor(t)
	if strategy == redactors.RedactionSynthetic {
		r.SetSyntheticScope(redactors.NewSyntheticScope())
	}
	in := write(t, dir, "doc.rtf", doc)
	out := filepath.Join(dir, "out", "doc.rtf")
	res, err := r.RedactDocument(in, out, matches, strategy)
	if err != nil {
		if _, statErr := os.Stat(out); statErr == nil {
			t.Errorf("%s: refused with %q, and a copy was left at %s", strategy, err, out)
		}
		return "", err
	}
	written := res.RedactedFilePath
	if written == "" {
		written = out
	}
	got, rerr := os.ReadFile(written) // #nosec G304 -- test-local path
	if rerr != nil {
		t.Fatal(rerr)
	}
	return string(got), nil
}

// valuesLeft counts the value in the text of a copy with its control words removed, the issue's measure,
// and in the raw bytes.
func valuesLeft(s, v string) int {
	text := s
	for _, w := range []string{"\\insrsid1 ", "\\insrsid2 ", "\\insrsid3 ", "\\b ", "\\b0 ", "\\f1 ", "\\ul "} {
		text = strings.ReplaceAll(text, w, "")
	}
	text = strings.NewReplacer("{", "", "}", "", "\r", "", "\n", "").Replace(text)
	if n := strings.Count(text, v); n > 0 {
		return n
	}
	return strings.Count(s, v)
}

func ssnMatch1270() []detector.Match {
	return []detector.Match{{Text: value1270, Type: "SSN", Confidence: 100, Validator: "ssn"}}
}

func fld1270(inst, result string) string {
	return "{\\field{\\*\\fldinst{" + inst + "}}{\\fldrslt{" + result + "}}}"
}

// The issue's repeat.rtf: the number in the body and again in a MERGEFIELD result in two runs. The copy is
// written without it, with every strategy.
func TestAValueRepeatedInAFieldResultIsRedacted(t *testing.T) {
	doc := head1270 + "Employee record. Social Security Number " + value1270 + " is on file.\\par\r\n" +
		"\\pard\\plain\\f0 Confirmation: your number " + fld1270(" MERGEFIELD Ssn ", "{\\insrsid1 234-56-}{\\insrsid2 7801}") +
		" was received.\\par\r\n}"
	for _, s := range strategies1270 {
		got, err := run1270(t, doc, ssnMatch1270(), s)
		if err != nil {
			t.Errorf("%s: no copy: %v", s, err)
			continue
		}
		if n := valuesLeft(got, value1270); n != 0 {
			t.Errorf("%s: %d value(s) left in %q", s, n, got)
		}
		if !strings.Contains(got, "\\insrsid1") || !strings.Contains(got, "\\insrsid2") || !strings.Contains(got, "MERGEFIELD Ssn") {
			t.Errorf("%s: the field's markup was not kept: %q", s, got)
		}
	}
}

// The same for a text box and a comment, whose text is read now, and for a value across the end of a
// field result and the text after it.
func TestAValueInATextBoxACommentOrAFieldEdgeIsRedacted(t *testing.T) {
	for name, body := range map[string]string{
		"text box": "Note " + value1270 + ".\\par{\\shp{\\*\\shpinst{\\sp{\\sn a}{\\sv b}}{\\shptxt \\pard\\plain Number {\\insrsid1 234-56-}" +
			"{\\insrsid2 7801} is on file.\\par}}{\\shprslt{\\*\\do{\\dptxbxtext x}}}}",
		"comment": "Note " + value1270 + ".{\\*\\atnid JS}\\chatn{\\*\\annotation{\\*\\atnref 1}\\pard\\plain Number {\\insrsid1 234-56-}" +
			"{\\insrsid2 7801} is on file.}\\par",
		"field then text": "Note " + value1270 + ".\\par Number " + fld1270(" MERGEFIELD Ssn ", "234-56-") + "7801 is on file.\\par",
		"text then field": "Note " + value1270 + ".\\par Number 234-56-" + fld1270(" MERGEFIELD Ssn ", "7801") + " is on file.\\par",
		"three runs":      "Note " + value1270 + ".\\par Number " + fld1270(" MERGEFIELD Ssn ", "{\\insrsid1 234}-{\\insrsid2 56}-{\\insrsid3 7801}") + ".\\par",
	} {
		doc := head1270 + body + "\r\n}"
		for _, s := range strategies1270 {
			got, err := run1270(t, doc, ssnMatch1270(), s)
			if err != nil {
				t.Errorf("%s, %s: no copy: %v", name, s, err)
				continue
			}
			if n := valuesLeft(got, value1270); n != 0 {
				t.Errorf("%s, %s: %d value(s) left in %q", name, s, n, got)
			}
		}
	}
}

// A value left in a group the reader does not read refuses the copy, with every strategy, and no file
// is left: the Word 95 copy of a text box written in two runs, a mailto target with %40, a property written
// with an escape, a custom property, a style name, an unknown ignorable group.
func TestAValueLeftInAnyGroupRefusesTheCopy(t *testing.T) {
	mail := detector.Match{Text: "jane.roe@example.com", Type: "EMAIL", Confidence: 100, Validator: "email"}
	name := detector.Match{Text: "Jos\u00e9 Martinez", Type: "PERSON_NAME", Confidence: 92, Validator: "person_name"}
	for label, c := range map[string]struct {
		doc     string
		matches []detector.Match
	}{
		"the Word 95 copy of a text box, in two runs": {
			head1270 + "Number " + value1270 + ".\\par{\\shp{\\*\\shpinst{\\shptxt \\pard\\plain Number " + value1270 +
				".\\par}}{\\shprslt{\\*\\do\\dptxbx{\\dptxbxtext Number {\\b 234-56-}{\\b0 7801}.\\par}}}}}",
			ssnMatch1270(),
		},
		"a mailto target with %40": {
			head1270 + "Write to jane.roe@example.com or " +
				fld1270(`HYPERLINK "mailto:jane.roe%40example.com"`, "the team") + ".\\par}",
			[]detector.Match{mail},
		},
		"an author with an escape": {
			"{\\rtf1\\ansi\\ansicpg1252\\deff0{\\info{\\author Jos\\'e9 Martinez}}\\pard Review by Jos\\'e9 Martinez.\\par}",
			[]detector.Match{name},
		},
		"a custom property": {
			head1270 + "Number " + value1270 + ".\\par{\\*\\userprops {{\\propname P}\\proptype30{\\staticval {\\b 234-56-}7801}}}}",
			ssnMatch1270(),
		},
		"a style name": {
			"{\\rtf1\\ansi\\deff0{\\stylesheet{\\s1 Style {\\b 234-56-}7801;}}\\pard Number " + value1270 + ".\\par}",
			ssnMatch1270(),
		},
		"a group no reader knows": {
			head1270 + "Number " + value1270 + ".\\par{\\*\\somethingnew {\\b 234-56-}7801}}",
			ssnMatch1270(),
		},
	} {
		for _, s := range strategies1270 {
			got, err := run1270(t, c.doc, c.matches, s)
			if err == nil {
				t.Errorf("%s, %s: a copy was written: %q", label, s, got)
				continue
			}
			if !strings.Contains(err.Error(), "still holds reported value(s) of type "+c.matches[0].Type) {
				t.Errorf("%s, %s: refused with %q", label, s, err)
			}
			for _, secret := range []string{c.matches[0].Text} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("%s, %s: the error names the value: %q", label, s, err)
				}
			}
		}
	}
}

// Decoys: the same documents with the value gone from the group are written, and so is a document whose
// every-group text holds nothing reported. A picture's hex and an object's data are not text.
func TestNothingLeftInAnyGroupIsWritten(t *testing.T) {
	mail := detector.Match{Text: "jane.roe@example.com", Type: "EMAIL", Confidence: 100, Validator: "email"}
	for label, c := range map[string]struct {
		doc     string
		matches []detector.Match
	}{
		"a copy in a text box that holds another number": {
			head1270 + "Number " + value1270 + ".\\par{\\shp{\\*\\shpinst{\\shptxt \\pard\\plain Number " + value1270 +
				".\\par}}{\\shprslt{\\*\\do\\dptxbx{\\dptxbxtext Number {\\b 111-22-}{\\b0 3333}.\\par}}}}}",
			ssnMatch1270(),
		},
		"a mailto target for another address": {
			head1270 + "Write to jane.roe@example.com or " + fld1270(`HYPERLINK "mailto:other%40example.com"`, "the team") + ".\\par}",
			[]detector.Match{mail},
		},
		"a property without the value": {
			"{\\rtf1\\ansi\\deff0{\\info{\\author Someone Else}}\\pard Number " + value1270 + ".\\par}",
			ssnMatch1270(),
		},
		"hex in a picture and an object": {
			head1270 + "Number " + value1270 + ".\\par{\\pict\\wmetafile8 2334353637383930}{\\object{\\*\\objdata 2334353637}{\\result x}}}",
			ssnMatch1270(),
		},
	} {
		for _, s := range strategies1270 {
			got, err := run1270(t, c.doc, c.matches, s)
			if err != nil {
				t.Errorf("%s, %s: no copy: %v", label, s, err)
				continue
			}
			if strings.Contains(got, c.matches[0].Text) {
				t.Errorf("%s, %s: the value is in the copy: %q", label, s, got)
			}
		}
	}
}

// The author of the issue's author.rtf: reported in the body, written again in the properties with an
// escape. The copy is refused and the error says which type is left.
func TestAnAuthorWrittenWithAnEscapeIsRefused(t *testing.T) {
	doc := "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss Calibri;}}{\\info{\\title Facilities review}" +
		"{\\author Jos\\'e9 Martinez}{\\operator Jos\\'e9 Martinez}}\r\n\\pard\\plain\\f0 Review prepared by Jos\\'e9 Martinez for the board.\\par\r\n}"
	m := []detector.Match{{Text: "Jos\u00e9 Martinez", Type: "PERSON_NAME", Confidence: 92, Validator: "person_name"}}
	for _, s := range strategies1270 {
		if got, err := run1270(t, doc, m, s); err == nil {
			t.Errorf("%s: a copy was written: %q", s, got)
		}
	}
}

func TestPercentDecode(t *testing.T) {
	for in, want := range map[string]string{
		"mailto:jane.roe%40example.com": "mailto:jane.roe@example.com",
		"a%2Fb%2fc":                     "a/b/c",
		"100%":                          "100%",
		"%4":                            "%4",
		"%zz%40":                        "%zz@",
		"%%40":                          "%@",
		"plain":                         "plain",
		"":                              "",
	} {
		if got := percentDecode(in); got != want {
			t.Errorf("percentDecode(%q) = %q, want %q", in, got, want)
		}
	}
}

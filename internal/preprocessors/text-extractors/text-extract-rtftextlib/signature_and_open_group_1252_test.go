// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// The router routes a file named .rtf on HasSignature of its first 512 bytes (#1252), and this reader
// decides NotRTF on the whole file with the same function. HasSignature must therefore answer from the
// first few bytes alone, or the two could disagree about one file.
func TestHasSignatureAnswersFromTheFirstBytes(t *testing.T) {
	doc := "{\\rtf1\\ansi\\deff0 {\\pict\\bin4 \x00\x01\x02\x03}Body\\par }"
	inputs := []string{
		doc,
		"\xEF\xBB\xBF" + doc,
		"\r\n" + doc,        // not at byte 0: not RTF, here and in the reader
		"{\\RTF1 Body}",     // control words are case-sensitive
		"{\\rt",             // too short
		"\xEF\xBB\xBF{\\rt", // a BOM, then too short
		"",
		"plain text, nothing else",
		"%PDF-1.4\n",
	}
	want := []bool{true, true, false, false, false, false, false, false, false}
	for i, in := range inputs {
		data := []byte(in)
		if got := HasSignature(data); got != want[i] {
			t.Errorf("HasSignature(%q) = %v, want %v", in, got, want[i])
		}
		// Every prefix of 8 bytes or more gives the whole input's answer: 3 bytes of BOM and 5 of
		// signature are all it reads.
		for k := 8; k <= len(data); k++ {
			if HasSignature(data[:k]) != HasSignature(data) {
				t.Errorf("HasSignature(%q[:%d]) differs from the whole input's answer", in, k)
			}
		}
		tc, err := ExtractFromBytes("x.rtf", data)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if tc.NotRTF == HasSignature(data) {
			t.Errorf("%q: NotRTF=%v while HasSignature=%v; the reader must decide on the same test", in, tc.NotRTF, HasSignature(data))
		}
	}
}

const (
	head1252 = "{\\rtf1\\ansi\\deff0 "
	note1252 = "Payroll record for the facilities team. Social Security Number 536-48-2173 is on file.\\par "
)

// A wrong \binN count reads the picture's raw bytes as markup. When those bytes hold an unmatched '{',
// the picture's own '}' closes it instead, the skipped \pict stays open, and the rest of the document is
// skipped with it. That has to be disclosed: measured before this, the number after such a picture
// gave no finding at exit 0, also under --fail-on-incomplete.
func TestASkippedGroupStillOpenAtTheEndIsDisclosed(t *testing.T) {
	raw := "\x00\x01{{{\xff\xfe\x00"
	for _, count := range []string{"0", "-297", "", "99999999999999999999"} {
		doc := head1252 + "{\\pict\\jpegblip\\bin" + count + " " + raw + "}" + note1252 + "}"
		tc, err := ExtractFromBytes("x.rtf", []byte(doc))
		if err != nil {
			t.Fatalf("\\bin%s: %v", count, err)
		}
		if strings.Contains(tc.Text, "536-48-2173") {
			t.Fatalf("\\bin%s: the fixture no longer loses the paragraph, so this test proves nothing: %q", count, tc.Text)
		}
		// The paragraph's own \par is inside the skipped picture, so the reader reads on from there
		// (#1264), after the number: the note says the file ends inside groups and that text was lost.
		if !strings.Contains(tc.ExtractionWarning, "the file ends inside 3 group(s)") ||
			tc.ExtractionCause != coverage.CauseCutShort {
			t.Errorf("\\bin%s: warning %q cause %v; the paragraph after the picture was not read and nothing "+
				"says so", count, tc.ExtractionWarning, tc.ExtractionCause)
		}
	}

	// The number before such a picture is read, and the note still says the rest was not.
	tc, err := ExtractFromBytes("x.rtf", []byte(head1252+note1252+"{\\pict\\bin0 "+raw+"}}"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tc.Text, "536-48-2173") || tc.ExtractionWarning == "" {
		t.Errorf("number before the picture: text %q, warning %q", tc.Text, tc.ExtractionWarning)
	}
}

// Decoys for the disclosure above: it must not fire on a document the reader reads whole.
func TestAClosedOrUnskippedGroupIsNotDisclosed(t *testing.T) {
	for name, doc := range map[string]string{
		// The same raw bytes with a correct count: stepped over, braces and all.
		"correct count": head1252 + "{\\pict\\jpegblip\\bin8 \x00\x01{{{\xff\xfe\x00}" + note1252 + "}",
		// A wrong count whose bytes are balanced: read as markup inside the picture, which still closes.
		// (A document that leaves out its final '}' is now disclosed: see TestAnUnclosedGroupIsDisclosed.)
		"balanced bytes": head1252 + "{\\pict\\jpegblip\\bin0 \x00\x01{}\xff}" + note1252 + "}",
		"hex picture":    head1252 + "{\\pict\\jpegblip ffd8ffe0}" + note1252 + "}",
	} {
		tc, err := ExtractFromBytes("x.rtf", []byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tc.ExtractionWarning != "" {
			t.Errorf("%s: read with a note %q", name, tc.ExtractionWarning)
		}
		if !strings.Contains(tc.Text, "536-48-2173") {
			t.Errorf("%s: number not extracted: %q", name, tc.Text)
		}
	}
}

// A \bin blob that runs past the end of the input leaves its group open too. skipBinary has already
// said the rest was not read, so the open group must not add a second note for the same cause.
func TestABlobPastTheEndIsDisclosedOnce(t *testing.T) {
	tc, err := ExtractFromBytes("x.rtf", []byte(head1252+note1252+"{\\pict\\jpegblip\\bin100000 \x00\x01}"+note1252+"}"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(tc.ExtractionWarning, "rtf: "); n != 1 || !strings.Contains(tc.ExtractionWarning, "declared more bytes") {
		t.Errorf("want exactly the blob's note, got %d note(s): %q", n, tc.ExtractionWarning)
	}
	if tc.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("cause %v, want cut short", tc.ExtractionCause)
	}
}

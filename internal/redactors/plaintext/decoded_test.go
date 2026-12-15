// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package plaintext

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// The redactor's half of #1254 and #1255, below core: EscapeForRedaction keeps the U+FFFD inside a
// reported value and lets every other replaced byte be written back, and RedactContent writes the copy
// in the decision its reader carried. Values are synthetic.

func TestEscapeForRedactionKeepsTheBytesOfAValueAndRestoresTheRest(t *testing.T) {
	raw := []byte("a \xfe b\nkey=ab\xffcd-1234-ef\nagain ab\xffcd-1234-ef here\nend \xff\n\u00e9\u00e9\u00e9\u00e9\u00e9\n")
	text, dec := preprocessors.DecodeText(raw)
	if dec.Encoding != preprocessors.EncodingUTF8 || dec.Replaced() != 4 {
		t.Fatalf("fixture read as %v with %d replaced, want utf-8 with 4", dec.Encoding, dec.Replaced())
	}
	value := "ab\uFFFDcd-1234-ef"
	m := detector.Match{Text: value, LineNumber: 2, Type: "API_KEY_OR_SECRET", Confidence: 90,
		Context: detector.ContextInfo{FullLine: "key=" + value}}

	work, writeBack, err := EscapeForRedaction(text, dec, []detector.Match{m})
	if err != nil {
		t.Fatal(err)
	}
	// Both copies of the value keep their U+FFFD, so the positional pass and the sweep find them;
	// the two bytes outside the value do not.
	if strings.Count(work, value) != 2 {
		t.Fatalf("the value is not findable twice in the text to redact: %q", work)
	}
	if strings.Count(work, "\uFFFD") != 2 {
		t.Errorf("work holds %d U+FFFD, want the 2 inside the value: %q", strings.Count(work, "\uFFFD"), work)
	}

	out, _, err := NewPlainTextRedactor(nil, nil).RedactString(work, []detector.Match{m}, redactors.RedactionSimple)
	if err != nil {
		t.Fatal(err)
	}
	got := writeBack.Encode(out)
	if bytes.Contains(got, []byte("cd-1234-ef")) {
		t.Errorf("the value survived: %q", got)
	}
	for _, line := range [][]byte{[]byte("a \xfe b\n"), []byte("end \xff\n")} {
		if !bytes.Contains(got, line) {
			t.Errorf("line %q, which holds no value, was not written back: %q", line, got)
		}
	}

	// Decoy: with no value holding a U+FFFD, every replaced byte is written back.
	plain := detector.Match{Text: "1234", LineNumber: 2, Type: "X", Context: detector.ContextInfo{FullLine: "key=" + value}}
	work, writeBack, err = EscapeForRedaction(text, dec, []detector.Match{plain})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(work, "\uFFFD") || !bytes.Equal(writeBack.Encode(work), raw) {
		t.Errorf("with no value holding U+FFFD the input was not written back as it was: %q", writeBack.Encode(work))
	}
}

// TestEscapeForRedactionRefusesQuadraticWork: thousands of distinct reported values that each hold a
// byte, in a text with thousands of such bytes, would take values x bytes tries to place; past the
// bound the copy is refused rather than given quadratic time, and the refusal names counts only.
func TestEscapeForRedactionRefusesQuadraticWork(t *testing.T) {
	var b strings.Builder
	var ms []detector.Match
	for i := 0; i < 6000; i++ {
		key := "k" + strings.Repeat(string(rune('a'+i%26)), 8) + strings.Repeat(string(rune('A'+i/26%26)), 8) +
			string(rune('0'+i/676%10)) + string(rune('0'+i/6760%10))
		line := "id caf\u00e9 cr\u00e8me key = " + key + "\xff" + key + " note \xfe end\n"
		b.WriteString(line)
		ms = append(ms, detector.Match{Text: key + "\uFFFD" + key, LineNumber: i + 1, Type: "API_KEY_OR_SECRET"})
	}
	text, dec := preprocessors.DecodeString(b.String())
	_, _, err := EscapeForRedaction(text, dec, ms)
	if !errors.Is(err, ErrCannotRestoreBytes) {
		t.Fatalf("err = %v, want ErrCannotRestoreBytes for %d values against %d replaced bytes in %d bytes",
			err, len(ms), dec.Replaced(), len(text))
	}
	if strings.Contains(err.Error(), "cr\u00e8me") || strings.Contains(err.Error(), "kaaaa") {
		t.Errorf("the refusal quotes the text: %v", err)
	}
	// Decoy: a hundred such values is placed, not refused.
	_, _, err = EscapeForRedaction(text, dec, ms[:100])
	if err != nil {
		t.Errorf("a hundred values were refused: %v", err)
	}
}

func TestEscapeForRedactionRefusesATextItsDecodingDidNotProduce(t *testing.T) {
	_, dec := preprocessors.DecodeText([]byte("a\xffb \u00e9\u00e9\n"))
	if _, _, err := EscapeForRedaction("no replacement here", dec, nil); !errors.Is(err, ErrCannotRestoreBytes) {
		t.Errorf("err = %v, want ErrCannotRestoreBytes", err)
	}
}

// TestDecodingOfReadsTheCarriedDecision: RedactContent writes in the decision the reader carried, and
// decides on the WHOLE file only for content that carries none; never on a prefix.
func TestDecodingOfReadsTheCarriedDecision(t *testing.T) {
	dir := t.TempDir()
	// A Latin-1 file whose first 512 bytes are ASCII: the 512-byte decision called it UTF-8 (#1254).
	raw := append(bytes.Repeat([]byte("plain ascii filler line\n"), 30), []byte("Zo\xeb Br\xfcckner\n")...)
	path := filepath.Join(dir, "late.txt")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	text, dec := preprocessors.DecodeText(raw)

	carried := &preprocessors.ProcessedContent{OriginalPath: path, Text: text,
		Sections: []preprocessors.ContentSection{{Text: text, Decoding: &dec}}}
	if got := decodingOf(carried); got.Encoding != preprocessors.EncodingLegacy8Bit {
		t.Errorf("carried decision: %v, want legacy-8bit", got.Encoding)
	}

	bare := &preprocessors.ProcessedContent{OriginalPath: path, Text: text}
	if got := decodingOf(bare); got.Encoding != preprocessors.EncodingLegacy8Bit {
		t.Errorf("no carried decision: %v, want legacy-8bit, decided on the whole file", got.Encoding)
	}

	// A section that is not the whole text does not speak for it.
	partial := &preprocessors.ProcessedContent{OriginalPath: filepath.Join(dir, "missing"), Text: text + "more",
		Sections: []preprocessors.ContentSection{{Text: text, Decoding: &dec}}}
	if got := decodingOf(partial); got.Encoding != preprocessors.EncodingUTF8 {
		t.Errorf("a section that is not the text, and no file: %v, want the zero decision (utf-8)", got.Encoding)
	}
}

// TestRedactContentWritesTheCopyInTheCarriedDecision drives the preprocessor and RedactContent the way
// the worker pool does, on the four files of #1254.
func TestRedactContentWritesTheCopyInTheCarriedDecision(t *testing.T) {
	names := "Zo\u00eb Br\u00fcckner, caf\u00e9\n"
	fill := bytes.Repeat([]byte("plain filler line with nothing to report in it\n"), 14)
	latin1 := []byte("Zo\xeb Br\xfcckner, caf\xe9\n")
	ssn := []byte("SSN 130-07-5728 on file\n")
	cases := map[string][]byte{
		"latin1-early":   bytes.Join([][]byte{latin1, ssn, fill}, nil),
		"latin1-late":    bytes.Join([][]byte{ssn, fill, latin1}, nil),
		"utf8-control":   bytes.Join([][]byte{[]byte(names), ssn, fill}, nil),
		"utf8-late-byte": bytes.Join([][]byte{[]byte(names), ssn, fill, []byte("ref \xff\n")}, nil),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, name+".txt")
			if err := os.WriteFile(src, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			content, err := preprocessors.NewPlainTextPreprocessorWithConfig(true).Process(src)
			if err != nil {
				t.Fatal(err)
			}
			line := 2
			if name == "latin1-late" {
				line = 1
			}
			m := detector.Match{Text: "130-07-5728", LineNumber: line, Type: "SSN", Confidence: 100,
				Context: detector.ContextInfo{FullLine: "SSN 130-07-5728 on file"}}
			dst := filepath.Join(dir, "out.txt")
			if _, err := NewPlainTextRedactor(nil, nil).RedactContent(content, dst, []detector.Match{m}, redactors.RedactionSimple); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(dst)
			if err != nil {
				t.Fatal(err)
			}
			want := bytes.Replace(raw, []byte("130-07-5728"), []byte("[SSN-REDACTED]"), 1)
			if !bytes.Equal(got, want) {
				t.Errorf("the copy differs from the original outside the masked value:\n got %q\nwant %q", got, want)
			}
		})
	}
}

// TestRedactContentDoesNotDecideAgain: the copy is written in the decision the reader made when it
// read the file, even when the file has changed on disk since. The writer used to read the file again
// to decide (#1254); a file replaced between the scan and the write must not change how the scanned
// text is written.
func TestRedactContentDoesNotDecideAgain(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "late.txt")
	raw := append(bytes.Repeat([]byte("plain ascii filler line\n"), 30), []byte("Zo\xeb Br\xfcckner, SSN 130-07-5728\n")...)
	if err := os.WriteFile(src, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := preprocessors.NewPlainTextPreprocessorWithConfig(true).Process(src)
	if err != nil {
		t.Fatal(err)
	}
	// Replaced after the scan by valid UTF-8 of another length.
	if err := os.WriteFile(src, []byte("now valid UTF-8: caf\u00e9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := detector.Match{Text: "130-07-5728", LineNumber: 31, Type: "SSN", Confidence: 100,
		Context: detector.ContextInfo{FullLine: "Zo\u00eb Br\u00fcckner, SSN 130-07-5728"}}
	dst := filepath.Join(dir, "out.txt")
	if _, err := NewPlainTextRedactor(nil, nil).RedactContent(content, dst, []detector.Match{m}, redactors.RedactionSimple); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if want := bytes.Replace(raw, []byte("130-07-5728"), []byte("[SSN-REDACTED]"), 1); !bytes.Equal(got, want) {
		t.Errorf("the copy was not written in the scan's decision:\n got %q\nwant %q", got[len(got)-40:], want[len(want)-40:])
	}
}

// TestRedactDocumentWritesAStrayByteBack: the raw-file entry (the SVG redactor reuses it) makes the
// same decision on the same bytes.
func TestRedactDocumentWritesAStrayByteBack(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "in.txt"), filepath.Join(dir, "out.txt")
	raw := []byte("note \xff\nSSN 130\u201307\u20135728 on file\ncaf\u00e9\n")
	if err := os.WriteFile(src, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m := detector.Match{Text: "130\u201307\u20135728", LineNumber: 2, Type: "SSN", Confidence: 100}
	if _, err := NewPlainTextRedactor(nil, nil).RedactDocument(src, dst, []detector.Match{m}, redactors.RedactionSimple); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte("note \xff\nSSN [SSN-REDACTED] on file\ncaf\u00e9\n"); !bytes.Equal(got, want) {
		t.Errorf("RedactDocument = %q, want %q", got, want)
	}
}

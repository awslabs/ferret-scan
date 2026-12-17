// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// These tests are for #1265 (points 1 and 2) and #1272.
//
// A file named .rtf or .svg that is not in that format is read as the text it is: through DecodeText,
// as the same bytes named .txt are. Before, its raw bytes went to the validators, so UTF-16 text (what
// Windows PowerShell 5.1 writes) reached them with a NUL byte between its characters and reported
// nothing, at exit 0.

const number1265 = "234-56-7801"

const text1265 = "Employee record for the facilities team.\r\nSocial Security Number " + number1265 + " is on file.\r\n"

func utf16Bytes(s string, bigEndian, bom bool) []byte {
	var out []byte
	put := func(u uint16) {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	if bom {
		put(0xFEFF)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		put(u)
	}
	return out
}

func write1265(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestANonRTFFileNamedRTFIsReadAsTheTextItIs(t *testing.T) {
	accented := "Prepared by Zo\u00eb Ex\u00e1mple.\r\n" + text1265
	cp1252 := make([]byte, 0, len(accented))
	for _, r := range accented {
		cp1252 = append(cp1252, byte(r)) // every rune here is below U+0100
	}
	cases := []struct {
		name string
		data []byte
		want string // the text the same bytes named .txt give
	}{
		{"utf8", []byte(text1265), text1265},
		{"utf16le-bom", utf16Bytes(text1265, false, true), text1265},
		{"utf16be-bom", utf16Bytes(text1265, true, true), text1265},
		{"utf16le-nobom", utf16Bytes(text1265, false, false), text1265},
		{"utf16be-nobom", utf16Bytes(text1265, true, false), text1265},
		{"cp1252", cp1252, accented},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := write1265(t, dir, "note.rtf", tc.data)
			got, err := NewTextPreprocessor().Process(p)
			if err != nil || got == nil || !got.Success {
				t.Fatalf("Process: %v, %+v", err, got)
			}
			if strings.ContainsRune(got.Text, 0) {
				t.Errorf("the text holds a NUL byte, so it is undecoded UTF-16: %q", got.Text)
			}
			if !strings.Contains(got.Text, number1265) {
				t.Errorf("the number is not in the text: %q", got.Text)
			}
			// The whole result: the same text the plain-text reader gives for the same bytes.
			twin := write1265(t, dir, "note.txt", tc.data)
			ref, err := NewPlainTextPreprocessorWithConfig(false).Process(twin)
			if err != nil || ref == nil {
				t.Fatalf("plain-text reader: %v", err)
			}
			if got.Text != ref.Text {
				t.Errorf("text differs from the same bytes named .txt:\n got %q\nwant %q", got.Text, ref.Text)
			}
			if !strings.Contains(got.Format, "not an RTF") {
				t.Errorf("Format = %q; it must say the file is not RTF", got.Format)
			}
			if got.ExtractionWarning != "" || got.ExtractionCause.Known() {
				t.Errorf("a fully read file stated a note: %q cause %v", got.ExtractionWarning, got.ExtractionCause)
			}
		})
	}
}

// A decoy: UTF-16 text with no number in it stays silent, and a real RTF document is untouched by the
// change (its value split across a formatting run is still put together, its markup still dropped).
func TestRTFDecoysOfTheDecodingChange(t *testing.T) {
	dir := t.TempDir()
	p := write1265(t, dir, "plain.rtf", utf16Bytes("Nothing to report here.\r\n", false, true))
	got, err := NewTextPreprocessor().Process(p)
	if err != nil || !got.Success {
		t.Fatalf("Process: %v", err)
	}
	if got.Text != "Nothing to report here.\r\n" {
		t.Errorf("text = %q", got.Text)
	}

	doc := "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Calibri;}}\\f0 Social Security Number 234-56-\\b 7801\\b0  is on file.\\par}\r\n"
	for _, c := range []struct{ name, body string }{{"split.rtf", doc}, {"bom.rtf", "\xef\xbb\xbf" + doc}} {
		p = write1265(t, dir, c.name, []byte(c.body))
		got, err = NewTextPreprocessor().Process(p)
		if err != nil || !got.Success {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !strings.Contains(got.Text, number1265) || strings.Contains(got.Text, `\rtf`) || strings.Contains(got.Text, "Calibri") {
			t.Errorf("%s: a real RTF document is no longer read as RTF: %q", c.name, got.Text)
		}
		if got.Format != "Rich Text Format" {
			t.Errorf("%s: Format = %q", c.name, got.Format)
		}
	}
}

const drawing1265 = `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n" +
	`<svg xmlns="http://www.w3.org/2000/svg" width="420" height="40">` +
	`<path d="M 123-45-6789 L 10 20"/>` +
	`<text x="4" y="24">Social Security Number ` + number1265 + ` is on file.</text></svg>` + "\r\n"

func TestAUTF16SVGDrawingIsReadAsADrawing(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"le-bom", utf16Bytes(drawing1265, false, true)},
		{"be-bom", utf16Bytes(drawing1265, true, true)},
		{"le-nobom", utf16Bytes(drawing1265, false, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := write1265(t, t.TempDir(), "drawing.svg", tc.data)
			got, err := NewTextPreprocessor().Process(p)
			if err != nil || got == nil || !got.Success {
				t.Fatalf("Process: %v, %+v", err, got)
			}
			// The whole result: the text node and nothing of the markup, the same as the UTF-8 drawing.
			if want := "Social Security Number " + number1265 + " is on file.\n"; got.Text != want {
				t.Errorf("text = %q, want %q", got.Text, want)
			}
			if got.Format != "SVG Image" {
				t.Errorf("Format = %q; a UTF-16 drawing is an SVG drawing", got.Format)
			}
			if got.ExtractionWarning != "" || got.ExtractionCause.Known() {
				t.Errorf("the drawing was fully read but states %q (cause %v)", got.ExtractionWarning, got.ExtractionCause)
			}

			utf8Twin := write1265(t, t.TempDir(), "drawing.svg", []byte(strings.Replace(drawing1265, "UTF-16", "UTF-8", 1)))
			ref, err := NewTextPreprocessor().Process(utf8Twin)
			if err != nil || ref.Text != got.Text {
				t.Errorf("the UTF-8 drawing reads differently: %q (%v)", ref.Text, err)
			}
		})
	}
}

func TestAUTF16FileNamedSVGThatIsNotADrawingIsReadAsText(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"text.svg": text1265,
		"html.svg": "<html><body>Social Security Number " + number1265 + "</body></html>\r\n",
	} {
		p := write1265(t, dir, name, utf16Bytes(body, false, true))
		got, err := NewTextPreprocessor().Process(p)
		if err != nil || !got.Success {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Text != body {
			t.Errorf("%s: text = %q, want %q", name, got.Text, body)
		}
		if !strings.Contains(got.Format, "not an SVG") {
			t.Errorf("%s: Format = %q", name, got.Format)
		}
	}
}

func TestXMLDeclarationIsReadAsUTF8OnlyForTheDeclaration(t *testing.T) {
	// A decoy: the word encoding in the body of the drawing is not a declaration and is not touched.
	body := "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>encoding=\"UTF-16\" " + number1265 + "</text></svg>"
	c, ok := svgFromUTF16("a.svg", body)
	if !ok || !strings.Contains(c.Text, `encoding="UTF-16" `+number1265) {
		t.Errorf("ok=%v, text %+v", ok, c)
	}
	for _, decl := range []string{`<?xml version="1.0" encoding='UTF-16'?>`, `<?xml encoding="utf-16" version="1.0"?>`} {
		if c, ok := svgFromUTF16("a.svg", decl+body); !ok || c.ExtractionWarning != "" {
			t.Errorf("%s: ok=%v %+v", decl, ok, c)
		}
	}
}

// #1272: a well-formed RTF file over the reader's own cap is a file that is too large, with the
// reader's limit, and nothing is scanned.
func TestAnRTFFileOverTheReadersCapIsTooLarge(t *testing.T) {
	const capBytes = 64 << 20
	dir := t.TempDir()
	p := filepath.Join(dir, "over-cap.rtf")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{\rtf1\ansi Social Security Number ` + number1265 + `\par}`); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(capBytes + 1); err != nil { // sparse: the size is what matters
		t.Fatal(err)
	}
	_ = f.Close()

	got, err := NewTextPreprocessor().Process(p)
	if err != nil || got == nil {
		t.Fatalf("Process: %v, %+v", err, got)
	}
	if got.ExtractionCause != coverage.CauseTooLarge {
		t.Errorf("cause = %v, want too large", got.ExtractionCause)
	}
	if !strings.Contains(got.ExtractionWarning, "64 MiB") || !strings.Contains(got.ExtractionWarning, "NOT scanned") {
		t.Errorf("the note does not name the limit and say nothing was scanned: %q", got.ExtractionWarning)
	}
	if got.Text != "" {
		t.Errorf("a refused file produced text: %q", got.Text)
	}

	// A decoy: the same file one byte smaller is read.
	if err := os.Truncate(p, capBytes); err != nil {
		t.Fatal(err)
	}
	got, err = NewTextPreprocessor().Process(p)
	if err != nil || !got.Success || got.ExtractionCause == coverage.CauseTooLarge || !strings.Contains(got.Text, number1265) {
		t.Errorf("a file at the cap is no longer read: %v, cause %v, %d bytes of text", err, got.ExtractionCause, len(got.Text))
	}
}

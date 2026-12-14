// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"archive/zip"
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	textextractrtftextlib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/text-extractors/text-extract-rtftextlib"
)

// The #1252 fixtures: the files of the issue's mkrtfbin.py, built here byte for byte, and files named
// .rtf that are something else. The number is made up.
//
// An RTF document may store a picture as raw bytes after \binN. With those bytes in the first 512, the
// router's byte-by-byte text sniff called the file binary ("Unsupported file type": skipped, exit 0
// under --fail-on-incomplete) or text carrying NUL bytes (refused), and the RTF reader, which steps
// over the picture by its length, never saw it.

const jpeg1252Hex = "ffd8ffe000104a46494600010100000100010000ffdb004300140e0f120f0d14121012171514181e32211e1c1c" +
	"1e3d2c2e243249404c4b47404645505a736250556d5645466488656d777b8182814e608d978c7d96737e817cff" +
	"c0000b080008000801011100ffc40014000100000000000000000000000000000000ffc4001410010000000000" +
	"0000000000000000000000ffda0008010100003f003fffd9"

const (
	ssn1252  = "536-48-2173"
	head1252 = "{\\rtf1\\ansi\\deff0 "
	note1252 = "Payroll record for the facilities team. Social Security Number " + ssn1252 + " is on file.\\par "
)

var pad1252 = strings.Repeat("The facilities team met on Tuesday and found nothing to report for the quarter.\\par ", 8)

func jpeg1252(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(jpeg1252Hex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rawPict1252(data []byte) string {
	return fmt.Sprintf("{\\pict\\jpegblip\\picw8\\pich8\\bin%d ", len(data)) + string(data) + "}"
}

// rtfFiles1252 are the seven files of the issue: the first three hold raw bytes in their first 512
// bytes, the other four are its controls.
func rtfFiles1252(t *testing.T) map[string][]byte {
	j := jpeg1252(t)
	hexed := "{\\pict\\jpegblip\\picw8\\pich8 " + hex.EncodeToString(j) + "}"
	return map[string][]byte{
		"early.rtf": []byte(head1252 + rawPict1252(j) + note1252 + "}"),
		"after.rtf": []byte(head1252 + note1252 + rawPict1252(j) + "}"),
		"small.rtf": []byte(head1252 + rawPict1252(j[:16]) + note1252 + pad1252 + "}"),
		"late.rtf":  []byte(head1252 + note1252 + pad1252 + rawPict1252(j) + "}"),
		"tail.rtf":  []byte(head1252 + pad1252 + rawPict1252(j) + note1252 + "}"),
		"hex.rtf":   []byte(head1252 + hexed + note1252 + "}"),
		"plain.rtf": []byte(head1252 + note1252 + "}"),
	}
}

func write1252(t *testing.T, dir, name string, body []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func router1252(t *testing.T) *FileRouter {
	t.Helper()
	fr := NewFileRouter(false)
	RegisterDefaultPreprocessors(fr)
	fr.InitializePreprocessors(CreateRouterConfig(false))
	return fr
}

func prefix1252(b []byte) []byte {
	if len(b) > 512 {
		return b[:512]
	}
	return b
}

// TestRTFWithRawBytesInTheSniffWindowIsRead is the issue's first two acceptance boxes: early.rtf,
// after.rtf and small.rtf reach the RTF reader and report the number, the four controls are read as
// before, and the answer does not depend on --enable-preprocessors, as it did not for an RTF file on
// main (the RTF reader runs for a file the text branch admits, with the flag on or off).
func TestRTFWithRawBytesInTheSniffWindowIsRead(t *testing.T) {
	fr := router1252(t)
	dir := t.TempDir()
	files := rtfFiles1252(t)
	files["EARLY_UPPER.RTF"] = files["early.rtf"]
	files["early_bom.rtf"] = append([]byte("\xEF\xBB\xBF"), files["early.rtf"]...)

	rawInWindow := map[string]bool{"early.rtf": true, "after.rtf": true, "small.rtf": true,
		"EARLY_UPPER.RTF": true, "early_bom.rtf": true}
	for name, body := range files {
		t.Run(name, func(t *testing.T) {
			// Non-vacuity: the files the rule is for really are the ones the byte sniff refuses, and the
			// controls really are text to it. Without this a fixture edit could make the test pass on main.
			sniffed := preprocessors.ClassifyTextBytes(prefix1252(body))
			if rawInWindow[name] == (sniffed == preprocessors.TextSniffText) {
				t.Fatalf("fixture %s: byte sniff verdict %v, raw bytes in the window %v", name, sniffed, rawInWindow[name])
			}
			p := write1252(t, dir, name, body)
			for _, enable := range []bool{true, false} {
				ok, reason := fr.CanProcessFile(p, enable)
				if !ok {
					t.Fatalf("enablePreprocessors=%v: refused (%q); an RTF document must reach the RTF reader "+
						"whatever its first 512 bytes hold", enable, reason)
				}
				if !CanProcessType(p, enable) {
					t.Errorf("enablePreprocessors=%v: CanProcessType false, so an oversize copy would be refused "+
						"for size in silence", enable)
				}
			}
			got, err := fr.ProcessFile(p, nil)
			if err != nil {
				t.Fatalf("ProcessFile: %v", err)
			}
			if got.ProcessorType != "Text Extractor" {
				t.Errorf("processed by %q, want the RTF reader (Text Extractor)", got.ProcessorType)
			}
			if !strings.Contains(got.Text, ssn1252) {
				t.Errorf("the number did not reach the text: %q", got.Text)
			}
			// The picture is stepped over by its length: its bytes must not reach the validators.
			if strings.Contains(got.Text, "JFIF") || strings.ContainsRune(got.Text, 0) {
				t.Errorf("bytes of the picture reached the text: %q", got.Text)
			}
			if got.ExtractionWarning != "" {
				t.Errorf("a well-formed document was read with a note: %q", got.ExtractionWarning)
			}
		})
	}
}

// docx1252 is a minimal .docx whose body holds the number.
func docx1252(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, part := range [][2]string{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
			`<w:body><w:p><w:r><w:t>Social Security Number ` + ssn1252 + `</w:t></w:r></w:p></w:body></w:document>`},
	} {
		w, err := z.Create(part[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(part[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestFileNamedRTFThatIsNeitherRTFNorTextIsNotExamined is the issue's third box. A file named .rtf
// without the RTF signature whose bytes are not text is refused as a coverage loss with a reason, not
// skipped as an unsupported type, and the decoys keep main's answer: a text file named .rtf is read as
// text, an empty one is read, text carrying a NUL keeps its own refusal, and the same bytes under a name
// no reader claims, or under .svg, stay an unsupported type.
func TestFileNamedRTFThatIsNeitherRTFNorTextIsNotExamined(t *testing.T) {
	fr := router1252(t)
	dir := t.TempDir()
	j := jpeg1252(t)
	random := make([]byte, 4096)
	rand.New(rand.NewSource(1252)).Read(random)
	early := rtfFiles1252(t)["early.rtf"]

	refused := map[string][]byte{
		"jpeg.rtf":   j,
		"random.rtf": random,
		"docx.rtf":   docx1252(t),
		// The signature not at byte 0: the reader would not read it as RTF either.
		"leading_newline.rtf": append([]byte("\r\n"), early...),
	}
	for name, body := range refused {
		p := write1252(t, dir, name, body)
		for _, enable := range []bool{true, false} {
			ok, reason := fr.CanProcessFile(p, enable)
			if ok {
				t.Errorf("%s (enablePreprocessors=%v): admitted as %q; the reader would scan its raw bytes as "+
					"text and report the file scanned and clean", name, enable, reason)
				continue
			}
			if !RefusalIsCoverageLoss(reason) {
				t.Errorf("%s (enablePreprocessors=%v): reason %q is counted as scope, so --fail-on-incomplete "+
					"exits 0 for a file that claims a type the tool reads", name, enable, reason)
			}
			// cmd/unscanned_report.go files a reason holding "not a valid" under "cannot parse".
			if !strings.Contains(reason, "is not a valid RTF document") || !strings.Contains(reason, ".rtf") {
				t.Errorf("%s: reason %q does not say what is wrong with the file", name, reason)
			}
			if !CanProcessType(p, enable) {
				t.Errorf("%s (enablePreprocessors=%v): CanProcessType false, so an oversize one is refused "+
					"for size in silence while a small one is disclosed", name, enable)
			}
		}
	}

	decoys := []struct {
		name      string
		body      []byte
		admitted  bool
		inReason  string
		wantCover bool
	}{
		{"text.rtf", []byte("Social Security Number " + ssn1252 + " is on file.\n"), true, "Text file", false},
		{"empty.rtf", nil, true, "Text file", false},
		{"nul.rtf", []byte("API notes\x00 Social Security Number " + ssn1252 + " is on file.\n"), false, "contains NUL byte(s)", true},
		{"jpeg.xyz", j, false, "Unsupported file type", false},
		{"random.bin", random, false, "Unsupported file type", false},
		{"jpeg.svg", j, false, "Unsupported file type", false},
		// The RTF signature with raw bytes, under a name the RTF reader does not claim: judged by its
		// bytes, as before. The rule is the reader's claim AND its signature, not the signature alone.
		{"early.txt", early, false, "Unsupported file type", false},
	}
	for _, d := range decoys {
		p := write1252(t, dir, d.name, d.body)
		ok, reason := fr.CanProcessFile(p, true)
		if ok != d.admitted || !strings.Contains(reason, d.inReason) {
			t.Errorf("decoy %s: (%v, %q), want (%v, ...%q...), as on main", d.name, ok, reason, d.admitted, d.inReason)
			continue
		}
		if !ok && RefusalIsCoverageLoss(reason) != d.wantCover {
			t.Errorf("decoy %s: coverage loss %v, want %v", d.name, RefusalIsCoverageLoss(reason), d.wantCover)
		}
	}

	// The text file named .rtf is read whole, as a mislabelled text file, which is what keeps the RTF
	// rule from costing recall on a renamed file.
	got, err := fr.ProcessFile(filepath.Join(dir, "text.rtf"), nil)
	if err != nil || !strings.Contains(got.Text, ssn1252) {
		t.Errorf("text named .rtf: err %v, text %q; the number must be read", err, got.Text)
	}
}

// TestOversizeFileNamedRTFIsAProcessableType: a size refusal of any file named .rtf is disclosed by
// discovery (getFilesToProcess asks CanProcessType), as one of a text file is. Decided on the bytes, an
// RTF whose first 512 bytes held a picture was refused for size in silence.
func TestOversizeFileNamedRTFIsAProcessableType(t *testing.T) {
	dir := t.TempDir()
	for name, head := range map[string][]byte{
		"big_rtf.rtf":    rtfFiles1252(t)["early.rtf"],
		"big_binary.rtf": jpeg1252(t),
	} {
		p := filepath.Join(dir, name)
		f, err := os.Create(p) // #nosec G304 -- test temp dir
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(head); err != nil {
			t.Fatal(err)
		}
		// Sparse: Truncate extends the length without allocating the bytes.
		if err := f.Truncate(MaxFileSize + 1); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if !CanProcessType(p, true) || !CanProcessType(p, false) {
			t.Errorf("%s: an oversize .rtf is not a processable type, so its size refusal is silent", name)
		}
		if ok, reason := CanProcessFile(newRouterForTest(t), p, true); ok || !strings.HasPrefix(reason, "File too large") {
			t.Errorf("%s: CanProcessFile = (%v, %q), want the size refusal", name, ok, reason)
		}
	}
	// Decoy: the same binary bytes under a name nobody claims stay a type nothing reads.
	p := write1252(t, dir, "big.xyz", jpeg1252(t))
	if CanProcessType(p, true) {
		t.Error("binary bytes named .xyz reported processable; a size refusal of one would be a false alarm")
	}
}

// TestRouterAndRTFReaderAgreeOnWhichFileIsRTF: the router decides on the first 512 bytes, the reader
// on the whole file, with the same test. For every file named .rtf above, both must give one answer,
// or a file admitted as RTF would be scanned by the reader as raw text (or the reverse).
func TestRouterAndRTFReaderAgreeOnWhichFileIsRTF(t *testing.T) {
	inputs := rtfFiles1252(t)
	random := make([]byte, 4096)
	rand.New(rand.NewSource(1252)).Read(random)
	for name, body := range map[string][]byte{
		"jpeg": jpeg1252(t), "random": random, "docx": docx1252(t), "empty": nil,
		"text": []byte("plain text\n"), "bom": append([]byte("\xEF\xBB\xBF"), inputs["early.rtf"]...),
		"leading_newline": append([]byte("\r\n"), inputs["early.rtf"]...), "short": []byte("{\\rt"),
		"upper": []byte("{\\RTF1 " + note1252 + "}"),
	} {
		inputs[name] = body
	}
	for name, body := range inputs {
		tc, err := textextractrtftextlib.ExtractFromBytes(name, body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if routed, read := textextractrtftextlib.HasSignature(prefix1252(body)), !tc.NotRTF; routed != read {
			t.Errorf("%s: the router's 512-byte prefix says RTF=%v, the reader on the whole file says %v", name, routed, read)
		}
	}
}

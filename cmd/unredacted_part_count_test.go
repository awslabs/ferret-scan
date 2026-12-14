// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	"github.com/awslabs/ferret-scan/v2/internal/parallel"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
)

// A finding the scan reads from a PART of a file is attributed "<file's base name> -> <part>", and a
// file that could not be redacted leaves every one of its values in cleartext, its parts' included.
// The count of values left in cleartext matched findings to files by path alone, so it missed every
// part finding: measured on main f8edf75b with --enable-redaction --fail-on-incomplete,
//
//	gps.pdf             GPS in its picture only        unredacted null, exit 0
//	attach-gpspdf.docx  GPS in its attached PDF only   unredacted null, exit 0
//	mixed.docx          2 of 3 findings in its picture  reported_values 1, exit 3
//
// while stderr said, for each, that the values remain in cleartext (#1197).

// TestPartSeparatorIsTheOneTheReaderWrites holds partSeparator to the label the readers write. If the
// label changes and the count does not, every part finding drops out of the count again.
func TestPartSeparatorIsTheOneTheReaderWrites(t *testing.T) {
	got := preprocessors.NewRouterIntegrationHelper().CreateEmbeddedMediaPath(
		filepath.Join("scan", "in.pdf"), "page1-Im1.jpg")
	if want := "in.pdf" + partSeparator + "page1-Im1.jpg"; got != want {
		t.Fatalf("a part finding is attributed %q; the count looks for %q", got, want)
	}
}

func TestPartFindingsAreCountedForTheirFile(t *testing.T) {
	refused := func(paths ...string) []parallel.FileDiagnostic {
		out := make([]parallel.FileDiagnostic, len(paths))
		for i, p := range paths {
			out[i] = parallel.FileDiagnostic{FilePath: p, Reason: "PDF redaction is not implemented"}
		}
		return out
	}
	findings := func(names ...string) []detector.Match {
		out := make([]detector.Match, len(names))
		for i, n := range names {
			out[i] = detector.Match{Type: "GPS", Text: "47.620500, -122.349300", Filename: n}
		}
		return out
	}
	cases := []struct {
		name    string
		diags   []parallel.FileDiagnostic
		matches []detector.Match
		want    []int // per diagnostic, in order; 0 means the file is not in the disclosure
	}{
		{"a PDF picture is the file's only finding",
			refused("/scan/gps.pdf"), findings("gps.pdf -> page1-Im1.jpg"), []int{1}},
		{"a PDF's pictures and its own text",
			refused("/scan/in.pdf"),
			findings("in.pdf -> page1-Im1.jpg", "/scan/in.pdf", "in.pdf -> page1-Im1.jpg"), []int{3}},
		{"an Office picture in a file refused for another part",
			refused("/scan/mixed.docx"),
			findings("mixed.docx -> image1.jpg", "mixed.docx -> image1.jpg", "/scan/mixed.docx"), []int{3}},
		{"an attached document",
			refused("/scan/attach.docx"), findings("attach.docx -> attach.pdf"), []int{1}},
		{"an RTF picture",
			refused("/scan/in.rtf"), findings("in.rtf -> pict1.jpg"), []int{1}},
		{"a relative path",
			refused("gps.pdf"), findings("gps.pdf -> page1-Im1.jpg"), []int{1}},

		// Decoys: none of these is a finding of the refused file.
		{"a part of a file that was redacted",
			refused("/scan/a.pdf"), findings("ok.docx -> image1.jpg", "/scan/ok.docx"), []int{0}},
		{"a part of a file whose name only starts with the refused file's",
			refused("/scan/a.pdf"), findings("ab.pdf -> image1.jpg", "xa.pdf -> image1.jpg", "a.pdf.bak -> x.jpg"),
			[]int{0}},
		{"the base name with no part, or a separator without its spaces",
			refused("/scan/a.pdf"), findings("a.pdf", "a.pdf->page1-Im1.jpg", "a.pdf -page1-Im1.jpg"), []int{0}},
		{"another folder's file with that base name, at top level",
			refused("/scan/a.pdf"), findings("/scan/sub/a.pdf"), []int{0}},

		// Exactly the diagnostic's path: that file's, and no other's.
		{"a file named like a part of another",
			refused("x.pdf", "x.pdf -> y.jpg"), findings("x.pdf -> y.jpg"), []int{0, 1}},

		// The label holds the base name only (#1196): it cannot say which of two refused files with
		// one base name a part finding is in, so it is counted for both. Too high, never too low.
		{"two refused files with one base name",
			refused("/scan/a/r.pdf", "/scan/b/r.pdf"), findings("r.pdf -> page1-Im1.jpg"), []int{1, 1}},
		// A file's own name may hold the separator, so every position is tried.
		{"a base name holding the separator",
			refused("/scan/a -> b.pdf"), findings("a -> b.pdf -> page1-Im1.jpg"), []int{1}},
		{"both readings of a name holding the separator",
			refused("/scan/a", "/scan/a -> b.pdf"), findings("a -> b.pdf -> page1-Im1.jpg"), []int{1, 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reportedValuesPerFile(tc.diags, tc.matches); fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("counts = %v, want %v", got, tc.want)
			}
			// The disclosure keeps exactly the files with a count, with that count.
			out := toFormatterUnredacted(tc.diags, tc.matches)
			var want []formatters.UnredactedFile
			for i, n := range tc.want {
				if n > 0 {
					want = append(want, formatters.UnredactedFile{Path: tc.diags[i].FilePath, ReportedValues: n})
				}
			}
			if len(out) != len(want) {
				t.Fatalf("disclosure lists %d file(s), want %d: %+v", len(out), len(want), out)
			}
			for i := range want {
				if out[i].Path != want[i].Path || out[i].ReportedValues != want[i].ReportedValues {
					t.Errorf("entry %d = %s with %d value(s), want %s with %d",
						i, out[i].Path, out[i].ReportedValues, want[i].Path, want[i].ReportedValues)
				}
			}
		})
	}
}

// The fixtures: one geotagged JPEG, stored in a PDF, attached to a .docx as a PDF, and placed in a
// .docx beside an attached PDF. The JPEG's Exif block holds a GPS position (a public landmark) and,
// for the last one, a fictitious Artist.

const partCountJPEGHex = "ffd8ffe000104a46494600010100000100010000ffdb004300140e0f120f0d14121012171514181e32211e1c1c" +
	"1e3d2c2e243249404c4b47404645505a736250556d5645466488656d777b8182814e608d978c7d96737e817cff" +
	"c0000b080008000801011100ffc40014000100000000000000000000000000000000ffc4001410010000000000" +
	"0000000000000000000000ffda0008010100003f003fffd9"

const partCountBody = "Quarterly facilities report. No issues were found."

// partCountJPEG returns the 8 x 8 test JPEG with an Exif block holding a GPS position, and an Artist
// when artist is not empty.
func partCountJPEG(t *testing.T, artist string) []byte {
	t.Helper()
	base, err := hex.DecodeString(partCountJPEGHex)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	entry := func(tag, typ uint16, count uint32, value uint32) []byte {
		b := le.AppendUint16(nil, tag)
		b = le.AppendUint16(b, typ)
		b = le.AppendUint32(b, count)
		return le.AppendUint32(b, value)
	}
	// letter is a one-letter ASCII value and its NUL, which fit in an entry's value field.
	letter := func(c byte) uint32 { return uint32(c) }
	var name []byte
	entries := 1
	if artist != "" {
		entries = 2
		name = append([]byte(artist), 0)
		if len(name)%2 == 1 {
			name = append(name, 0)
		}
	}
	nameAt := uint32(8 + 2 + entries*12 + 4)
	gpsAt := nameAt + uint32(len(name))
	latAt := gpsAt + 2 + 4*12 + 4
	tiff := le.AppendUint32([]byte("II*\x00"), 8)
	tiff = le.AppendUint16(tiff, uint16(entries))
	if artist != "" {
		tiff = append(tiff, entry(0x013B, 2, uint32(len(artist)+1), nameAt)...)
	}
	tiff = append(tiff, entry(0x8825, 4, 1, gpsAt)...)
	tiff = le.AppendUint32(tiff, 0)
	tiff = append(tiff, name...)
	tiff = le.AppendUint16(tiff, 4)
	tiff = append(tiff, entry(1, 2, 2, letter('N'))...)
	tiff = append(tiff, entry(2, 5, 3, latAt)...)
	tiff = append(tiff, entry(3, 2, 2, letter('W'))...)
	tiff = append(tiff, entry(4, 5, 3, latAt+24)...)
	tiff = le.AppendUint32(tiff, 0)
	for _, v := range []uint32{47, 1, 37, 1, 1380, 100, 122, 1, 20, 1, 5748, 100} {
		tiff = le.AppendUint32(tiff, v)
	}
	body := append([]byte("Exif\x00\x00"), tiff...)
	app1 := binary.BigEndian.AppendUint16([]byte{0xFF, 0xE1}, uint16(len(body)+2))
	out := append(append([]byte{}, base[:20]...), app1...)
	out = append(out, body...)
	return append(out, base[20:]...)
}

// partCountPDF returns a one-page PDF showing text and, when picture is not nil, drawing it as an
// image XObject stored with /DCTDecode alone, which the PDF reader hands to the image reader.
func partCountPDF(text string, picture []byte) []byte {
	content := []byte("BT /F1 12 Tf 72 720 Td (" + text + ") Tj ET\n")
	xobject := ""
	if picture != nil {
		content = append(content, "q 57 0 0 57 72 640 cm /Im1 Do Q"...)
		xobject = " /XObject << /Im1 6 0 R >>"
	}
	objects := [][]byte{
		[]byte("<< /Type /Catalog /Pages 2 0 R >>"),
		[]byte("<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
		[]byte("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R " +
			"/Resources << /Font << /F1 5 0 R >>" + xobject + " >> >>"),
		append(append([]byte(fmt.Sprintf("<< /Length %d >>\nstream\n", len(content))), content...), "\nendstream"...),
		[]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
	}
	if picture != nil {
		dict := fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width 8 /Height 8 /ColorSpace /DeviceGray "+
			"/BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n", len(picture))
		objects = append(objects, append(append([]byte(dict), picture...), "\nendstream"...))
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects))
	for i, o := range objects {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n", i+1)
		b.Write(o)
		b.WriteString("\nendobj\n")
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return b.Bytes()
}

// partCountDOCX returns a .docx whose body is text, holding parts under the given names.
func partCountDOCX(t *testing.T, text string, parts map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	files := []struct{ name, body string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-` +
			`officedocument.wordprocessingml.document.main+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/` +
			`relationships/officeDocument" Target="word/document.xml"/></Relationships>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
			`<w:body><w:p><w:r><w:t>` + text + `</w:t></w:r></w:p></w:body></w:document>`},
	}
	write := func(name string, body []byte) {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range files {
		write(f.name, []byte(f.body))
	}
	names := make([]string, 0, len(parts))
	for n := range parts {
		names = append(names, n)
	}
	sort.Strings(names) // so the archive is the same bytes on every run
	for _, n := range names {
		write(n, parts[n])
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type partCountDoc struct {
	Stats struct {
		TotalFindings     int `json:"total_findings"`
		FilesNotRedacted  int `json:"files_not_redacted"`
		ValuesNotRedacted int `json:"values_not_redacted"`
	} `json:"stats"`
	Results []struct {
		Type     string `json:"type"`
		Filename string `json:"filename"`
	} `json:"results"`
	Unredacted []struct {
		Path           string `json:"path"`
		Cause          string `json:"cause"`
		ReportedValues int    `json:"reported_values"`
	} `json:"unredacted"`
}

// TestAFindingOnlyInAPartFailsTheRun runs the real binary on a refused file of each kind whose
// findings are, all or in part, attributed to one of its parts.
func TestAFindingOnlyInAPartFailsTheRun(t *testing.T) {
	bin := buildForRedactionTest(t)
	gps := partCountJPEG(t, "")
	cases := []struct {
		name, file string
		content    []byte
		partOf     string // the label every part finding carries
		findings   int    // all findings of the file
		inParts    int    // findings attributed to a part
	}{
		{"a PDF picture", "gps.pdf", partCountPDF(partCountBody, gps), "gps.pdf -> page1-Im1.jpg", 1, 1},
		{"a picture in an attached PDF", "attach-gpspdf.docx",
			partCountDOCX(t, partCountBody, map[string][]byte{
				"word/embeddings/attach.pdf": partCountPDF(partCountBody, gps)}),
			"attach-gpspdf.docx -> attach.pdf", 1, 1},
		{"an Office picture beside an attached PDF", "mixed.docx",
			partCountDOCX(t, partCountBody, map[string][]byte{
				"word/media/image1.jpg":      partCountJPEG(t, "Jordan Whitfield"),
				"word/embeddings/attach.pdf": partCountPDF(partCountBody, nil)}),
			"mixed.docx -> image1.jpg", 3, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.file), tc.content, 0o600); err != nil {
				t.Fatal(err)
			}

			run := runRedaction(t, bin, dir, "json", "--confidence", "all")
			var doc partCountDoc
			if err := json.Unmarshal([]byte(run.stdout), &doc); err != nil {
				t.Fatalf("unmarshal: %v\n%s", err, run.stdout)
			}
			// The fixture has to produce what this test is about, or every assertion below is vacuous.
			inParts := 0
			for _, r := range doc.Results {
				if r.Filename == tc.partOf {
					inParts++
				}
			}
			if len(doc.Results) != tc.findings || inParts != tc.inParts {
				t.Fatalf("fixture reports %d finding(s), %d attributed to %q; want %d and %d: %+v",
					len(doc.Results), inParts, tc.partOf, tc.findings, tc.inParts, doc.Results)
			}
			if run.written != 0 || !strings.Contains(run.stderr, "redaction incomplete") {
				t.Fatalf("the file was not refused (%d file(s) written, stderr %q), so nothing is in cleartext",
					run.written, run.stderr)
			}

			if len(doc.Unredacted) != 1 || doc.Unredacted[0].ReportedValues != tc.findings {
				t.Errorf("unredacted = %+v, want one entry counting all %d value(s): a refused file leaves its "+
					"parts' values in cleartext too", doc.Unredacted, tc.findings)
			}
			if doc.Stats.FilesNotRedacted != 1 || doc.Stats.ValuesNotRedacted != tc.findings {
				t.Errorf("stats say %d file(s) and %d value(s) not redacted, want 1 and %d",
					doc.Stats.FilesNotRedacted, doc.Stats.ValuesNotRedacted, tc.findings)
			}
			if run.rc != 0 {
				t.Errorf("rc = %d without --fail-on-incomplete, want 0", run.rc)
			}

			gated := runRedaction(t, bin, dir, "text", "--confidence", "all", "--fail-on-incomplete")
			if gated.rc != 3 {
				t.Errorf("rc = %d with --fail-on-incomplete, want 3: the values are in cleartext", gated.rc)
			}
			if !strings.Contains(gated.stdout, "VALUES LEFT IN CLEARTEXT") {
				t.Errorf("the text report does not say values were left in cleartext:\n%s", gated.stdout)
			}
		})
	}
}

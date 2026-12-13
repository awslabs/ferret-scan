// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1274: a value stored across two text nodes was not rewritten when the redactor's own located view
// (extractTextFromXML) held it whole. That view trims each node, joins the nodes of the first text part
// with a space and those of a later part mostly with nothing, and finds a value at a whole occurrence
// elsewhere in the part, so the value took the located route, whose per-node replacer cannot rewrite
// across nodes, and the coverage pass skipped it because the part already had it. The document was
// refused ("still present in the document's own parts"), or, when a shorter reported value sat inside
// one of the pieces, that value was rewritten there and the copy kept the rest at exit 0.
//
// The fixtures are the issue's generator, written again here; the matches are the ones the scanner
// reports for them (the CLI, default checks and confidence). Every value is made up.

const (
	ssn1274      = "234-56-7801"
	dob1274      = "04/05/1980"
	phone1274    = "206-555-0142"
	name1274     = "Jordan Whitfield"
	author1274   = "Jordan"
	nameLine1274 = "Prepared by Jordan Whitfield for the board."
	line1274     = "Copyright 2021 Calloway Marine Surveys Ltd. All rights reserved."
	ssnLine1274  = "Employee record. SSN " + ssn1274 + " on file."
)

const (
	xmlDecl1274 = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`
	wNS1274     = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
	pkgNS1274   = "http://schemas.openxmlformats.org/package/2006/"
	relNS1274   = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	ctNS1274    = "application/vnd.openxmlformats-officedocument."
)

// cut1274 is the text in pieces, cut before each given substring (searched after the previous cut).
func cut1274(text string, at ...string) []string {
	var pieces []string
	rest := text
	for _, c := range at {
		i := strings.Index(rest, c)
		if i < 0 {
			panic("cut1274: " + c + " is not in " + rest)
		}
		pieces = append(pieces, rest[:i])
		rest = rest[i:]
	}
	return append(pieces, rest)
}

func esc1274(s string) string {
	var b bytes.Buffer
	escapeCharData(&b, s)
	return b.String()
}

// Word: a run, a paragraph, and a text in runs cut before each substring, every piece after the first bold.
func wr1274(text string, bold bool) string {
	props := ""
	if bold {
		props = "<w:rPr><w:b/></w:rPr>"
	}
	return `<w:r>` + props + `<w:t xml:space="preserve">` + esc1274(text) + `</w:t></w:r>`
}

func wp1274(runs ...string) string { return "<w:p>" + strings.Join(runs, "") + "</w:p>" }

func wsplit1274(text string, at ...string) []string {
	var runs []string
	for k, piece := range cut1274(text, at...) {
		runs = append(runs, wr1274(piece, k > 0))
	}
	return runs
}

// wssn1274 is a paragraph holding the SSN, given as runs.
func wssn1274(runs ...string) string {
	return wp1274(append(append([]string{wr1274("Employee record. SSN ", false)}, runs...), wr1274(" on file.", false))...)
}

var (
	whole1274 = wssn1274(wr1274(ssn1274, false))
	split1274 = wssn1274(wsplit1274(ssn1274, "6-7801")...)
)

func types1274(main, ctype, extra string) string {
	return xmlDecl1274 + `<Types xmlns="` + pkgNS1274 + `content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/` + main + `" ContentType="` + ctype + `"/>` + extra + `</Types>`
}

func rels1274(targets ...[2]string) string {
	var b strings.Builder
	b.WriteString(xmlDecl1274 + `<Relationships xmlns="` + pkgNS1274 + `relationships">`)
	for i, tg := range targets {
		fmt.Fprintf(&b, `<Relationship Id="rId%d" Type="%s/%s" Target="%s"/>`, i+1, relNS1274, tg[0], tg[1])
	}
	b.WriteString(`</Relationships>`)
	return b.String()
}

func core1274(element, value string) string {
	return xmlDecl1274 + `<cp:coreProperties xmlns:cp="` + pkgNS1274 + `metadata/core-properties" ` +
		`xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:` + element + `>` + esc1274(value) + `</dc:` + element +
		`></cp:coreProperties>`
}

// docx1274 is a .docx: with a header part when header is set; with docProps/core.xml (a title) stored
// before word/document.xml when propsFirst; with docProps/core.xml naming author after the body when set.
func docx1274(body, header string, propsFirst bool, author string) [][2]string {
	parts := [][2]string{{"word/document.xml", xmlDecl1274 + `<w:document xmlns:w="` + wNS1274 + `"><w:body>` + body +
		`</w:body></w:document>`}}
	extra := ""
	if header != "" {
		parts = append(parts,
			[2]string{"word/header1.xml", xmlDecl1274 + `<w:hdr xmlns:w="` + wNS1274 + `">` + header + `</w:hdr>`},
			[2]string{"word/_rels/document.xml.rels", rels1274([2]string{"header", "header1.xml"})})
		extra = `<Override PartName="/word/header1.xml" ContentType="` + ctNS1274 + `wordprocessingml.header+xml"/>`
	}
	if propsFirst {
		parts = append([][2]string{{"docProps/core.xml", core1274("title", "Site visit")}}, parts...)
	}
	if author != "" {
		parts = append(parts, [2]string{"docProps/core.xml", core1274("creator", author)})
	}
	return append([][2]string{
		{"[Content_Types].xml", types1274("word/document.xml", ctNS1274+"wordprocessingml.document.main+xml", extra)},
		{"_rels/.rels", rels1274([2]string{"officeDocument", "word/document.xml"})},
	}, parts...)
}

// piece1274 is one run of a slide paragraph or a shared string; bold marks a run boundary as Word draws one.
type piece1274 struct {
	text string
	bold bool
}

func pieces1274(text string, at ...string) []piece1274 {
	var out []piece1274
	for k, p := range cut1274(text, at...) {
		out = append(out, piece1274{p, k > 0})
	}
	return out
}

func pptx1274(paragraphs [][]piece1274, author string) [][2]string {
	const pns = "http://schemas.openxmlformats.org/presentationml/2006/main"
	const ans = "http://schemas.openxmlformats.org/drawingml/2006/main"
	var shapes strings.Builder
	for _, para := range paragraphs {
		shapes.WriteString("<p:sp><p:txBody><a:p>")
		for _, p := range para {
			props := ""
			if p.bold {
				props = `<a:rPr b="1"/>`
			}
			shapes.WriteString("<a:r>" + props + "<a:t>" + esc1274(p.text) + "</a:t></a:r>")
		}
		shapes.WriteString("</a:p></p:txBody></p:sp>")
	}
	parts := [][2]string{
		{"[Content_Types].xml", types1274("ppt/presentation.xml", ctNS1274+"presentationml.presentation.main+xml",
			`<Override PartName="/ppt/slides/slide1.xml" ContentType="`+ctNS1274+`presentationml.slide+xml"/>`)},
		{"_rels/.rels", rels1274([2]string{"officeDocument", "ppt/presentation.xml"})},
		{"ppt/presentation.xml", xmlDecl1274 + `<p:presentation xmlns:p="` + pns + `" xmlns:r="` + relNS1274 +
			`"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>`},
		{"ppt/_rels/presentation.xml.rels", rels1274([2]string{"slide", "slides/slide1.xml"})},
		{"ppt/slides/slide1.xml", xmlDecl1274 + `<p:sld xmlns:p="` + pns + `" xmlns:a="` + ans + `"><p:cSld><p:spTree>` +
			shapes.String() + `</p:spTree></p:cSld></p:sld>`},
	}
	if author != "" {
		parts = append(parts, [2]string{"docProps/core.xml", core1274("creator", author)})
	}
	return parts
}

// xlsx1274 is one shared rich-text string per cell of column A.
func xlsx1274(paragraphs [][]piece1274) [][2]string {
	const ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
	var sst, rows strings.Builder
	for i, para := range paragraphs {
		sst.WriteString("<si>")
		for _, p := range para {
			props := ""
			if p.bold {
				props = "<rPr><b/></rPr>"
			}
			sst.WriteString("<r>" + props + `<t xml:space="preserve">` + esc1274(p.text) + "</t></r>")
		}
		sst.WriteString("</si>")
		fmt.Fprintf(&rows, `<row r="%d"><c r="A%d" t="s"><v>%d</v></c></row>`, i+1, i+1, i)
	}
	return [][2]string{
		{"[Content_Types].xml", types1274("xl/workbook.xml", ctNS1274+"spreadsheetml.sheet.main+xml",
			`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="`+ctNS1274+`spreadsheetml.worksheet+xml"/>`+
				`<Override PartName="/xl/sharedStrings.xml" ContentType="`+ctNS1274+`spreadsheetml.sharedStrings+xml"/>`)},
		{"_rels/.rels", rels1274([2]string{"officeDocument", "xl/workbook.xml"})},
		{"xl/workbook.xml", xmlDecl1274 + `<workbook xmlns="` + ns + `" xmlns:r="` + relNS1274 +
			`"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>`},
		{"xl/_rels/workbook.xml.rels", rels1274([2]string{"worksheet", "worksheets/sheet1.xml"}, [2]string{"sharedStrings", "sharedStrings.xml"})},
		{"xl/sharedStrings.xml", fmt.Sprintf(`%s<sst xmlns="%s" count="%d" uniqueCount="%d">%s</sst>`, xmlDecl1274, ns,
			len(paragraphs), len(paragraphs), sst.String())},
		{"xl/worksheets/sheet1.xml", xmlDecl1274 + `<worksheet xmlns="` + ns + `"><sheetData>` + rows.String() +
			`</sheetData></worksheet>`},
	}
}

// odt1274 is an OpenDocument text, one paragraph per entry, a bold piece a text:span; with meta.xml naming
// initialCreator when set.
func odt1274(paragraphs [][]piece1274, initialCreator string) [][2]string {
	const o = "urn:oasis:names:tc:opendocument:xmlns:"
	var body strings.Builder
	for _, para := range paragraphs {
		body.WriteString("<text:p>")
		for _, p := range para {
			if p.bold {
				body.WriteString(`<text:span text:style-name="T1">` + esc1274(p.text) + `</text:span>`)
			} else {
				body.WriteString(esc1274(p.text))
			}
		}
		body.WriteString("</text:p>")
	}
	parts := [][2]string{
		{"mimetype", "application/vnd.oasis.opendocument.text"},
		{"META-INF/manifest.xml", `<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="` + o +
			`manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" ` +
			`manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" ` +
			`manifest:media-type="text/xml"/></manifest:manifest>`},
		{"content.xml", `<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="` + o + `office:1.0" ` +
			`xmlns:text="` + o + `text:1.0" office:version="1.2"><office:body><office:text>` + body.String() +
			`</office:text></office:body></office:document-content>`},
	}
	if initialCreator != "" {
		parts = append(parts, [2]string{"meta.xml", `<?xml version="1.0" encoding="UTF-8"?><office:document-meta xmlns:office="` +
			o + `office:1.0" xmlns:meta="` + o + `meta:1.0" office:version="1.2"><office:meta><meta:initial-creator>` +
			esc1274(initialCreator) + `</meta:initial-creator></office:meta></office:document-meta>`})
	}
	return parts
}

func writePkg1274(t *testing.T, dir, name string, parts [][2]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		method := zip.Deflate
		if p[0] == "mimetype" {
			method = zip.Store // OpenDocument stores its media type uncompressed
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: p[0], Method: method})
		if err != nil {
			t.Fatalf("creating %s: %v", p[0], err)
		}
		if _, err := io.WriteString(w, p[1]); err != nil {
			t.Fatalf("writing %s: %v", p[0], err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("closing %s: %v", name, err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

// copyParts1274 reads every member of a written copy.
func copyParts1274(t *testing.T, path string) map[string]string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer func() { _ = zr.Close() }()
	out := make(map[string]string, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("opening %s in %s: %v", f.Name, path, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("reading %s in %s: %v", f.Name, path, err)
		}
		out[f.Name] = string(data)
	}
	return out
}

// copyText1274 is the copy's text as the issue's check reads it: the character data of every XML part,
// decoded and joined with nothing, so a value or a piece of one is found whichever node holds it.
func copyText1274(t *testing.T, path string) string {
	t.Helper()
	parts := copyParts1274(t, path)
	names := make([]string, 0, len(parts))
	for name := range parts {
		if strings.HasSuffix(name, ".xml") {
			names = append(names, name)
		}
	}
	var b strings.Builder
	for _, name := range names {
		dec := xml.NewDecoder(strings.NewReader(parts[name]))
		for {
			tok, err := dec.Token()
			if err != nil {
				break
			}
			if cd, ok := tok.(xml.CharData); ok {
				b.Write(cd)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func match1274(text, typ string, line int, conf float64, validator string) detector.Match {
	m := detector.Match{Text: text, Type: typ, LineNumber: line, Confidence: conf, Validator: validator}
	if validator == "metadata" {
		m.Metadata = map[string]any{"source": "preprocessed_content", "source_preprocessor": "office_metadata"}
	}
	return m
}

func nameMatch1274(line int) detector.Match {
	return match1274(name1274, "PERSON_NAME", line, 92, "PERSON_NAME")
}

func authorMatch1274() detector.Match {
	return match1274(author1274, "AUTHOR_INFO", 1, 60, "metadata")
}

func ssnMatches1274(lines ...int) []detector.Match {
	out := make([]detector.Match, 0, len(lines))
	for _, l := range lines {
		out = append(out, match1274(ssn1274, "SSN", l, 100, "ssn"))
	}
	return out
}

func lineMatch1274() detector.Match {
	return match1274(line1274, "INTELLECTUAL_PROPERTY", 1, 86, "INTELLECTUAL_PROPERTY")
}

// row1274 is one document of the issue's tables.
type row1274 struct {
	name    string
	parts   [][2]string
	matches []detector.Match
	// gone must not be in the copy's text under any strategy: the values and the pieces the issue names.
	gone []string
	// goneMasked must not be in it under simple and format_preserving. They are pieces a synthetic value
	// could hold by chance, and the format-preserving masks keep none of them.
	goneMasked []string
}

var strategies1274 = []redactors.RedactionStrategy{
	redactors.RedactionSimple, redactors.RedactionFormatPreserving, redactors.RedactionSynthetic,
}

// splitRows1274 are the "partly left" and "refused" tables of #1274: before the fix every one was
// refused under each strategy, or written with a piece of the value in it.
func splitRows1274() []row1274 {
	nameSplit := wp1274(wsplit1274(nameLine1274, "Whitfield")...)
	ssnPieces := []string{"234-5", "6-7801"}
	return []row1274{
		// Partly left: "Prepared by Jordan " and "Whitfield for the board.", the author is "Jordan".
		{"name-split-author-first-word.docx", docx1274(nameSplit, "", false, author1274),
			[]detector.Match{nameMatch1274(1), authorMatch1274()}, []string{name1274, "Whitfield"}, []string{author1274}},
		{"name-split-author-first-word.pptx", pptx1274([][]piece1274{pieces1274(nameLine1274, "Whitfield")}, author1274),
			[]detector.Match{nameMatch1274(1), authorMatch1274()}, []string{name1274, "Whitfield"}, []string{author1274}},
		// Not in the issue's tables: the same row as OpenDocument text, the second piece a text:span and the
		// author meta:initial-creator. #914's boundary pass does not rescue it, because by then the author is
		// rewritten inside the first piece and the scanner no longer reads the name.
		{"name-split-author-first-word.odt", odt1274([][]piece1274{pieces1274(nameLine1274, "Whitfield")}, author1274),
			[]detector.Match{nameMatch1274(1), authorMatch1274()}, []string{name1274, "Whitfield"}, []string{author1274}},
		// Refused: the value once whole and once split, in one part.
		{"ssn-whole-and-split.docx", docx1274(whole1274+split1274, "", false, ""),
			ssnMatches1274(1, 3), []string{ssn1274}, ssnPieces},
		{"ssn-whole-and-split-one-paragraph.docx", docx1274(wp1274(wr1274("SSN "+ssn1274+", also written SSN 234-5", false),
			wr1274("6-7801.", true)), "", false, ""), ssnMatches1274(1, 1), []string{ssn1274}, ssnPieces},
		{"ssn-whole-and-two-splits.docx", docx1274(whole1274+split1274+wssn1274(wsplit1274(ssn1274, "7801")...), "", false, ""),
			ssnMatches1274(1, 3, 5), []string{ssn1274}, append(ssnPieces, "234-56-")},
		{"ssn-whole-and-split-in-table.docx", docx1274("<w:tbl><w:tr><w:tc>"+whole1274+"</w:tc><w:tc>"+split1274+
			"</w:tc></w:tr></w:tbl>", "", false, ""), ssnMatches1274(1, 3), []string{ssn1274}, ssnPieces},
		{"ssn-whole-and-split-tracked.docx", docx1274(whole1274+wssn1274(wr1274("234-5", false),
			`<w:ins w:id="1" w:author="Editor">`+wr1274("6-7801", true)+`</w:ins>`), "", false, ""),
			ssnMatches1274(1, 3), []string{ssn1274}, ssnPieces},
		{"dob-whole-and-split.docx", docx1274(wp1274(wr1274("Date of birth: "+dob1274+" as stated.", false))+
			wp1274(wr1274("DOB 04/05/", false), wr1274("1980 again.", true)), "", false, ""),
			[]detector.Match{match1274(dob1274, "DATE_OF_BIRTH", 1, 90, "dob"), match1274(dob1274, "DATE_OF_BIRTH", 3, 90, "dob")},
			[]string{dob1274}, []string{"04/05/"}},
		{"phone-whole-and-split.docx", docx1274(wp1274(wr1274("Call the desk on "+phone1274+" before noon.", false))+
			wp1274(wr1274("Or 206-555-", false), wr1274("0142 after noon.", true)), "", false, ""),
			[]detector.Match{match1274(phone1274, "PHONE", 1, 15, "phone"), match1274(phone1274, "PHONE", 3, 15, "phone")},
			[]string{phone1274}, []string{"206-555-"}},
		// Refused: split once, at a space.
		{"name-split-at-space.docx", docx1274(nameSplit, "", false, ""),
			[]detector.Match{nameMatch1274(1)}, []string{name1274, "Whitfield"}, []string{author1274}},
		{"line-split-after-space.docx", docx1274(wp1274(wsplit1274(line1274, "Surveys")...), "", false, ""),
			[]detector.Match{lineMatch1274()}, []string{line1274, "Calloway Marine", "Surveys Ltd"}, nil},
		{"line-split-before-space.docx", docx1274(wp1274(wsplit1274(line1274, " Surveys")...), "", false, ""),
			[]detector.Match{lineMatch1274()}, []string{line1274, "Calloway Marine", "Surveys Ltd"}, nil},
		// Refused: split once inside the value, in a part that is not the first text part.
		{"ssn-split-in-header.docx", docx1274(wp1274(wr1274("Site visit", false)), split1274, false, ""),
			ssnMatches1274(2), []string{ssn1274}, ssnPieces},
		{"ssn-split-after-docprops.docx", docx1274(split1274, "", true, ""), ssnMatches1274(1), []string{ssn1274}, ssnPieces},
		{"ssn-whole-in-body-split-in-header.docx", docx1274(whole1274, split1274, false, ""),
			ssnMatches1274(1, 3), []string{ssn1274}, ssnPieces},
		// The other formats.
		{"ssn-whole-and-split.pptx", pptx1274([][]piece1274{{{ssnLine1274, false}}, pieces1274(ssnLine1274, "6-7801")}, ""),
			ssnMatches1274(2), []string{ssn1274}, ssnPieces},
		{"ssn-whole-and-split.xlsx", xlsx1274([][]piece1274{{{ssnLine1274, false}}, pieces1274(ssnLine1274, "6-7801")}),
			ssnMatches1274(1, 2), []string{ssn1274}, ssnPieces},
	}
}

// redact1274 redacts one fixture under one strategy with a redactor of its own.
func redact1274(t *testing.T, dir string, row row1274, s redactors.RedactionStrategy) (string, *redactors.RedactionResult, error) {
	t.Helper()
	in := writePkg1274(t, dir, row.name, row.parts)
	out := filepath.Join(dir, "out-"+s.String()+"-"+row.name)
	matches := make([]detector.Match, len(row.matches))
	copy(matches, row.matches)
	for i := range matches {
		matches[i].Filename = in
	}
	r := NewOfficeRedactor(nil, nil)
	// Seeded, so a synthetic value is the same on every run and a check of the copy cannot pass or fail by
	// chance.
	r.SetSyntheticScope(redactors.NewSeededSyntheticScope([]byte("issue-1274")))
	res, err := r.RedactDocument(in, out, matches, s)
	return out, res, err
}

// TestValueSplitAcrossNodesIsRewrittenWhenTheLocatedViewHoldsItWhole1274 is acceptance point 1: every row
// of the "partly left" and "refused" tables gets a copy under each strategy, and the copy's own text holds
// none of the values and none of the pieces the issue names.
func TestValueSplitAcrossNodesIsRewrittenWhenTheLocatedViewHoldsItWhole1274(t *testing.T) {
	for _, row := range splitRows1274() {
		for _, s := range strategies1274 {
			t.Run(row.name+"/"+s.String(), func(t *testing.T) {
				out, res, err := redact1274(t, t.TempDir(), row, s)
				if err != nil {
					t.Fatalf("no copy: %v", err)
				}
				if res == nil || !res.Success {
					t.Fatalf("RedactDocument returned no success: %+v", res)
				}
				text := copyText1274(t, out)
				check := row.gone
				if s != redactors.RedactionSynthetic {
					check = append(append([]string{}, row.gone...), row.goneMasked...)
				}
				for _, v := range check {
					if strings.Contains(text, v) {
						t.Errorf("the copy's text still holds %q:\n%s", v, text)
					}
				}
			})
		}
	}
}

// TestHeaderNameWithAuthorFirstWordStaysClean1274 is the row the issue's separator edit alone would have
// broken (acceptance point 2): the name split at the space in a header after a longer body, its first word
// the author. The located view of a later part joins the header's nodes with nothing, so the split route
// rewrites the name, and the copy holds none of the values.
func TestHeaderNameWithAuthorFirstWordStaysClean1274(t *testing.T) {
	row := row1274{
		name: "name-split-in-header-author-first-word.docx",
		parts: docx1274(wp1274(wr1274("Site visit report for the second quarter. Nothing was found during the visit.", false)),
			wp1274(wsplit1274(nameLine1274, "Whitfield")...), false, author1274),
		matches: []detector.Match{nameMatch1274(2), authorMatch1274()},
	}
	for _, s := range strategies1274 {
		t.Run(s.String(), func(t *testing.T) {
			out, _, err := redact1274(t, t.TempDir(), row, s)
			if err != nil {
				t.Fatalf("no copy: %v", err)
			}
			text := copyText1274(t, out)
			for _, v := range []string{name1274, "Whitfield"} {
				if strings.Contains(text, v) {
					t.Errorf("the copy's text still holds %q:\n%s", v, text)
				}
			}
			if s != redactors.RedactionSynthetic && strings.Contains(text, author1274) {
				t.Errorf("the copy's text still holds the author:\n%s", text)
			}
		})
	}
}

// TestCleanControlsStayClean1274 is the rest of acceptance point 2. Each control differs from a row above
// in one thing; each gets a copy that holds none of the values. Where nothing is split, the copy's body is
// the original with each value replaced by its mask and nothing else changed, which is what the per-node
// replacer alone writes: the split pass did not touch it.
func TestCleanControlsStayClean1274(t *testing.T) {
	type control struct {
		row       row1274
		unchanged bool // nothing split: the body must be the original with only the values replaced
	}
	controls := []control{
		{row1274{"ssn-whole.docx", docx1274(whole1274, "", false, ""), ssnMatches1274(1), []string{ssn1274}, nil}, true},
		{row1274{"ssn-split.docx", docx1274(split1274, "", false, ""), ssnMatches1274(1), []string{ssn1274}, []string{"234-5", "6-7801"}}, false},
		{row1274{"ssn-split-twice.docx", docx1274(split1274+wssn1274(wsplit1274(ssn1274, "7801")...), "", false, ""),
			ssnMatches1274(1, 2), []string{ssn1274}, []string{"234-5", "6-7801", "234-56-"}}, false},
		{row1274{"ssn-split-in-body-whole-in-header.docx", docx1274(split1274, whole1274, false, ""), ssnMatches1274(1, 3),
			[]string{ssn1274}, []string{"234-5", "6-7801"}}, false},
		{row1274{"name-whole.docx", docx1274(wp1274(wr1274(nameLine1274, false)), "", false, ""),
			[]detector.Match{nameMatch1274(1)}, []string{name1274, "Whitfield"}, nil}, true},
		{row1274{"line-split-in-word.docx", docx1274(wp1274(wsplit1274(line1274, "rine Surveys")...), "", false, ""),
			[]detector.Match{lineMatch1274()}, []string{line1274, "Calloway Ma"}, nil}, false},
		{row1274{"line-split-after-space.pptx", pptx1274([][]piece1274{pieces1274(line1274, "Surveys")}, ""),
			[]detector.Match{lineMatch1274()}, []string{line1274, "Calloway Marine"}, nil}, false},
		{row1274{"ssn-whole-and-split.odt", odt1274([][]piece1274{{{ssnLine1274, false}}, pieces1274(ssnLine1274, "6-7801")}, ""),
			ssnMatches1274(1, 2), []string{ssn1274}, []string{"234-5", "6-7801"}}, false},
		{row1274{"line-split-after-space.odt", odt1274([][]piece1274{pieces1274(line1274, "Surveys")}, ""),
			[]detector.Match{lineMatch1274()}, []string{line1274, "Calloway Marine"}, nil}, false},
	}
	for _, c := range controls {
		for _, s := range strategies1274 {
			t.Run(c.row.name+"/"+s.String(), func(t *testing.T) {
				dir := t.TempDir()
				out, res, err := redact1274(t, dir, c.row, s)
				if err != nil {
					t.Fatalf("no copy: %v", err)
				}
				text := copyText1274(t, out)
				check := c.row.gone
				if s != redactors.RedactionSynthetic {
					check = append(append([]string{}, c.row.gone...), c.row.goneMasked...)
				}
				for _, v := range check {
					if strings.Contains(text, v) {
						t.Errorf("the copy's text still holds %q:\n%s", v, text)
					}
				}
				if !c.unchanged {
					return
				}
				var orig string
				for _, p := range c.row.parts {
					if p[0] == "word/document.xml" {
						orig = p[1]
					}
				}
				if len(res.RedactionMap) == 0 {
					t.Fatalf("no audit mapping")
				}
				want := strings.ReplaceAll(orig, c.row.matches[0].Text, res.RedactionMap[0].RedactedText)
				if got := copyParts1274(t, out)["word/document.xml"]; got != want {
					t.Errorf("the body changed beyond the value's own bytes:\n got %s\nwant %s", got, want)
				}
			})
		}
	}
}

// TestBoundaryRowsKeepTheirOwnRefusal1274 is acceptance point 3: a value no text node holds, because the
// scanner reads one space where the part has two or a no-break space, is still refused with #914's words.
func TestBoundaryRowsKeepTheirOwnRefusal1274(t *testing.T) {
	rows := []row1274{
		{name: "line-two-spaces-at-split.docx", parts: docx1274(wp1274(wr1274("Copyright 2021 Calloway Marine ", false),
			wr1274(" Surveys Ltd. All rights reserved.", true)), "", false, ""), matches: []detector.Match{lineMatch1274()}},
		{name: "line-no-break-space.docx", parts: docx1274(wp1274(wr1274(strings.Replace(line1274, "Marine ", "Marine\u00a0", 1),
			false)), "", false, ""), matches: []detector.Match{lineMatch1274()}},
	}
	for _, row := range rows {
		for _, s := range strategies1274 {
			t.Run(row.name+"/"+s.String(), func(t *testing.T) {
				_, _, err := redact1274(t, t.TempDir(), row, s)
				if err == nil {
					t.Fatalf("a copy was written; want #914's refusal")
				}
				if !strings.Contains(err.Error(), "could not locate 1 reported value(s) in any single text node") {
					t.Errorf("refused for another reason: %v", err)
				}
			})
		}
	}
}

// TestCoverageMarksALocatedValueSplitOnlyWhenAnOccurrenceCrossesANode1274 is acceptance point 4, on the pass
// itself: a part holding 2,000 values that each sit in one node, recorded for the part by the located route,
// gives the split pass none of them; a value with one occurrence across two nodes, recorded the same way, is
// the one candidate, with the replacement it already has.
func TestCoverageMarksALocatedValueSplitOnlyWhenAnOccurrenceCrossesANode1274(t *testing.T) {
	const n = 2000
	var body strings.Builder
	matches := make([]detector.Match, 0, n+1)
	for i := 0; i < n; i++ {
		v := fmt.Sprintf("member-%05d@example.com", i)
		body.WriteString(wp1274(wr1274("Contact "+v+" for record "+fmt.Sprint(i), false)))
		matches = append(matches, match1274(v, "EMAIL", i+1, 100, "email"))
	}
	const crossing = "split-member@example.com"
	body.WriteString(wp1274(wr1274("Contact "+crossing+" or ", false)))
	body.WriteString(wp1274(wr1274("also split-mem", false), wr1274("ber@example.com today", true)))
	matches = append(matches, match1274(crossing, "EMAIL", n+1, 100, "email"))

	const part = "word/document.xml"
	contents := &OfficeZipContents{Files: map[string][]byte{}}
	for _, p := range docx1274(body.String(), "", false, "") {
		contents.addFile(p[0], []byte(p[1]))
	}
	pr := &partReplacements{}
	for i, m := range matches {
		pr.add(m.Text, fmt.Sprintf("[EMAIL-%d]", i))
	}
	pending := map[string]*partReplacements{part: pr}

	if err := NewOfficeRedactor(nil, nil).recordCoverageForRemainingParts(contents, matches, redactors.RedactionSimple, pending); err != nil {
		t.Fatalf("recordCoverageForRemainingParts: %v", err)
	}
	got := pending[part].splitValues()
	if len(got) != 1 || got[0] != crossing {
		shown := got
		if len(shown) > 5 {
			shown = shown[:5]
		}
		t.Fatalf("split candidates: %d, first %q; want only %q", len(got), shown, crossing)
	}
	if r := pending[part].repl[crossing]; r != fmt.Sprintf("[EMAIL-%d]", n) {
		t.Errorf("the split candidate's replacement changed to %q", r)
	}
	if len(pending[part].order) != n+1 {
		t.Errorf("the part records %d values, want %d", len(pending[part].order), n+1)
	}
}

// TestHeldAndCrossing1274 pins the one-pass test of the coverage pass against the token boundaries:
// occurrences at the start and the end of a token are inside it, an occurrence over two or three tokens
// crosses, and one crossing occurrence among whole ones is enough.
func TestHeldAndCrossing1274(t *testing.T) {
	// "abc" "def" "gh": tokens [0,3) [3,6) [6,8).
	spans := []charSpan{{runStart: 0, runEnd: 3}, {runStart: 3, runEnd: 6}, {runStart: 6, runEnd: 8}}
	const runText = "abcdefgh"
	cases := []struct {
		value          string
		held, crossing bool
	}{
		{"abc", true, false},     // the whole first token
		{"def", true, false},     // the whole middle token
		{"defg", true, true},     // from a token's start into the next
		{"cdef", true, true},     // into a token, to its end
		{"bcdefg", true, true},   // over three tokens
		{"fgh", true, true},      // ending at the text's end
		{"gh", true, false},      // the whole last token
		{"bc", true, false},      // ending at a token's end
		{"xyz", false, false},    // not there
		{"abcdefgh", true, true}, // the whole text
		{"efghi", false, false},  // runs past the end
		{"de", true, false},      // starting at a token's start
		{"hab", false, false},    // wraps: not there
		{"cd", true, true},       // two bytes over one boundary
		{"bcd", true, true},      // overlaps "cd" and "bc"
		{"abcd", true, true},     // shares its start with "abc"
		{"efg", true, true},      // shares its end with "defg"
		{"ef", true, false},      // shares its start with "efg"
		{"h", true, false},       // one byte
		{"a", true, false},       // one byte at the start
		{"cdefgh", true, true},   // a suffix of the text
		{"abcdefg", true, true},  // a prefix that ends inside the last token
		{"defgh", true, true},    // the last two tokens
		{"d", true, false},       // one byte at a token's start
		{"c", true, false},       // one byte at a token's end
		{"fg", true, true},       // the boundary between the last two
		{"abcdef", true, true},   // the first two tokens
		{"bcdefgh", true, true},  // all but the first byte
		{"e", true, false},       // inside a token
		{"g", true, false},       // the last token's first byte
		{"abcdefghx", false, false},
	}
	values := make([]string, len(cases))
	for i, c := range cases {
		values[i] = c.value
	}
	held := make([]bool, len(values))
	crossing := make([]bool, len(values))
	heldAndCrossing(newValueTrie(values), values, runText, spans, held, crossing)
	for i, c := range cases {
		if held[i] != c.held || crossing[i] != c.crossing {
			t.Errorf("%q: held %v crossing %v, want held %v crossing %v", c.value, held[i], crossing[i], c.held, c.crossing)
		}
	}

	// One crossing occurrence among whole ones: "aa" in "aa" "aa" occurs at 0 and 2 inside a token and at 1
	// across the boundary.
	held2, crossing2 := make([]bool, 1), make([]bool, 1)
	heldAndCrossing(newValueTrie([]string{"aa"}), []string{"aa"}, "aaaa",
		[]charSpan{{runStart: 0, runEnd: 2}, {runStart: 2, runEnd: 4}}, held2, crossing2)
	if !held2[0] || !crossing2[0] {
		t.Errorf("\"aa\" over \"aa\"+\"aa\": held %v crossing %v, want both", held2[0], crossing2[0])
	}
	// The same value whole in every token, never across: "ab" "ab".
	held3, crossing3 := make([]bool, 1), make([]bool, 1)
	heldAndCrossing(newValueTrie([]string{"ab"}), []string{"ab"}, "abab",
		[]charSpan{{runStart: 0, runEnd: 2}, {runStart: 2, runEnd: 4}}, held3, crossing3)
	if !held3[0] || crossing3[0] {
		t.Errorf("\"ab\" in \"ab\"+\"ab\": held %v crossing %v, want held only", held3[0], crossing3[0])
	}
}

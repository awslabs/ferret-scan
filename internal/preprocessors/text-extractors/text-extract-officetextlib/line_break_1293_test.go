// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"strings"
	"testing"
)

// #1293: a manual line break (w:br of any type, w:cr) ends the line in the reader's text, in the body and
// in every other Word part; w:softHyphen and w:lastRenderedPageBreak are nothing.

const (
	ssnLine  = "Employee SSN: 498-62-7315"
	nextLine = "Next line of the note."
)

func el(tag string) string { return `<w:r><` + tag + `/></w:r>` }

func TestEveryFormOfALineBreakEndsTheLine(t *testing.T) {
	for name, tag := range map[string]string{
		"br":                  `w:br`,
		"textWrapping":        `w:br w:type="textWrapping"`,
		"textWrapping, clear": `w:br w:type="textWrapping" w:clear="all"`,
		"page":                `w:br w:type="page"`,
		"column":              `w:br w:type="column"`,
		"cr":                  `w:cr`,
	} {
		t.Run(name, func(t *testing.T) {
			text := readDocx(t, `<w:p>`+run(ssnLine)+el(tag)+run(nextLine)+`</w:p>`)
			if got, want := lineList(text), []string{ssnLine, nextLine}; strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("lines = %q, want %q", got, want)
			}
		})
	}
}

func TestALineBreakInsideOneRunAndTwoInARow(t *testing.T) {
	text := readDocx(t, `<w:p><w:r><w:t>`+ssnLine+`</w:t><w:br/><w:t>`+nextLine+`</w:t></w:r></w:p>`)
	if got, want := lineList(text), []string{ssnLine, nextLine}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("one run: lines = %q", got)
	}
	text = readDocx(t, `<w:p>`+run(ssnLine)+`<w:r><w:br/><w:br/></w:r>`+run(nextLine)+`</w:p>`)
	if got, want := lineList(text), []string{ssnLine, nextLine}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("two in a row: lines = %q", got)
	}
	if strings.Contains(text, "\n\n\n") {
		t.Errorf("more than one blank line: %q", text)
	}
}

func TestAnAddressBlockWrittenWithLineBreaksIsFourLines(t *testing.T) {
	lines := []string{"Deborah Castillo", "1420 Wexford Lane", "Springfield, IL 62704", "SSN 498-62-7315"}
	var b strings.Builder
	for i, l := range lines {
		b.WriteString(run(l))
		if i < len(lines)-1 {
			b.WriteString(el("w:br"))
		}
	}
	text := readDocx(t, `<w:p>`+b.String()+`</w:p>`)
	if got := lineList(text); strings.Join(got, "|") != strings.Join(lines, "|") {
		t.Errorf("lines = %q, want %q", got, lines)
	}
}

func TestALineBreakIsNotASpaceAndNotNothing(t *testing.T) {
	text := readDocx(t, `<w:p>`+run("Prepared for Deborah Castillo")+el("w:br")+run("Next")+`</w:p>`)
	if strings.Contains(text, "CastilloNext") || strings.Contains(text, "Castillo Next") {
		t.Errorf("the break is not a line break: %q", text)
	}
}

func TestALineBreakInATextBoxAndACell(t *testing.T) {
	cell := func(s string) string { return `<w:tc><w:p>` + s + `</w:p></w:tc>` }
	text := readDocx(t, `<w:tbl><w:tr>`+cell(run("Ship to: 1420 Wexford Lane")+el("w:br")+run("Springfield, IL 62704"))+cell(run("Right"))+`</w:tr></w:tbl>`+
		`<w:p><w:r><w:pict><v:shape xmlns:v="urn:schemas-microsoft-com:vml"><v:textbox><w:txbxContent><w:p>`+
		run("Box one")+el("w:br")+run("Box two")+`</w:p></w:txbxContent></v:textbox></v:shape></w:pict></w:r></w:p>`)
	for _, want := range []string{"Ship to: 1420 Wexford Lane\nSpringfield, IL 62704\n", "Box one\nBox two"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is not in %q", want, text)
		}
	}
}

func TestALineBreakInEveryAuxiliaryPart(t *testing.T) {
	wrap := func(root, inner string) string {
		return xmlDecl + `<w:` + root + ` ` + wordNS + `>` + inner + `</w:` + root + `>`
	}
	para := `<w:p>` + run("Left ") + el("w:br") + run("Right") + `</w:p>`
	p := writeZip(t, t.TempDir(), "a.docx", []part{
		{"word/document.xml", wordDoc(`<w:p>` + run("Body") + `</w:p>`)},
		{"word/header1.xml", wrap("hdr", para)},
		{"word/footer1.xml", wrap("ftr", para)},
		{"word/footnotes.xml", wrap("footnotes", `<w:footnote w:id="1">`+para+`</w:footnote>`)},
		{"word/endnotes.xml", wrap("endnotes", `<w:endnote w:id="1">`+para+`</w:endnote>`)},
		{"word/comments.xml", wrap("comments", `<w:comment w:id="0">`+para+`</w:comment>`)},
	})
	tc, err := ExtractText(p)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.ReplaceAll(tc.Text, "Left \nRight", "Left\nRight"), "Left\nRight"); n != 5 {
		t.Errorf("%d of 5 parts have the break as a line: %q", n, tc.Text)
	}
	if strings.Contains(tc.Text, "LeftRight") || strings.Contains(tc.Text, "Left Right") {
		t.Errorf("a break is joined: %q", tc.Text)
	}
}

func TestSoftHyphenAndLastRenderedPageBreakAreNothing(t *testing.T) {
	text := readDocx(t, `<w:p>`+run("Prepared for Deborah Cas")+el("w:softHyphen")+run("tillo today.")+`</w:p>`+
		`<w:p>`+run("Employee SSN: 498-62-")+el("w:lastRenderedPageBreak")+run("7315 on file.")+`</w:p>`)
	if got, want := lineList(text), []string{"Prepared for Deborah Castillo today.", "Employee SSN: 498-62-7315 on file."}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestADrawingBeforeALineBreakAddsNoSpace(t *testing.T) {
	text := readDocx(t, `<w:p>`+run("Value 498-62-7315")+inlinePicture+el("w:br")+run("Next")+`</w:p>`)
	if got, want := lineList(text), []string{"Value 498-62-7315", "Next"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestLineBreakDecoys(t *testing.T) {
	// A bookmark, a proofing mark and elements whose names only start like a break must not break a line.
	text := readDocx(t, `<w:p>`+run("Employee SSN: 498-")+`<w:proofErr w:type="spellStart"/><w:bookmarkStart w:id="1" w:name="brk"/>`+run("62-7315")+`<w:brx/><w:crx/></w:p>`)
	if got := strings.TrimSpace(text); got != "Employee SSN: 498-62-7315" {
		t.Errorf("text = %q", text)
	}
}

func TestKeepWordTextWritesTheBreakOutsideText(t *testing.T) {
	if got, want := keepWordText(`<w:t>a</w:t><w:br/><w:t>b</w:t>`), "<w:t>a</w:t><w:br/>\n<w:t>b</w:t>"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// A closing tag is not a break.
	if got := keepWordText(`<w:t>a</w:t></w:br><w:t>b</w:t>`); strings.Contains(got, "\n") {
		t.Errorf("got %q", got)
	}
	// An element inside a text element is not a break of the document: it reads as before.
	if got, want := keepWordText(`<w:t>a<w:br/>b</w:t>`), `<w:t>a<w:br/>b</w:t>`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

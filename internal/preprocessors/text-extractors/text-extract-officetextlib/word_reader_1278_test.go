// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"strings"
	"testing"
)

// #1278: the Word reader reads the character data of text elements only, and puts a space where a
// drawing stood. #1279: only the element w:p is a paragraph, and w:ptab is a tab.

const wordNS = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ` +
	`xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" ` +
	`xmlns:wp14="http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing" ` +
	`xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" ` +
	`xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"`

func wordDoc(body string) string {
	return xmlDecl + `<w:document ` + wordNS + `><w:body>` + body + `</w:body></w:document>`
}

func run(text string) string { return `<w:r><w:t xml:space="preserve">` + text + `</w:t></w:r>` }

// floating is a floating picture as Word writes it: two offsets, a graphic, two relative sizes.
const floating = `<w:r><w:drawing><wp:anchor distT="0" simplePos="0"><wp:simplePos x="0" y="0"/>` +
	`<wp:positionH relativeFrom="column"><wp:posOffset>2857500</wp:posOffset></wp:positionH>` +
	`<wp:positionV relativeFrom="paragraph"><wp:posOffset>190500</wp:posOffset></wp:positionV>` +
	`<wp:extent cx="1905000" cy="1270000"/><wp:docPr id="2" name="Picture 2"/>` +
	`<a:graphic><a:graphicData uri="x"><a:blip/></a:graphicData></a:graphic>` +
	`<wp14:sizeRelH relativeFrom="margin"><wp14:pctWidth>0</wp14:pctWidth></wp14:sizeRelH>` +
	`<wp14:sizeRelV relativeFrom="margin"><wp14:pctHeight>0</wp14:pctHeight></wp14:sizeRelV>` +
	`</wp:anchor></w:drawing></w:r>`

const inlinePicture = `<w:r><w:drawing><wp:inline><wp:extent cx="1" cy="1"/><wp:docPr id="2" name="P"/></wp:inline></w:drawing></w:r>`

func readDocx(t *testing.T, body string) string {
	t.Helper()
	tc, err := ExtractText(writeDocx(t, t.TempDir(), "w.docx", wordDoc(body)))
	if err != nil {
		t.Fatal(err)
	}
	return tc.Text
}

func lineList(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func TestFloatingDrawingNumbersAreNotRead(t *testing.T) {
	for name, body := range map[string]string{
		"start":  `<w:p>` + floating + run("234-56-7801 is the SSN of the new employee.") + `</w:p>`,
		"end":    `<w:p>` + run("The SSN of the new employee is 234-56-7801") + floating + `</w:p>`,
		"inline": `<w:p>` + inlinePicture + run("234-56-7801 is the SSN of the new employee.") + `</w:p>`,
	} {
		t.Run(name, func(t *testing.T) {
			text := readDocx(t, body)
			for _, n := range []string{"2857500", "190500", "285750019050000"} {
				if strings.Contains(text, n) {
					t.Errorf("the drawing's number %s is read: %q", n, text)
				}
			}
			if !strings.Contains(text, "234-56-7801") {
				t.Errorf("the value is not read whole: %q", text)
			}
			for _, l := range lineList(text) {
				if strings.Trim(l, "0123456789") == "" {
					t.Errorf("a line holds only digits: %q in %q", l, text)
				}
			}
		})
	}
}

func TestTextBoxAnchorNumbersAreNotReadAndItsTextIs(t *testing.T) {
	box := strings.Replace(floating, `<a:graphic><a:graphicData uri="x"><a:blip/></a:graphicData></a:graphic>`,
		`<a:graphic><a:graphicData uri="x"><w:txbxContent><w:p><w:r><w:t>Side note.</w:t></w:r></w:p></w:txbxContent></a:graphicData></a:graphic>`, 1)
	box = strings.Replace(box, `<wp:positionV relativeFrom="paragraph">`, `<wp:positionV relativeFrom="paragraph"><wp:align>top</wp:align>`, 1)
	text := readDocx(t, `<w:p>`+run("Quarterly note. ")+box+`</w:p><w:p>`+run("Last.")+`</w:p>`)
	if got, want := lineList(text), []string{"Quarterly note.", "Side note.", "Last."}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
	if strings.Contains(text, "top") && !strings.Contains(text, "Quarterly note.") {
		t.Errorf("an alignment word is read: %q", text)
	}
	if strings.Contains(text, "00") {
		t.Errorf("a number is read: %q", text)
	}
}

func TestValueOnBothSidesOfADrawingIsNotJoinedToTheNextWord(t *testing.T) {
	for name, pic := range map[string]string{"floating": floating, "inline": inlinePicture,
		"vml":    `<w:r><w:pict><v:shape xmlns:v="urn:schemas-microsoft-com:vml"/></w:pict></w:r>`,
		"object": `<w:r><w:object/></w:r>`} {
		t.Run(name, func(t *testing.T) {
			text := readDocx(t, `<w:p>`+run("The SSN is 234-56-7801")+pic+run("Next comes the address.")+`</w:p>`)
			if !strings.Contains(text, "234-56-7801 Next comes the address.") {
				t.Errorf("text = %q", text)
			}
		})
	}
}

func TestADrawingAddsNoSpaceAtTheEdgeOfALineOrNextToASpace(t *testing.T) {
	text := readDocx(t, `<w:p>`+floating+run("First line")+floating+`</w:p>`+
		`<w:p>`+run("Spaced ")+floating+run(" out")+`</w:p>`+
		`<w:p>`+run("Cut")+floating+`<w:r><w:tab/></w:r>`+run("short")+`</w:p>`)
	want := "First line|Spaced out|Cut\tshort"
	if got := strings.Join(lineList(text), "|"); got != want {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestOnlyTextElementsAreRead(t *testing.T) {
	text := readDocx(t, `<w:p><w:r><w:t>Kept </w:t></w:r><w:del><w:r><w:delText>deleted </w:delText></w:r></w:del>`+
		`<m:oMath><m:r><m:t>x=1 </m:t></m:r></m:oMath>`+
		`<w:r><w:fldChar w:fldCharType="begin"/><w:instrText> HYPERLINK "u" </w:instrText></w:r>`+
		`<w:r><w:object><o:FieldCodes xmlns:o="urn:schemas-microsoft-com:office:office">LINKCODE</o:FieldCodes></w:object></w:r>`+
		`<w:r><w:fldData>QUJDREVGRw==</w:fldData></w:r></w:p>`)
	for _, want := range []string{"Kept", "deleted", "x=1", "HYPERLINK"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is not read: %q", want, text)
		}
	}
	for _, not := range []string{"LINKCODE", "QUJDREVGRw"} {
		if strings.Contains(text, not) {
			t.Errorf("%q is read: %q", not, text)
		}
	}
}

func TestLayoutWhitespaceBetweenElementsStillSeparatesRuns(t *testing.T) {
	// A pretty-printed footer: a field's instruction and its result stay apart, as before.
	text := readDocx(t, "<w:p>\n  <w:r><w:instrText>PAGE</w:instrText></w:r>\n  <w:r><w:t>3</w:t></w:r>\n</w:p>")
	if strings.Contains(text, "PAGE3") || strings.Contains(text, "FORM_INSTR:PAGE]3") {
		t.Errorf("a field's instruction and result are glued: %q", text)
	}
}

func TestInlineMarksDoNotBreakALine(t *testing.T) {
	text := readDocx(t, `<w:p><w:pPr><w:pStyle w:val="Normal"/></w:pPr>`+run("Reviewed by Margaret ")+
		`<w:proofErr w:type="spellStart"/>`+run("Thompson")+`<w:proofErr w:type="spellEnd"/>`+
		`<w:permStart w:id="1"/>`+run(" on ")+`<w:permEnd w:id="1"/>`+
		`<w:r><w:rPr><w:position w:val="6"/></w:rPr><w:t>Friday</w:t></w:r>`+
		`<w:sdt><w:sdtPr><w:placeholder><w:docPart w:val="x"/></w:placeholder></w:sdtPr><w:sdtContent>`+run(".")+`</w:sdtContent></w:sdt></w:p>`)
	if got := strings.TrimSpace(text); got != "Reviewed by Margaret Thompson on Friday." {
		t.Errorf("text = %q", text)
	}
}

func TestParagraphsStillBreakLines(t *testing.T) {
	text := readDocx(t, `<w:p w:rsidR="00A1">`+run("One")+`</w:p><w:p/><w:p>`+run("Two")+`</w:p>`)
	if got := lineList(text); strings.Join(got, "|") != "One|Two" {
		t.Errorf("lines = %q", got)
	}
}

func TestPositionalTabIsATab(t *testing.T) {
	text := readDocx(t, `<w:p>`+run("Employee SSN:")+`<w:r><w:ptab w:relativeTo="margin" w:alignment="left" w:leader="none"/></w:r>`+run("234-56-7801")+`</w:p>`)
	if got := strings.TrimSpace(text); got != "Employee SSN:\t234-56-7801" {
		t.Errorf("text = %q", text)
	}
}

func TestHeaderFooterAndCommentsFollowTheSameRules(t *testing.T) {
	hdr := xmlDecl + `<w:hdr ` + wordNS + `><w:p>` + run("Harbour office ") + floating + `<w:proofErr w:type="spellStart"/>` + run("Margaret") +
		`<w:proofErr w:type="spellEnd"/>` + run(" Thompson") + `</w:p></w:hdr>`
	cmt := xmlDecl + `<w:comments ` + wordNS + `><w:comment w:id="0"><w:p>` + floating + run("SSN 234-56-7801") + floating + run("ends.") + `</w:p></w:comment></w:comments>`
	p := writeZip(t, t.TempDir(), "h.docx", []part{
		{"word/document.xml", wordDoc(`<w:p>` + run("Body") + `</w:p>`)},
		{"word/header1.xml", hdr}, {"word/footer1.xml", strings.Replace(hdr, "Harbour", "Footer", 1)},
		{"word/comments.xml", cmt},
	})
	tc, err := ExtractText(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Harbour office Margaret Thompson", "Footer office Margaret Thompson", "SSN 234-56-7801 ends."} {
		if !strings.Contains(tc.Text, want) {
			t.Errorf("%q is not in %q", want, tc.Text)
		}
	}
	for _, n := range []string{"2857500", "190500"} {
		if strings.Contains(tc.Text, n) {
			t.Errorf("%s is read in %q", n, tc.Text)
		}
	}
}

func TestKeepWordTextUnterminatedAndComments(t *testing.T) {
	if got := keepWordText(`<w:t>a<!-- x > y --></w:t>b<w:t>c`); got != `<w:t>a</w:t><w:t>c` {
		t.Errorf("got %q", got)
	}
	if got := keepWordText(`<w:t>ok</w:t><w:p`); got != `<w:t>ok</w:t>` {
		t.Errorf("got %q", got)
	}
}

// A header is not trimmed line by line after the reading, so a space written for a drawing must not
// land at the start or the end of a line.
func TestDrawingSpaceNeverStartsOrEndsALineInAHeader(t *testing.T) {
	hdr := xmlDecl + `<w:hdr ` + wordNS + `><w:p>` + run("Ends here") + floating + `</w:p><w:p>` + floating + run("Starts here") + `</w:p>` +
		`<w:p>` + run("Tab") + floating + `<w:r><w:tab/></w:r>` + run("then") + `</w:p></w:hdr>`
	p := writeZip(t, t.TempDir(), "h.docx", []part{
		{"word/document.xml", wordDoc(`<w:p>` + run("Body") + `</w:p>`)}, {"word/header1.xml", hdr},
	})
	tc, err := ExtractText(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(tc.Text, "\n") {
		if l != strings.Trim(l, " ") {
			t.Errorf("line %q starts or ends with a space in %q", l, tc.Text)
		}
	}
	if !strings.Contains(tc.Text, "Ends here\n") || !strings.Contains(tc.Text, "Tab\tthen") {
		t.Errorf("text = %q", tc.Text)
	}
}

// A deleted field instruction (inside w:del) is a text element: an address in it is read.
func TestDeletedFieldInstructionIsRead(t *testing.T) {
	text := readDocx(t, `<w:p>`+run("Kept ")+`<w:del><w:r><w:delInstrText> MAILTO margaret.thompson@example.com </w:delInstrText></w:r></w:del></w:p>`)
	if !strings.Contains(text, "margaret.thompson@example.com") {
		t.Errorf("a deleted field instruction is not read: %q", text)
	}
}

// An empty <w:t/> holds no text and must not open a text element: the numbers of the drawing that
// follows it are not read.
func TestEmptyTextElementDoesNotOpenText(t *testing.T) {
	text := readDocx(t, `<w:p><w:r><w:t/></w:r>`+floating+`<w:r><w:t xml:space="preserve">`+`</w:t></w:r></w:p>`+
		`<w:p><w:r><w:t xml:space="preserve"/></w:r>`+floating+run("After.")+`</w:p>`)
	for _, n := range []string{"2857500", "190500"} {
		if strings.Contains(text, n) {
			t.Errorf("the drawing's number %s is read after an empty text element: %q", n, text)
		}
	}
	if !strings.Contains(text, "After.") {
		t.Errorf("text = %q", text)
	}
}

// A spreadsheet's comments part is read with every element's character data: the author's name is in
// <author>, which is not a text element. The Word filter must not be applied to it.
func TestSpreadsheetCommentAuthorIsStillRead(t *testing.T) {
	comments := xmlDecl + `<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>Margaret Thompson</author></authors>` +
		`<commentList><comment ref="A1" authorId="0"><text><r><t>Check this row.</t></r></text></comment></commentList></comments>`
	p := writeZip(t, t.TempDir(), "c.xlsx", []part{
		{"xl/workbook.xml", xmlDecl + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>`},
		{"xl/worksheets/sheet1.xml", xmlDecl + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>`},
		{"xl/comments1.xml", comments},
	})
	tc, err := ExtractText(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Margaret Thompson", "Check this row."} {
		if !strings.Contains(tc.Text, want) {
			t.Errorf("%q is not read from the comments part: %q", want, tc.Text)
		}
	}
}

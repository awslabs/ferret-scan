// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import (
	"runtime"
	"strings"
	"testing"
)

// #1270, steps 2 to 4: the result of a field, the text of a text box and the text of a comment are text
// a reader of the document sees, so they are read. The documents are the issue's gen.py files, with the
// made-up number, name and address it uses.

const (
	ssn1270  = "234-56-7801"
	mail1270 = "jane.roe@example.com"
	head1270 = "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss Calibri;}}{\\colortbl ;\\red5\\green99\\blue193;}\r\n"
	para1270 = "\\pard\\plain\\f0\\fs22 "
)

func fld1270(inst, result string) string {
	return "{\\field{\\*\\fldinst{" + inst + "}}{\\fldrslt{" + result + "}}}"
}

func read1270(t *testing.T, body string) *TextContent {
	t.Helper()
	return text1276(t, head1270+body+"}")
}

func every1270(t *testing.T, body string) string {
	t.Helper()
	return ExtractEveryGroup([]byte(head1270 + body + "}"))
}

func TestAFieldResultIsRead(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"link": {
			para1270 + "Write to " + fld1270(`HYPERLINK "mailto:`+mail1270+`"`, "\\ul\\cf1 "+mail1270) + " for the team.\\par",
			"Write to " + mail1270 + " for the team.",
		},
		"merge": {
			para1270 + "Dear " + fld1270(" MERGEFIELD FirstName ", "John") + " " + fld1270(" MERGEFIELD LastName ", "Smith") +
				", your number " + fld1270(" MERGEFIELD Ssn ", ssn1270) + " is on file.\\par",
			"Dear John Smith, your number " + ssn1270 + " is on file.",
		},
		"form": {
			para1270 + "Social Security Number: " + fld1270(" FORMTEXT {\\*\\formfield{\\fftype0{\\*\\ffname Ssn}{\\*\\ffdeftext Type the number}}}", ssn1270) + "\\par",
			"Social Security Number: " + ssn1270,
		},
		"nested result": {
			para1270 + "Write to " + fld1270(`HYPERLINK "mailto:`+mail1270+`"`, "\\ul "+fld1270(" MERGEFIELD Email ", mail1270)) + " today.\\par",
			"Write to " + mail1270 + " today.",
		},
		"written without the star and the groups": {
			para1270 + "a {\\field{\\fldinst MERGEFIELD X}{\\fldrslt " + ssn1270 + "}} b\\par",
			"a " + ssn1270 + " b",
		},
		"a result in two runs": {
			para1270 + "number " + fld1270(" MERGEFIELD Ssn ", "{\\insrsid1 234-56-}{\\insrsid2 7801}") + " ok\\par",
			"number " + ssn1270 + " ok",
		},
	} {
		if got := read1270(t, c.body).Text; got != c.want {
			t.Errorf("%s: read %q, want %q", name, got, c.want)
		}
	}
}

// What a field's instruction holds is not text of the document: the target of a link, the settings of a
// form field, the name of a merge field.
func TestAFieldInstructionIsNotRead(t *testing.T) {
	body := para1270 + fld1270(`HYPERLINK "mailto:`+mail1270+`" \\o "tip"`, "shown") + " " +
		fld1270(" FORMTEXT {\\*\\formfield{\\*\\ffname FieldName}{\\*\\ffhelptext HelpWords}}", "typed") + " " +
		"{\\field{\\*\\fldinst{ MERGEFIELD Name }}{\\fldrslt Value}}\\par"
	got := read1270(t, body).Text
	if got != "shown typed Value" {
		t.Errorf("read %q, want %q", got, "shown typed Value")
	}
}

// The result of a field whose text the producer generated is not read: a page number would move every
// line of the file, and a table of contents repeats the headings of the body.
func TestAGeneratedFieldResultIsNotRead(t *testing.T) {
	for _, kind := range []string{"PAGE", "NUMPAGES", "SECTIONPAGES", "PAGEREF", "DATE", "TIME", "CREATEDATE", "SAVEDATE",
		"PRINTDATE", "EDITTIME", "TOC"} {
		for form, inst := range map[string]string{
			"plain":      " " + kind + " ",
			"switches":   " " + kind + " \\\\* MERGEFORMAT ",
			"lower case": " " + strings.ToLower(kind) + " ",
			"in a group": "{ " + kind + " }",
		} {
			body := para1270 + "before " + fld1270(inst, "GENERATED") + " after\\par"
			if got := read1270(t, body).Text; got != "before  after" {
				t.Errorf("%s (%s): read %q, want %q", kind, form, got, "before  after")
			}
		}
	}
	// Written without the star, and with the instruction after other control words.
	body := para1270 + "x {\\field\\fldedit{\\fldinst\\fldlock PAGE}{\\fldrslt 7}} y\\par"
	if got := read1270(t, body).Text; got != "x  y" {
		t.Errorf("an instruction behind control words: read %q", got)
	}
}

// Decoys: fields whose result is text. A name that only starts like a generated one, a field with no
// instruction, and an instruction that holds the name later on.
func TestOtherFieldResultsAreRead(t *testing.T) {
	for name, inst := range map[string]string{
		"a longer name":         " PAGEFOO ",
		"a name inside":         " MERGEFIELD PAGE ",
		"a hyperlink to a page": ` HYPERLINK "#PAGE" `,
		"ref":                   " REF _Ref1 \\h ",
		"no instruction":        "",
		"only a group":          "{\\*\\bkmkstart x}",
	} {
		body := para1270 + "before " + fld1270(inst, "KEPT") + " after\\par"
		if got := read1270(t, body).Text; got != "before KEPT after" {
			t.Errorf("%s: read %q, want %q", name, got, "before KEPT after")
		}
	}
	// The drop is per field: a generated field beside a text one, and one inside the result of another.
	body := para1270 + fld1270(" PAGE ", "1") + "|" + fld1270(" HYPERLINK \"#x\" ", "Text "+fld1270(" PAGEREF x ", "9")+" more") +
		"|" + fld1270(" MERGEFIELD A ", "A") + "\\par"
	if got := read1270(t, body).Text; got != "|Text  more|A" {
		t.Errorf("fields side by side and nested: read %q, want %q", got, "|Text  more|A")
	}
}

// A table of contents holds the headings of the body again, in nested fields. Read, the name would be
// reported twice (toc.rtf of the issue).
func TestATableOfContentsIsNotReadAndTheHeadingIs(t *testing.T) {
	toc := fld1270(` TOC \\o "1-3" \\h `, fld1270(` HYPERLINK \\l "_Toc1" `, "Annual review of John Smith\\tab "+
		fld1270(` PAGEREF _Toc1 \\h `, "2"))+"\\par")
	body := "{\\footer" + para1270 + "Page " + fld1270(" PAGE ", "2") + "\\par}\r\n" + para1270 + "Contents\\par\r\n" + toc +
		"\r\n\\page" + para1270 + "Annual review of John Smith\\par\r\n"
	got := read1270(t, body).Text
	if n := strings.Count(got, "John Smith"); n != 1 {
		t.Errorf("the name is read %d times, want once: %q", n, got)
	}
	if strings.Contains(got, "2") {
		t.Errorf("a page number is read: %q", got)
	}
}

func TestATextBoxIsReadOnce(t *testing.T) {
	box := "{\\shp{\\*\\shpinst\\shpleft0\\shptop0{\\sp{\\sn shapeType}{\\sv 202}}{\\sp{\\sn gtextUnicode}{\\sv HiddenArt}}" +
		"{\\shptxt " + para1270 + "Number " + ssn1270 + " is on file.\\par}}{\\shprslt{\\*\\do\\dobxcolumn\\dptxbx" +
		"{\\dptxbxtext " + para1270 + "Number " + ssn1270 + " is on file.\\par}\\dpx0}" + para1270 + "Copy of the box " + ssn1270 + ".\\par}}"
	tc := read1270(t, para1270+"Note.\\par\r\n"+box+para1270+"End.\\par\r\n")
	if want := "Note.\nNumber " + ssn1270 + " is on file.\nEnd."; tc.Text != want {
		t.Errorf("read %q, want %q", tc.Text, want)
	}
	assertEveryLineMaps(t, tc)

	// The Word 6 and 95 copy is read when there is no shape to read it from: a document that holds
	// only the copy still shows its text.
	only := "{\\shp{\\shprslt{\\*\\do{\\dptxbxtext x}}Copy only.\\par}}"
	if got := read1270(t, para1270+only).Text; got != "Copy only." {
		t.Errorf("a copy without its shape: read %q", got)
	}
	// Two shapes: each copy is dropped with its own shape.
	two := box + "{\\shp{\\shprslt Lone copy.\\par}}" + box
	got := read1270(t, para1270+two).Text
	if n := strings.Count(got, ssn1270); n != 2 || !strings.Contains(got, "Lone copy.") {
		t.Errorf("two shapes and a lone copy: read %q", got)
	}
}

func TestACommentIsRead(t *testing.T) {
	body := para1270 + "The record was checked{\\*\\atnid JS}{\\*\\atnauthor John Smith}\\chatn{\\*\\annotation{\\*\\atnref 1}" +
		para1270 + "{\\chatn }Number " + ssn1270 + " is on file.}.\\par\r\n"
	tc := read1270(t, body)
	if want := "The record was checked\nNumber " + ssn1270 + " is on file.\n."; tc.Text != want {
		t.Errorf("read %q, want %q", tc.Text, want)
	}
	assertEveryLineMaps(t, tc)
	// Its reference, id and author are not text.
	for _, w := range []string{"JS", "John Smith", "atnref"} {
		if strings.Contains(tc.Text, w) {
			t.Errorf("%q is read from a comment's attributes: %q", w, tc.Text)
		}
	}
}

// What stays skipped: the properties (step 5), a group marked ignorable that is not a shape or a comment,
// and the instruction of a field.
func TestWhatIsStillSkipped(t *testing.T) {
	body := "{\\info{\\title Payroll " + ssn1270 + "}{\\author John Smith}}" + para1270 + "Body.{\\*\\userprops {{\\propname P}\\proptype30{\\staticval " +
		ssn1270 + "}}}{\\*\\xmlopen\\xmlns1{\\xmlattrname n}} {\\*\\bkmkstart b}{\\*\\somethingnew hidden}\\par"
	if got := read1270(t, body).Text; got != "Body." {
		t.Errorf("read %q, want %q", got, "Body.")
	}
}

// The every-group mode reads what the scan does not: the instruction of a field, the Word 95 copy of a
// text box, the properties, the font and style names, and not a picture or an object.
func TestEveryGroupReadsWhatTheScanSkips(t *testing.T) {
	body := "{\\info{\\title Payroll}{\\author Jos\\'e9 Martinez}}{\\stylesheet{\\s1 StyleName;}}" + para1270 + "Body.\\par" +
		fld1270(`HYPERLINK "mailto:jane%40example.com"`, "shown") +
		"{\\shp{\\*\\shpinst{\\sp{\\sn n}{\\sv ShapeValue}}{\\shptxt Box.}}{\\shprslt{\\*\\do{\\dptxbxtext 234-56-{\\b 7801}}}}}" +
		"{\\*\\userprops {{\\propname P}\\proptype30{\\staticval Custom}}}{\\*\\somethingnew Unknown}" +
		"{\\pict\\wmetafile8 4a4b4c4d}{\\object{\\*\\objdata 0102abcd}{\\result Shown}}{\\*\\themedata 5a5b5c}" +
		"{\\*\\datafield 00112233}{\\*\\blipuid 6d6e6f70}{\\*\\datastore 1a2b3c}"
	got := every1270(t, body)
	for _, want := range []string{"Payroll", "Jos\u00e9 Martinez", "StyleName", "Body.", "mailto:jane%40example.com", "shown",
		"ShapeValue", "Box.", "234-56-7801", "Custom", "Unknown", "Calibri"} {
		if !strings.Contains(got, want) {
			t.Errorf("not read: %q in %q", want, got)
		}
	}
	for _, not := range []string{"4a4b4c4d", "0102abcd", "5a5b5c", "00112233", "6d6e6f70", "1a2b3c", "Shown"} {
		if strings.Contains(got, not) {
			t.Errorf("read data that is not text: %q in %q", not, got)
		}
	}
}

// The font table is read by the every-group mode and its code pages still decide what a \'hh byte is.
func TestEveryGroupKeepsTheFontCodePages(t *testing.T) {
	doc := "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss\\fcharset0 Calibri;}{\\f1\\fcharset204 Russian;}}" +
		"\\f1 \\'f2\\f0 \\'e9\\par}"
	if got, want := ExtractEveryGroup([]byte(doc)), "Calibri;Russian;\u0442\u00e9"; got != want {
		t.Errorf("read %q, want %q", got, want)
	}
	if got, want := text1276(t, doc).Text, "\u0442\u00e9"; got != want {
		t.Errorf("the scan reads %q, want %q", got, want)
	}
}

func TestEveryGroupOfAFileThatIsNotRTFIsEmpty(t *testing.T) {
	if got := ExtractEveryGroup([]byte("plain text 234-56-7801")); got != "" {
		t.Errorf("read %q from text", got)
	}
}

// A file of nothing but fields, shapes and comments is walked once, with a bound on what it keeps.
func TestDeepFieldNestingIsBounded(t *testing.T) {
	for name, open := range map[string]string{
		"fields":   "{\\field{\\*\\fldinst PAGE}{\\fldrslt ",
		"shapes":   "{\\shp{\\*\\shpinst{\\shptxt ",
		"comments": "{\\*\\annotation ",
	} {
		const n = 200000
		doc := head1270 + strings.Repeat(open, n) + "x" + strings.Repeat("}", 3*n) + "}"
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		text1276(t, doc)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d bytes in, %d allocated", name, len(doc), alloc)
		if limit := uint64(len(doc)) * 5 / 2; alloc > limit {
			t.Errorf("%s: %d bytes allocated for %d bytes, bound %d", name, alloc, len(doc), limit)
		}
	}
}

// A text box, a comment or a field result is text with a span, so a redactor can place a value in it.
func TestTheNewTextHasSpans(t *testing.T) {
	body := para1270 + "a " + fld1270(" MERGEFIELD Ssn ", "{\\insrsid1 234-56-}{\\insrsid2 7801}") + " b\\par" +
		"{\\shp{\\*\\shpinst{\\shptxt Box " + ssn1270 + ".}}}{\\*\\annotation Note " + ssn1270 + ".}"
	tc := read1270(t, body)
	for _, v := range []string{ssn1270} {
		for from := 0; ; {
			at := strings.Index(tc.Text[from:], v)
			if at < 0 {
				break
			}
			at += from
			from = at + len(v)
			if SourceRanges(tc.Spans, at, at+len(v)) == nil {
				t.Errorf("the value at %d of %q has no source ranges", at, tc.Text)
			}
		}
	}
	if n := strings.Count(tc.Text, ssn1270); n != 3 {
		t.Errorf("read the value %d times in %q, want 3", n, tc.Text)
	}
}

// A comment is set off from the text before it also when it has no paragraph of its own.
func TestACommentWithoutAParagraphIsSetOff(t *testing.T) {
	got := read1270(t, para1270+"before{\\*\\annotation inside}after\\par").Text
	if got != "before\ninside\nafter" {
		t.Errorf("read %q", got)
	}
}

// A \fldrslt that is not directly in a field is read as any group is: it belongs to no instruction, so
// nothing says its text is generated. The notes of a field are gone with its group.
func TestAStrayFieldResultIsRead(t *testing.T) {
	body := para1270 + "{\\field{\\*\\fldinst PAGE}{\\fldrslt 1}{note {\\fldrslt Inner}}}|{\\fldrslt After}|" +
		"{\\field{\\*\\fldinst PAGE}{\\fldrslt 2}}{\\fldrslt Later}\\par"
	if got := read1270(t, body).Text; got != "note Inner|After|Later" {
		t.Errorf("read %q, want %q", got, "note Inner|After|Later")
	}
}

// A paragraph mark inside the result of a generated field does not read as an unclosed group: a table of
// contents holds paragraphs, and a file that lost its last '}' is read on from a mark only in a group that
// cannot hold one (#1264).
func TestAGeneratedResultWithParagraphsDoesNotReadOn(t *testing.T) {
	toc := fld1270(" TOC ", "Heading One\\par Heading Two\\par")
	doc := head1270 + para1270 + "Body.\\par " + toc + para1270 + "End.\\par" // the last '}' is missing
	tc, err := ExtractFromBytes("t.rtf", []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if tc.Text != "Body.\nEnd." {
		t.Errorf("read %q, want %q", tc.Text, "Body.\nEnd.")
	}
}

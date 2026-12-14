// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// The header WordPad writes, with a code page and a font character set to fill in (#1276's gen.py).
const head1276 = "{\\rtf1\\ansi\\ansicpg%d\\deff0\\nouicompat\\deflang1033{\\fonttbl{\\f0\\fswiss\\fcharset%d Calibri;}" +
	"{\\f1\\fnil\\fcharset128 MS Gothic;}}\r\n{\\*\\generator Riched20 10.0.19041}\\viewkind4\\uc1 \r\n"

func doc1276(cp, charset int, body string) string {
	return fmt.Sprintf(head1276, cp, charset) + "\\pard\\sa200\\sl276\\slmult1\\f0\\fs22\\lang9 " + body + "\\par\r\n}\r\n"
}

func text1276(t *testing.T, doc string) *TextContent {
	t.Helper()
	tc, err := ExtractFromBytes("t.rtf", []byte(doc))
	if err != nil || tc.NotRTF {
		t.Fatalf("ExtractFromBytes: %v, NotRTF %v", err, tc != nil && tc.NotRTF)
	}
	return tc
}

// Every character of the specification's "Special Characters" table between an x and a y: what a reader
// of the document sees is what the validators get. Deleting them joined the text on both sides.
func TestSpecialCharactersReadAsWhatTheyStandFor(t *testing.T) {
	want := map[string]string{
		`\~`: "x y", `\_`: "x\u2011y", `\emdash `: "x\u2014y", `\endash `: "x\u2013y", `\bullet `: "x\u2022y",
		`\lquote `: "x\u2018y", `\rquote `: "x\u2019y", `\ldblquote `: "x\u201Cy", `\rdblquote `: "x\u201Dy",
		`\emspace `: "x y", `\enspace `: "x y", `\qmspace `: "x y", `\tab `: "x\ty",
		// Decoys: these stand for nothing a reader sees, and stay empty.
		`\-`: "xy", `\:`: "xy", `\|`: "xy", `\zwj `: "xy", `\zwnj `: "xy", `\ltrmark `: "xy", `\rtlmark `: "xy",
		`\chdate `: "xy", `\chpgn `: "xy", `\sectnum `: "xy", `\softcol `: "xy",
		// Breaks stay breaks; a table cell ends a line, as a cell's paragraph does in the .docx reader.
		`\line `: "x\ny", `\cell `: "x\ny", `\row `: "x\ny", `\page `: "x\ny",
	}
	for word, w := range want {
		if got := text1276(t, doc1276(1252, 0, "x"+word+"y")).Text; got != w {
			t.Errorf("%s: read %q, want %q", word, got, w)
		}
	}
}

// The issue's rows, read text against the .docx and .txt twins' text.
func TestValuesBesideSpecialCharactersReadAsInTheTwins(t *testing.T) {
	for body, want := range map[string]string{
		`Employee SSN:\tab 517-48-2096`:               "Employee SSN:\t517-48-2096",
		`Employee SSN 517-48-2096\emdash on file.`:    "Employee SSN 517-48-2096\u2014on file.",
		`SSN 517-48-2096\bullet Date of birth`:        "SSN 517-48-2096\u2022Date of birth",
		`This is John Smith\rquote s file.`:           "This is John Smith\u2019s file.",
		`Date of birth: 04\endash 17\endash 1985`:     "Date of birth: 04\u201317\u20131985",
		`Reviewed by Margaret\~Thompson on Monday.`:   "Reviewed by Margaret Thompson on Monday.",
		`Write to Jane at\~jane.roe@example.com`:      "Write to Jane at jane.roe@example.com",
		`Employee SSN: 517\_48\_2096.`:                "Employee SSN: 517\u201148\u20112096.",
		`Employee SSN 517\'9648\'962096 on file.`:     "Employee SSN 517\u201348\u20132096 on file.",
		`This is John Smith\'92s file.`:               "This is John Smith\u2019s file.",
		`Northwind Widget\'99 is a trademark.`:        "Northwind Widget\u2122 is a trademark.",
		`Euro \'80 5 and a no-break\'a0space`:         "Euro \u20ac 5 and a no-break space",
		`Jos\u233\'e9 Martinez`:                       "Jos\u00e9 Martinez",
		`a\u160?b`:                                    "a b",
		`undefined \'81 and C1-free \'8d\'8f\'90\'9d`: "undefined  and C1-free",
	} {
		if got := text1276(t, doc1276(1252, 0, body)).Text; got != want {
			t.Errorf("%s:\nread %q\nwant %q", body, got, want)
		}
	}
}

// \'hh reads in the code page of the current font, else of the document (\ansicpgN), else 1252.
func TestHexBytesReadInTheirCodePage(t *testing.T) {
	cases := []struct{ name, doc, want string }{
		{"document 1250, font 238", doc1276(1250, 238, `Reviewed by Tom\'e1\'9a Dvo\'f8\'e1k on Monday.`),
			"Reviewed by Tom\u00e1\u0161 Dvo\u0159\u00e1k on Monday."},
		{"document 1251, font 204", doc1276(1251, 204, `Reviewed by \'c8\'e2\'e0\'ed \'cf\'e5\'f2\'f0\'ee\'e2 on Monday.`),
			"Reviewed by \u0418\u0432\u0430\u043d \u041f\u0435\u0442\u0440\u043e\u0432 on Monday."},
		// The font's character set wins over the document's code page.
		{"document 1252, font 204", doc1276(1252, 204, `\'c8\'e2\'e0\'ed`), "\u0418\u0432\u0430\u043d"},
		// An ANSI font (charset 0) reads in the document's code page.
		{"document 1251, font 0", doc1276(1251, 0, `\'c8\'e2\'e0\'ed`), "\u0418\u0432\u0430\u043d"},
		// \cpgN gives a font its code page too.
		{"font with cpg1253", "{\\rtf1\\ansi{\\fonttbl{\\f3\\cpg1253 Greek;}}\\f3 \\'c1\\'e8\\'de\\'ed\\'e1\\par}", "\u0391\u03b8\u03ae\u03bd\u03b1"},
		// A font set inside a group ends with it, and \plain returns to the default font.
		{"font scoped by its group", "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}{\\f1\\fcharset204 Arial Cyr;}}\\f0 " +
			"{\\f1 \\'c8}\\'c8 \\f1\\'c8\\plain\\'c8\\par}", "\u0418\u00c8 \u0418\n\u00c8"},
		// \plain returns to the default font \deffN names, whose code page is not the document's.
		{"default font in another code page", "{\\rtf1\\ansi\\ansicpg1252\\deff1{\\fonttbl{\\f0 Arial;}{\\f1\\fcharset204 Arial Cyr;}}" +
			"\\f0 \\'c8\\plain\\'c8\\par}", "\u00c8\n\u0418"},
		// A code page this reader does not know reads as 1252.
		{"unknown code page", "{\\rtf1\\ansi\\ansicpg9999 \\'80\\par}", "\u20ac"},
		{"no code page", "{\\rtf1\\ansi \\'e9\\'96\\par}", "\u00e9\u2013"},
	}
	for _, c := range cases {
		if got := text1276(t, c.doc).Text; got != c.want {
			t.Errorf("%s:\nread %q\nwant %q", c.name, got, c.want)
		}
	}
}

// In a double-byte code page a lead byte and its trail byte are one character, so an ASCII trail byte is
// not read as a letter of its own. This reader does not decode them (see pageNumbered): each reads as
// U+FFFD, which keeps the text on both sides apart.
func TestDoubleByteCharactersKeepTheirPairsTogether(t *testing.T) {
	for body, want := range map[string]string{
		`\f1 \'93\'fa\'96\'7b 06-1234-5678`: "\uFFFD\uFFFD 06-1234-5678", // a pair of \'hh each
		`\f1 \'83A\'83\\X`:                  "\uFFFD\uFFFDX",             // a trail byte written as itself, and as \\
		`\f1 \'93 x`:                        "\uFFFD x",                  // a lead byte with no trail byte
		`\f1 \'b1`:                          "\uFFFD",                    // single-byte katakana
		`\f1 \'b1A\'df5`:                    "\uFFFDA\uFFFD5",            // katakana is no lead byte: the letter after it stays
		`\f1 AB12`:                          "AB12",                      // ASCII is ASCII
	} {
		if got := text1276(t, doc1276(1252, 0, body)).Text; got != want {
			t.Errorf("%s: read %q, want %q", body, got, want)
		}
	}
	// The pair's span covers both bytes, so a redaction removes the character whole.
	tc := text1276(t, doc1276(1252, 0, `\f1 \'93\'fa`))
	if len(tc.Spans) != 1 || tc.Spans[0].SrcEnd-tc.Spans[0].SrcStart != len(`\'93\'fa`) {
		t.Errorf("spans %v, want one span over both escapes", tc.Spans)
	}
}

// A byte above 0x7F written as itself reads in the same code page as \'hh. In a double-byte font the
// byte after a lead byte is its trail byte, a brace included, so the file's groups still balance.
func TestRawHighBytesReadInTheirCodePage(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"cp1251 font":         {"\\f2 \xc8\xe2\xe0\xed \xcf\xe5\xf2\xf0\xee\xe2", "\u0418\u0432\u0430\u043d \u041f\u0435\u0442\u0440\u043e\u0432"},
		"document 1252":       {"Smith\x92s \x96 \xa0x", "Smith\u2019s \u2013  x"},
		"shift-jis, brace":    {"\\f1 \x84{\x84}\x84\\ ok", "\uFFFD\uFFFD\uFFFD ok"},
		"undefined, dropped":  {"a\x81b", "ab"},
		"lead byte, no trail": {"\\f1 x\x84 y", "x\uFFFD y"},
		"raw katakana":        {"\\f1 \xb1A\xdf5", "\uFFFDA\uFFFD5"},
	} {
		doc := "{\\rtf1\\ansi\\ansicpg1252{\\fonttbl{\\f0 Calibri;}{\\f1\\fcharset128 MS Gothic;}{\\f2\\fcharset204 Arial Cyr;}}" +
			"\\pard\\f0 " + c.body + "\\par}"
		tc := text1276(t, doc)
		if tc.Text != c.want || tc.ExtractionWarning != "" {
			t.Errorf("%s: read %q with note %q, want %q", name, tc.Text, tc.ExtractionWarning, c.want)
		}
	}
}

// \ucN is scoped like a character property: it ends with its group. One value for the whole file made a
// group that set \uc2 skip two characters after every later \uN.
func TestUnicodeFallbackCountEndsWithItsGroup(t *testing.T) {
	doc := fmt.Sprintf(head1276, 1252, 0) + "{\\f1\\uc2 \\u26085\\'93\\'fa}" +
		"\\pard\\f0 Reviewed by Jos\\u233\\'e9 Martinez on Monday.\\par}"
	if got := text1276(t, doc).Text; got != "\u65e5\nReviewed by Jos\u00e9 Martinez on Monday." {
		t.Errorf("read %q", got)
	}
	// Inside the group the count holds.
	if got := text1276(t, "{\\rtf1\\ansi{\\uc2\\u26085\\'93\\'faX}\\par}").Text; got != "\u65e5X" {
		t.Errorf("inside the group: read %q", got)
	}
}

// A \uN span covers its fallback, so a redaction removes the fallback with the value instead of leaving
// it after the marker.
func TestAUnicodeEscapeSpanCoversItsFallback(t *testing.T) {
	doc := rtf(`Reviewed by Jos\u233\'e9 Martinez today.\par`)
	tc := text1276(t, doc)
	const value = "Jos\u00e9 Martinez"
	at := strings.Index(tc.Text, value)
	if at < 0 {
		t.Fatalf("read %q", tc.Text)
	}
	var src strings.Builder
	for _, r := range SourceRanges(tc.Spans, at, at+len(value)) {
		src.WriteString(doc[r[0]:r[1]])
	}
	if src.String() != `Jos\u233\'e9 Martinez` {
		t.Errorf("the value maps to %q; the fallback must be part of it", src.String())
	}
}

// Every span of the new characters round-trips: equal lengths mean equal bytes, and a span whose lengths
// differ points at an escape. A tab is a separator and maps to nothing.
func TestSpansOfSpecialCharactersPointAtTheirEscapes(t *testing.T) {
	doc := doc1276(1251, 204, `A\~B\_C\emdash D\endash E\rquote F\tab G\'c8H\u8212?I\lquote J\ldblquote K\rdblquote L\bullet M\enspace N`)
	tc := text1276(t, doc)
	if tc.Text != "A B\u2011C\u2014D\u2013E\u2019F\tG\u0418H\u2014I\u2018J\u201CK\u201DL\u2022M N" {
		t.Fatalf("read %q", tc.Text)
	}
	for i, sp := range tc.Spans {
		out, src := tc.Text[sp.OutStart:sp.OutEnd], doc[sp.SrcStart:sp.SrcEnd]
		if len(out) == len(src) && out != src {
			t.Errorf("span %d: %q from %q", i, out, src)
		}
		if len(out) != len(src) && !strings.HasPrefix(src, `\`) {
			t.Errorf("span %d: %q from %q, which is not an escape", i, out, src)
		}
	}
	// Every character has a span, not only the spans that exist point at the right place: the line is
	// one window SourceRanges can map. A character emitted with no span is a gap, and a value across it
	// cannot be placed by the redactor, which then refuses the whole file. That is how the tab shipped
	// unmapped in the first head of #1287.
	assertEveryLineMaps(t, tc)
}

// assertEveryLineMaps fails when a line of the reader's text holds a character with no source span.
// Line breaks are separators with no span of their own, by design (see parse), so the text is checked
// one line at a time.
func assertEveryLineMaps(t *testing.T, tc *TextContent) {
	t.Helper()
	start := 0
	for _, line := range strings.SplitAfter(tc.Text, "\n") {
		end := start + len(strings.TrimSuffix(line, "\n"))
		if end > start && SourceRanges(tc.Spans, start, end) == nil {
			t.Errorf("line %q has a character with no source span; spans %v", tc.Text[start:end], tc.Spans)
		}
		start += len(line)
	}
}

// A tab is mapped to its control word: the delimiter space with it, and nothing of a control word or a
// brace after it. A value across it is then placed by the redactor as a whole (internal/redactors/rtf
// pins the copy), and a value that ends before it or starts after it leaves it alone.
func TestATabMapsToItsControlWord(t *testing.T) {
	for name, c := range map[string]struct{ body, text, src string }{
		"with its delimiter":      {`Deborah\tab Castillo`, "Deborah\tCastillo", `\tab `},
		"before a control word":   {`Deborah\tab\b0 Castillo`, "Deborah\tCastillo", `\tab`},
		"at the end of its group": {`{\b Deborah\tab}Castillo`, "Deborah\tCastillo", `\tab`},
		"two in a row":            {`Deborah\tab\tab Castillo`, "Deborah\t\tCastillo", `\tab`},
	} {
		doc := doc1276(1252, 0, c.body)
		tc := text1276(t, doc)
		if tc.Text != c.text {
			t.Errorf("%s: read %q, want %q", name, tc.Text, c.text)
			continue
		}
		assertEveryLineMaps(t, tc)
		tab := strings.Index(tc.Text, "\t")
		ranges := SourceRanges(tc.Spans, tab, tab+1)
		if len(ranges) != 1 || doc[ranges[0][0]:ranges[0][1]] != c.src {
			t.Errorf("%s: the tab maps to %v, want exactly %q", name, ranges, c.src)
		}
		// The words beside it map to themselves alone.
		for _, w := range []string{"Deborah", "Castillo"} {
			at := strings.Index(tc.Text, w)
			var got strings.Builder
			for _, r := range SourceRanges(tc.Spans, at, at+len(w)) {
				got.WriteString(doc[r[0]:r[1]])
			}
			if got.String() != w {
				t.Errorf("%s: %q maps to %q", name, w, got.String())
			}
		}
	}
	// A tab at the start or the end of the text is trimmed, and its span with it.
	tc := text1276(t, doc1276(1252, 0, `\tab Employee SSN\tab`))
	if tc.Text != "Employee SSN" || len(tc.Spans) != 1 {
		t.Errorf("read %q with spans %v", tc.Text, tc.Spans)
	}
}

// #1264: a skipped group whose '}' is missing skipped the rest of the document. The reader now reads on
// from a paragraph mark inside a destination that cannot hold one, and says the file ends inside a
// group.
func TestAnUnclosedSkippedGroupDoesNotTakeTheBodyWithIt(t *testing.T) {
	const ssn = "234-56-7801"
	body := "\\viewkind4\\uc1\r\n\\pard\\sa200 Employee record. Social Security Number " + ssn + " is on file.\\par\r\n}"
	for name, doc := range map[string]string{
		"font table":          "{\\rtf1\\ansi{\\fonttbl{\\f0 Calibri;}{\\f1 Times New Roman;}\r\n{\\colortbl ;\\red0;}" + body,
		"document properties": "{\\rtf1\\ansi{\\fonttbl{\\f0 Calibri;}}{\\info{\\title Payroll note{\\author Clerk}}" + body,
		"short \\bin count":   "{\\rtf1\\ansi{\\pict\\pngblip\\bin6 \x00\x01\x02\x03\x04\x05\x00{}" + body,
	} {
		tc := text1276(t, doc)
		if !strings.Contains(tc.Text, ssn) {
			t.Errorf("%s: the paragraph after the group was not read: %q", name, tc.Text)
		}
		if !strings.Contains(tc.ExtractionWarning, "the file ends inside 1 group(s)") || tc.ExtractionCause != coverage.CauseCutShort {
			t.Errorf("%s: note %q cause %v", name, tc.ExtractionWarning, tc.ExtractionCause)
		}
	}
	// Every destination the reader skips, opened and never closed, then the number's paragraph.
	for word := range skippedDestinations {
		tc := text1276(t, "{\\rtf1\\ansi{\\"+word+" x;\\pard Employee record. SSN "+ssn+" on file.\\par}")
		if read := strings.Contains(tc.Text, ssn); read == holdsParagraphs[word] {
			t.Errorf("%s: number read %v; a field, an object or \\upr can hold paragraphs and is not read on from", word, read)
		}
		if tc.ExtractionCause != coverage.CauseCutShort {
			t.Errorf("%s: no note: %q", word, tc.ExtractionWarning)
		}
	}
	// A group marked \* can be anything: it is not read on from either.
	if tc := text1276(t, "{\\rtf1\\ansi{\\*\\anything x;\\pard SSN "+ssn+"\\par}"); strings.Contains(tc.Text, ssn) || tc.ExtractionWarning == "" {
		t.Errorf("\\* group: read %q, note %q", tc.Text, tc.ExtractionWarning)
	}
}

// A well-formed file is read once, as before: a paragraph mark inside a skipped group of a file that
// closes every group does not end the skip.
func TestAParagraphMarkInAClosedSkippedGroupIsStillSkipped(t *testing.T) {
	const props = "{\\rtf1\\ansi{\\info{\\doccomm A comment\\par Jane Doe wrote it}{\\title Quarterly}}\\pard Body text.\\par"
	tc := text1276(t, props+"}")
	if tc.Text != "Body text." || tc.ExtractionWarning != "" {
		t.Errorf("read %q with note %q", tc.Text, tc.ExtractionWarning)
	}
	// The same document with a \bin picture whose count runs past the end of the file. It ends inside
	// groups because of the picture, which skipBinary discloses, not because a '}' is missing, so the
	// paragraph mark in the closed properties group says nothing: no second pass, which would read the
	// comment's second line as body text.
	tc = text1276(t, props+"{\\pict\\jpegblip\\bin100000 \x00\x01\x02}")
	if tc.Text != "Body text." || strings.Count(tc.ExtractionWarning, "rtf: ") != 1 ||
		!strings.Contains(tc.ExtractionWarning, "declared more bytes") {
		t.Errorf("a blob past the end: read %q with note %q", tc.Text, tc.ExtractionWarning)
	}
}

// #1264: a hex escape takes only hex digits, so a cut escape does not swallow the brace after it.
func TestACutHexEscapeDoesNotTakeTheBraceAfterIt(t *testing.T) {
	doc := "{\\rtf1\\ansi{\\info{\\title r\\'e9sum\\'e}}\\pard Employee SSN 234-56-7801 is on file.\\par}"
	tc := text1276(t, doc)
	if tc.Text != "Employee SSN 234-56-7801 is on file." || tc.ExtractionWarning != "" {
		t.Errorf("read %q with note %q", tc.Text, tc.ExtractionWarning)
	}
	for in, want := range map[string]string{`a\'4gb`: "agb", `a\'bz`: "az", `a\'b`: "a", `a\'`: "a", `a\'\'e9`: "a\u00e9"} {
		if got := text1276(t, "{\\rtf1\\ansi "+in+"}").Text; got != want {
			t.Errorf("%s: read %q, want %q", in, got, want)
		}
	}
}

// A file that ends inside a group, cut short or missing its last '}', says so; one that closes every
// group says nothing.
func TestAnUnclosedGroupIsDisclosed(t *testing.T) {
	for name, doc := range map[string]string{
		"no final brace": head1252 + "{\\fonttbl{\\f0 Arial;}}" + note1252,
		"cut in text":    head1252 + note1252 + "{\\b more",
	} {
		tc := text1276(t, doc)
		if !strings.Contains(tc.Text, "536-48-2173") || tc.ExtractionCause != coverage.CauseCutShort ||
			!strings.Contains(tc.ExtractionWarning, "cut short or a '}' is missing") {
			t.Errorf("%s: read %q, note %q", name, tc.Text, tc.ExtractionWarning)
		}
	}
	for name, doc := range map[string]string{
		"well formed":    head1252 + "{\\fonttbl{\\f0 Arial;}}" + note1252 + "}",
		"escaped braces": head1252 + "{\\info{\\title A \\{draft\\} note}}" + note1252 + "}",
		"hex brace":      head1252 + "{\\fonttbl{\\f0 Arial\\'7d;}}" + note1252 + "}",
		"closed star":    head1252 + "{\\*\\notes hidden\\par}" + note1252 + "}",
	} {
		if tc := text1276(t, doc); tc.ExtractionWarning != "" {
			t.Errorf("%s: note %q", name, tc.ExtractionWarning)
		}
	}
}

// Fonts past maxFonts read in the document's code page, so a hostile font table cannot grow the map
// without bound.
func TestTheFontTableIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("{\\rtf1\\ansi{\\fonttbl")
	for f := 0; f <= maxFonts; f++ {
		fmt.Fprintf(&b, "{\\f%d\\fcharset204 F;}", f)
	}
	fmt.Fprintf(&b, "}\\f%d \\'c8\\f%d \\'c8\\par}", maxFonts-1, maxFonts)
	if got := text1276(t, b.String()).Text; got != "\u0418\u00c8" {
		t.Errorf("read %q: font %d reads Cyrillic, font %d (past the bound) the document's code page", got, maxFonts-1, maxFonts)
	}
}

// Deep nesting costs no more than the base reader's single depth counter: the saved group states are
// bounded, and a file of nothing but '{' allocates in proportion to its size, not to a saved state per
// byte.
func TestDeepNestingIsBounded(t *testing.T) {
	const n = 1 << 20
	doc := "{\\rtf1\\ansi " + strings.Repeat("{\\uc2", n) + " x" + strings.Repeat("}", n) + "\\par}"
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	tc := text1276(t, doc)
	runtime.ReadMemStats(&after)
	if tc.Text != "x" || tc.ExtractionWarning != "" {
		t.Fatalf("read %q with note %q", tc.Text, tc.ExtractionWarning)
	}
	// The input is 6 MiB, and parsing it allocates 9.5 MB (the string parse takes and the output
	// buffer). One saved state per group adds 16 MiB, and the slice's growth as much again: 97 MB was
	// measured with the bound removed.
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d nested groups: %d bytes allocated for a %d-byte input", n, alloc, len(doc))
	if alloc > 4*uint64(len(doc)) {
		t.Errorf("%d nested groups allocated %d bytes for a %d-byte input", n, alloc, len(doc))
	}
	// Past the bound the state of the group at the bound holds, and the skip still counts every group.
	deep := "{\\rtf1\\ansi " + strings.Repeat("{", maxGroupStates+10) + "{\\info x}y" + strings.Repeat("}", maxGroupStates+10) + "z\\par}"
	if tc := text1276(t, deep); tc.Text != "yz" || tc.ExtractionWarning != "" {
		t.Errorf("past the bound: read %q with note %q", tc.Text, tc.ExtractionWarning)
	}
}

// A group past the bound saves no state, so closing it restores none: the states of the groups below
// the bound stay in step with their depth. Popping one at every '}' drains the saved states early and
// hands a shallow group the state of the group outside it.
func TestStatesBelowTheBoundSurviveDeepNesting(t *testing.T) {
	const n = maxGroupStates + 76
	// A group below the bound sets \uc2; 1,100 groups open and close inside it; its own \uN then still
	// has a two-character fallback.
	doc := "{\\rtf1\\ansi{\\uc2 " + strings.Repeat("{", n) + "x" + strings.Repeat("}", n) + " Ren\\u233\\'e9\\'e9 Dubois}\\par}"
	if tc := text1276(t, doc); tc.Text != "x Ren\u00e9 Dubois" || tc.ExtractionWarning != "" {
		t.Errorf("read %q with note %q", tc.Text, tc.ExtractionWarning)
	}
	// \uc2 and a font set past the bound end where the group at the bound ends: the body after the
	// groups is read with \uc1 again, so the space after the fallback stays (the reviewer's
	// r-g06-deep.rtf).
	doc = "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fnil\\fcharset0 Calibri;}{\\f1\\fnil\\fcharset128 MS Mincho;}}" +
		"\\pard\\f0\\fs22 Start. " + strings.Repeat("{", 1050) + "\\uc2\\f1 " + strings.Repeat("{", 50) + "x" +
		strings.Repeat("}", 1100) + " Ren\\u233\\'e9 Dubois\\'92s file\\par}"
	if tc := text1276(t, doc); tc.Text != "Start. x Ren\u00e9 Dubois\u2019s file" || tc.ExtractionWarning != "" {
		t.Errorf("read %q with note %q", tc.Text, tc.ExtractionWarning)
	}
}

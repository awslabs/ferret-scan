// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ledongthuc/pdf"
)

// The tests of page_walk.go (#1113, part A1). The fixtures are content streams written by hand, as in
// reading_order_test.go, so the operator under test is the only thing that differs between two cases.

// toUnicodeCMap maps the two-byte codes 0x0020 to 0x007E onto the same ASCII characters: the shape of a
// Type0 font with Identity-H, as LibreOffice, Chrome and LuaTeX write it.
const toUnicodeCMap = "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
	"/CMapName /Adobe-Identity-UCS def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n" +
	"1 beginbfrange\n<0020> <007E> <0020>\nendbfrange\nendcmap\n" +
	"CMapName currentdict /CMap defineresource pop\nend\nend\n"

// buildTwoFontPDF is buildSinglePagePDF with a second font, /F2: a Type0 font whose text is two-byte
// codes decoded through toUnicodeCMap.
func buildTwoFontPDF(content string) []byte {
	var buf bytes.Buffer
	offsets := make([]int, 0, 8)
	obj := func(body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	buf.WriteString("%PDF-1.4\n")
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	obj("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] " +
		"/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 4 0 R >>")
	obj(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(content), content))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	obj("<< /Type /Font /Subtype /Type0 /BaseFont /Sans /Encoding /Identity-H /ToUnicode 7 0 R >>")
	obj(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(toUnicodeCMap), toUnicodeCMap))
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return buf.Bytes()
}

// hex2 writes s as a hex string of two-byte codes, as text in /F2 is written.
func hex2(s string) string {
	var b strings.Builder
	b.WriteByte('<')
	for _, r := range s {
		fmt.Fprintf(&b, "%04X", r)
	}
	b.WriteByte('>')
	return b.String()
}

// firstPage parses data and returns its first page.
func firstPage(t *testing.T, data []byte) pdf.Page {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("parsing fixture: %v", err)
	}
	return r.Page(1)
}

// walkCase is a content stream inside one text object and the text the walk must write for it.
type walkCase struct {
	name, ops, want string
}

// separatorCases are the rules of A1, each with the case that must stay as GetPlainText had it next
// to it. Every want starts with the newline GetPlainText writes for BT.
var separatorCases = []walkCase{
	// TJ: a number of -150 or less is a word gap, anything else is kerning.
	{"TeX word gap", "[(Employee) -333 (record)] TJ", "\nEmployee record"},
	{"gap of exactly -150", "[(a) -150 (b)] TJ", "\na b"},
	{"kerning of -149", "[(a) -149 (b)] TJ", "\nab"},
	{"kerning between -100 and +100", "[(W) -100 (A) 100 (V) -50 (E) 50 (S)] TJ", "\nWAVES"},
	{"a move to the left", "[(a) 500 (b)] TJ", "\nab"},
	{"a gap given as a real", "[(a) -333.5 (b)] TJ", "\na b"},
	{"a kerned number stays whole", "[(40) -60 (00) 80 (12)] TJ", "\n400012"},
	{"digits with no gap stay whole", "(1234567890123456) Tj", "\n1234567890123456"},
	{"an empty string keeps the gap", "[(a) -333 () (b)] TJ", "\na b"},

	// Line moves: Td and TD with a vertical component, T*, ', ".
	{"Td down", "(a) Tj 0 -16 Td (b) Tj", "\na\nb"},
	{"Td up to the next column", "(a) Tj 250 700 Td (b) Tj", "\na\nb"},
	{"Td along the baseline writes nothing", "(a) Tj 50 0 Td (b) Tj", "\nab"},
	{"TD down", "(a) Tj 0 -14 TD (b) Tj", "\na\nb"},
	{"T*", "14 TL (a) Tj T* (b) Tj", "\na\nb"},
	{"quote", "14 TL (a) Tj (b) '", "\na\nb"},
	{"double quote", "14 TL (a) Tj 0 0 (b) \"", "\na\nb"},

	// Tm: a new line when the origin leaves the baseline or the direction changes, in any orientation.
	{"Tm on a new line", "1 0 0 1 72 700 Tm (a) Tj 1 0 0 1 72 684 Tm (b) Tj", "\na\nb"},
	{"Tm on the same line writes nothing", "1 0 0 1 72 700 Tm (a) Tj 1 0 0 1 150 700 Tm (b) Tj", "\nab"},
	{"Tm on the same line at another size", "12 0 0 12 72 700 Tm (a) Tj 9 0 0 9 150 700 Tm (b) Tj", "\nab"},
	{"flipped Tm on the same line", "1 0 0 -1 72 92 Tm (a) Tj 1 0 0 -1 150 92 Tm (b) Tj", "\nab"},
	{"flipped Tm on the next line", "1 0 0 -1 72 92 Tm (a) Tj 1 0 0 -1 72 108 Tm (b) Tj", "\na\nb"},
	{"rotated Tm along the baseline", "0 1 -1 0 300 100 Tm (a) Tj 0 1 -1 0 300 200 Tm (b) Tj", "\nab"},
	{"rotated Tm on the next line", "0 1 -1 0 300 100 Tm (a) Tj 0 1 -1 0 316 100 Tm (b) Tj", "\na\nb"},
	{"rotated Td down", "0 1 -1 0 300 100 Tm (a) Tj 0 -16 Td (b) Tj", "\na\nb"},
	{"rotated Td along the baseline", "0 1 -1 0 300 100 Tm (a) Tj 50 0 Td (b) Tj", "\nab"},
	{"Tm turning the text", "1 0 0 1 72 700 Tm (a) Tj 0 1 -1 0 72 700 Tm (b) Tj", "\na\nb"},
	{"Tm after Td compares with the moved line", "1 0 0 1 72 700 Tm (a) Tj 0 -16 Td (b) Tj 1 0 0 1 150 684 Tm (c) Tj", "\na\nbc"},
	{"Tm after T* compares with the moved line", "16 TL 1 0 0 1 72 700 Tm (a) Tj T* (b) Tj 1 0 0 1 150 684 Tm (c) Tj", "\na\nbc"},
	{"TD sets the leading T* moves by", "(a) Tj 0 -14 TD (b) Tj T* (c) Tj 1 0 0 1 150 -28 Tm (d) Tj", "\na\nb\ncd"},
	{"BT starts from the identity line", "1 0 0 1 72 700 Tm (a) Tj ET BT (b) Tj 1 0 0 1 150 0 Tm (c) Tj", "\na\nbc"},
	// 0.1 + 0.2 is 0.30000000000000004 in floating point, so the Tm below sits 5.6e-17 off the line
	// the Td reached. That is the rounding of the line-matrix arithmetic, not a line move.
	{"Tm on the line a Td reached, after rounding", "1 0 0 1 0 0.1 Tm (a) Tj 0 0.2 Td (b) Tj 1 0 0 1 50 0.3 Tm (c) Tj", "\na\nbc"},
	// Acrobat Distiller writes one origin to two decimals and the next with more. Both runs are one
	// word on one line, 0.0003 units apart; a newline would split the word.
	{"a Tm rounded off the line stays on it", "9.96 0 0 9.96 78.21504 356.13276 Tm (Hum) Tj 8.04 0 0 8.04 85.41 356.13 Tm (an) Tj", "\nHuman"},
	{"a Td of 0.05 stays on the line", "(INFORMA) Tj 46.1 0.05 Td (TION) Tj", "\nINFORMATION"},
	{"a Td of 0.051 leaves it", "(a) Tj 0 0.051 Td (b) Tj", "\na\nb"},
	{"a Tm 0.051 off the line leaves it", "1 0 0 1 72 700 Tm (a) Tj 1 0 0 1 80 700.051 Tm (b) Tj", "\na\nb"},
	{"a superscript is set on its own line", "(word) Tj 0 3.5 Td (1) Tj 0 -3.5 Td (next) Tj", "\nword\n1\nnext"},

	// White space the page holds is never doubled or changed.
	{"a space before a gap", "[(a ) -333 (b)] TJ", "\na b"},
	{"a space after a gap", "[(a) -333 ( b)] TJ", "\na b"},
	{"a space before a line move", "(a ) Tj 0 -16 Td (b) Tj", "\na b"},
	{"a space after a line move", "(a) Tj 0 -16 Td ( b) Tj", "\na b"},
	{"a gap, then a line move", "[(a) -333] TJ 0 -16 Td (b) Tj", "\na\nb"},
	{"a line move, then a gap", "(a) Tj 0 -16 Td [-333 (b)] TJ", "\na\nb"},
	{"nothing before the first text", "[-500 (a)] TJ", "\na"},
	{"a line move before the first text", "0 -16 Td (a) Tj", "\na"},
	{"nothing after the last text", "[(a) -500] TJ 0 -16 Td", "\na"},
}

func TestWalkWritesTheSeparatorsTheStreamStates(t *testing.T) {
	for _, c := range separatorCases {
		t.Run(c.name, func(t *testing.T) {
			p := firstPage(t, buildSinglePagePDF("BT /F1 11 Tf "+c.ops+" ET\n"))
			got, err := walkPageText(p, true)
			if err != nil {
				t.Fatalf("walk failed: %v", err)
			}
			if got != c.want {
				t.Errorf("stream %q\n  got  %q\n  want %q", c.ops, got, c.want)
			}
		})
	}
}

// fontCases exercise the two-byte /F2 font, a font switch, and bytes no font decodes.
var fontCases = []walkCase{
	{"two-byte font with a gap", "/F2 11 Tf [" + hex2("Employee") + " -333 " + hex2("record") + "] TJ", "\nEmployee record"},
	// GetPlainText writes T*'s "\n" through the current font, and a two-byte CMap decodes the single
	// byte as U+FFFD. The walk keeps that rune and adds the newline after it.
	{"T* in a two-byte font", "/F2 11 Tf 14 TL " + hex2("first") + " Tj T* " + hex2("second") + " Tj", "\nfirst\ufffd\nsecond"},
	{"font switches", "/F2 11 Tf " + hex2("one") + " Tj /F1 11 Tf (two) Tj /F2 11 Tf [" + hex2("three") +
		" -400 " + hex2("four") + "] TJ /F1 11 Tf 0 -16 Td (five) Tj", "\nonetwothree four\nfive"},
	{"a font the page does not define", "/F9 11 Tf (\xff\xfe) Tj [(a) -333 (b)] TJ", "\n\ufffd\ufffda b"},
}

func TestWalkDecodesWithTheFontAsGetPlainTextDoes(t *testing.T) {
	for _, c := range fontCases {
		t.Run(c.name, func(t *testing.T) {
			p := firstPage(t, buildTwoFontPDF("BT /F1 11 Tf "+c.ops+" ET\n"))
			got, err := walkPageText(p, true)
			if err != nil {
				t.Fatalf("walk failed: %v", err)
			}
			if got != c.want {
				t.Errorf("stream %q\n  got  %q\n  want %q", c.ops, got, c.want)
			}
		})
	}
}

// TestWalkReadsEachFontsEncodingOnce: the walk keeps one encoding per font for the page, where
// GetPlainText parses a font's ToUnicode CMap again at every Tf. Counted in allocations, not time: on
// a page switching between two fonts 200 times the walk allocated about a quarter of what
// GetPlainText did (35 against 144 per switch with this 1-range CMap), and as much or more with
// the cache removed. The bound is half, a margin of two on both sides.
func TestWalkReadsEachFontsEncodingOnce(t *testing.T) {
	var b strings.Builder
	b.WriteString("BT ")
	for i := 0; i < 200; i++ {
		b.WriteString("/F2 11 Tf " + hex2("word") + " Tj /F1 11 Tf (x) Tj ")
	}
	b.WriteString("ET\n")
	p := firstPage(t, buildTwoFontPDF(b.String()))
	if got, want := mustWalk(t, p), mustPlain(t, p); got != want {
		t.Fatalf("the walk and GetPlainText disagree on a page without separators:\n%q\n%q", got, want)
	}
	walk := testing.AllocsPerRun(2, func() { _, _ = walkPageText(p, true) })
	plain := testing.AllocsPerRun(2, func() { _, _ = p.GetPlainText(nil) })
	if walk > plain/2 {
		t.Errorf("the walk allocated %.0f times against GetPlainText's %.0f on 400 font switches; "+
			"it reads each font's encoding again at every Tf", walk, plain)
	}
}

func mustWalk(t *testing.T, p pdf.Page) string {
	t.Helper()
	s, err := walkPageText(p, true)
	if err != nil {
		t.Fatalf("walk failed: %v", err)
	}
	return s
}

func mustPlain(t *testing.T, p pdf.Page) string {
	t.Helper()
	s, err := p.GetPlainText(nil)
	if err != nil {
		t.Fatalf("GetPlainText failed: %v", err)
	}
	return s
}

// TestWalkWithoutSeparatorsIsGetPlainText is the property the walk is built on: with its two rules off
// it is the library's GetPlainText, byte for byte and failure for failure, so the rules are the only
// difference a page can see. The double-quote operator is the one exception, and has its own test.
func TestWalkWithoutSeparatorsIsGetPlainText(t *testing.T) {
	type fixture struct {
		name string
		data []byte
	}
	var fixtures []fixture
	for _, c := range separatorCases {
		if strings.Contains(c.ops, "\"") {
			continue
		}
		fixtures = append(fixtures, fixture{c.name, buildSinglePagePDF("BT /F1 11 Tf " + c.ops + " ET\n")})
	}
	for _, c := range fontCases {
		fixtures = append(fixtures, fixture{c.name, buildTwoFontPDF("BT /F1 11 Tf " + c.ops + " ET\n")})
	}
	for _, c := range failingStreams {
		fixtures = append(fixtures, fixture{c, buildSinglePagePDF("BT /F1 11 Tf (before) Tj " + c + " ET\n")})
	}
	fixtures = append(fixtures,
		fixture{"two text objects", buildSinglePagePDF("BT /F1 11 Tf (a) Tj ET\nBT /F1 11 Tf 0 -16 Td (b) Tj ET\n")},
		fixture{"no text object", buildSinglePagePDF("0 0 m 10 10 l S\n")},
		fixture{"empty stream", buildSinglePagePDF("")},
	)
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			p := firstPage(t, f.data)
			want, wantErr := p.GetPlainText(nil)
			got, gotErr := walkPageText(p, false)
			if (gotErr != nil) != (wantErr != nil) || got != want {
				t.Errorf("walk without separators: %q, error %v\nGetPlainText:              %q, error %v",
					got, gotErr, want, wantErr)
			}
		})
	}
}

// failingStreams make GetPlainText fail the whole page. The walk fails them too, so a page that was
// disclosed as unreadable before is disclosed the same way now.
var failingStreams = []string{
	"/F1 Tf",     // Tf with one operand
	"(a) (b) Tj", // Tj with two
	"TJ",         // TJ with none
	"(a) (b) '",  // ' with two
	"(a) \"",     // " with one
	"0 1" + strings.Repeat("0", 400) + ".0 Td", // a real the lexer cannot parse
}

func TestWalkFailsWhereGetPlainTextFails(t *testing.T) {
	for _, ops := range failingStreams {
		t.Run(ops[:min(len(ops), 20)], func(t *testing.T) {
			p := firstPage(t, buildSinglePagePDF("BT /F1 11 Tf (before) Tj "+ops+" ET\n"))
			if _, err := p.GetPlainText(nil); err == nil {
				t.Fatalf("GetPlainText read %q; the fixture no longer shows a library failure", ops)
			}
			if got, err := walkPageText(p, true); err == nil {
				t.Errorf("the walk read %q as %q; it must fail the page as GetPlainText does", ops, got)
			}
		})
	}
}

// TestWalkReadsTheDoubleQuoteOperator records the one place the walk does not follow GetPlainText:
// the library's " case falls through to the operand check of ', so every page using " fails. " sets
// the word and character spacing, moves to the next line and shows its string.
func TestWalkReadsTheDoubleQuoteOperator(t *testing.T) {
	p := firstPage(t, buildSinglePagePDF("BT /F1 11 Tf 14 TL (first) Tj 0 0 (second) \" ET\n"))
	if _, err := p.GetPlainText(nil); err == nil {
		t.Fatal("GetPlainText now reads the \" operator; the walk's exception can go")
	}
	got, err := walkPageText(p, true)
	if err != nil || got != "\nfirst\nsecond" {
		t.Errorf("walk: %q, error %v; want %q", got, err, "\nfirst\nsecond")
	}
}

// TestWalkSkipsMalformedLineOperators: the operators GetPlainText ignores are read only when their
// operands are well formed. Anything else changes nothing and fails nothing.
func TestWalkSkipsMalformedLineOperators(t *testing.T) {
	for _, c := range []walkCase{
		{"Td with one operand", "(a) Tj 5 Td (b) Tj", "\nab"},
		{"Td with a name", "(a) Tj /X 5 Td (b) Tj", "\nab"},
		{"Td with none", "(a) Tj Td (b) Tj", "\nab"},
		{"TD with three", "(a) Tj 1 2 3 TD (b) Tj", "\nab"},
		{"Tm with three", "(a) Tj 1 2 3 Tm (b) Tj", "\nab"},
		{"Tm with a string", "(a) Tj 1 0 0 1 72 (x) Tm (b) Tj", "\nab"},
		{"TL with a string, then T*", "(a) Tj (x) TL T* (b) Tj", "\na\nb"},
		{"a degenerate Tm", "0 0 0 0 72 700 Tm (a) Tj 0 0 0 0 150 700 Tm (b) Tj 0 0 0 0 150 684 Tm (c) Tj", "\nab\nc"},
		{"numbers whose products overflow", "1" + strings.Repeat("0", 300) + ".0 0 0 1" + strings.Repeat("0", 300) +
			".0 0 0 Tm (a) Tj 0 1" + strings.Repeat("0", 300) + ".0 Td (b) Tj 1 0 0 1 5 5 Tm (c) Tj", "\na\nb\nc"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := firstPage(t, buildSinglePagePDF("BT /F1 11 Tf "+c.ops+" ET\n"))
			got, err := walkPageText(p, true)
			if err != nil {
				t.Fatalf("walk failed on %q: %v", c.ops, err)
			}
			if got != c.want {
				t.Errorf("stream %q\n  got  %q\n  want %q", c.ops, got, c.want)
			}
		})
	}
}

// TestWalkOnLongStreams: a TJ array of 200,000 entries and arrays nested 100,000 deep are read in
// one pass, as GetPlainText reads them. No time is asserted; a walk that did not finish would fail
// the test binary's timeout.
func TestWalkOnLongStreams(t *testing.T) {
	var b strings.Builder
	b.WriteString("BT /F1 11 Tf [(a)")
	for i := 0; i < 100000; i++ {
		b.WriteString(" -333 (a)")
	}
	b.WriteString("] TJ ET\n")
	got, err := walkPageText(firstPage(t, buildSinglePagePDF(b.String())), true)
	if err != nil {
		t.Fatalf("long TJ array: %v", err)
	}
	if want := "\n" + strings.Repeat("a ", 100000) + "a"; got != want {
		t.Errorf("long TJ array: got %d bytes, want %d", len(got), len(want))
	}

	const depth = 100000
	nested := "BT /F1 11 Tf " + strings.Repeat("[", depth) + "(a)" + strings.Repeat("]", depth) + " TJ (b) Tj ET\n"
	got, err = walkPageText(firstPage(t, buildSinglePagePDF(nested)), true)
	if err != nil || got != "\nb" {
		// GetPlainText skips a nested array inside TJ, and so does the walk.
		t.Errorf("nested arrays: %q, error %v; want %q", got, err, "\nb")
	}
}

// TestColumnsKeepStreamOrder: the walk never sorts by position (#666). A page that draws its left
// column and then its right one reads that way; a row drawn left to right on one baseline stays as
// GetPlainText had it, because a move along the baseline needs glyph widths (part A2).
func TestColumnsKeepStreamOrder(t *testing.T) {
	columns := "BT /F1 11 Tf 72 700 Td (left1) Tj 0 -16 Td (left2) Tj 248 16 Td (right1) Tj 0 -16 Td (right2) Tj ET\n"
	got, err := walkPageText(firstPage(t, buildSinglePagePDF(columns)), true)
	if want := "\nleft1\nleft2\nright1\nright2"; err != nil || got != want {
		t.Errorf("columns: %q, error %v; want %q", got, err, want)
	}
	row := "BT /F1 11 Tf 72 700 Td (left) Tj 248 0 Td (right) Tj ET\n"
	got, err = walkPageText(firstPage(t, buildSinglePagePDF(row)), true)
	if want := "\nleftright"; err != nil || got != want {
		t.Errorf("one baseline: %q, error %v; want %q", got, err, want)
	}
}

// issue1113PDF builds the issue's mkpdf.py pages: five lines of words set three ways. kerned is the TeX
// idiom (TJ gaps of -333 and Td line moves), glyphs puts the spaces in the strings and moves with Td,
// and control gives every line its own text object.
func issue1113PDF(style string) []byte {
	lines := [][]string{
		{"Employee", "SSN", strings.Join([]string{"234", "56", "7801"}, "-"), "on", "file"},
		{"Card", "4000", "1234", "5678", "9017", "charged"},
		{"Phone", "+44", "20", "7946", "0958", "today"},
		{"DOB", strings.Join([]string{"03", "14", "1985"}, "/"), "in", "Ohio"},
		{"Provider", "NPI", "1" + strings.Repeat("0", 8) + "4", "billed"},
	}
	var shown []string
	for i, ws := range lines {
		switch style {
		case "kerned":
			shown = append(shown, "[("+strings.Join(ws, ") -333 (")+")] TJ")
		case "glyphs":
			shown = append(shown, "("+strings.Join(ws, " ")+") Tj")
		default:
			shown = append(shown, fmt.Sprintf("BT /F1 11 Tf 72 %d Td (%s) Tj ET", 720-16*i, strings.Join(ws, " ")))
		}
	}
	if style == "control" {
		return buildSinglePagePDF(strings.Join(shown, "\n") + "\n")
	}
	return buildSinglePagePDF("BT /F1 11 Tf 72 720 Td\n" + strings.Join(shown, "\n0 -16 Td\n") + "\nET\n")
}

// TestIssue1113PagesExtractLikeTheirControl: on main the kerned page extracted as one glued run and
// the glyphs page ran its lines together; both now extract to the control page's text.
func TestIssue1113PagesExtractLikeTheirControl(t *testing.T) {
	dir := t.TempDir()
	text := func(style string) string {
		path := filepath.Join(dir, style+".pdf")
		if err := os.WriteFile(path, issue1113PDF(style), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := ExtractText(path)
		if err != nil {
			t.Fatalf("%s: %v", style, err)
		}
		return c.Text
	}
	control := text("control")
	if strings.Count(control, "\n") != 4 || !strings.HasPrefix(control, "Employee SSN ") {
		t.Fatalf("control page extracted as %q; the fixture is wrong", control)
	}
	for _, style := range []string{"kerned", "glyphs"} {
		if got := text(style); got != control {
			t.Errorf("%s page:\n  got  %q\n  want %q (the control page)", style, got, control)
		}
	}
}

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

// testSSN is the synthetic SSN of the fixtures, joined from its groups so that no test file holds it
// whole.
var testSSN = strings.Join([]string{"234", "56", "7801"}, "-")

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

	// Line moves: a run half the font size or more across the baseline of the run before it starts a
	// new line, and T*, ' and " always do. The font size is 11 here, so half of it is 5.5.
	{"Td down", "(a) Tj 0 -16 Td (b) Tj", "\na\nb"},
	{"Td up to the next column", "(a) Tj 250 700 Td (b) Tj", "\na\nb"},
	{"Td along the baseline writes nothing", "(a) Tj 50 0 Td (b) Tj", "\nab"},
	{"TD down", "(a) Tj 0 -14 TD (b) Tj", "\na\nb"},
	{"T*", "14 TL (a) Tj T* (b) Tj", "\na\nb"},
	{"T* with a leading of 1 is a new line all the same", "1 TL (a) Tj T* (b) Tj", "\na\nb"},
	{"quote", "14 TL (a) Tj (b) '", "\na\nb"},
	{"double quote", "14 TL (a) Tj 0 0 (b) \"", "\na\nb"},

	// Tm: measured across the baseline of the run before, in any orientation; another writing
	// direction is a new line.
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
	// A Td carries the matrix's scale and rotation: B and C below are drawn on one baseline, which
	// only the scaled (or rotated) move puts them on.
	{"a Td scales with the matrix, then a Tm on the line it reached", "/F1 1 Tf 12 0 0 12 72 720 Tm (A) Tj 0 -1.2 Td (B) Tj 12 0 0 12 200 705.6 Tm (C) Tj", "\nA\nBC"},
	{"a rotated Td, then a Tm on the line it reached", "0 1 -1 0 300 100 Tm (A) Tj 0 -16 Td (B) Tj 0 1 -1 0 316 200 Tm (C) Tj", "\nA\nBC"},
	// 0.1 - 16.2 is -16.099999999999998 in floating point, so the Tm below sits 3.6e-15 off the line
	// the Td reached. That is the rounding of the line-matrix arithmetic, not a line move.
	{"Tm on the line a Td reached, after rounding", "1 0 0 1 0 0.1 Tm (a) Tj 0 -16.2 Td (b) Tj 1 0 0 1 50 -16.1 Tm (c) Tj", "\na\nbc"},
	// Acrobat Distiller writes one origin to two decimals and the next with more. Both runs are one
	// word on one line, 0.0003 units apart; a separator would split the word.
	{"a Tm rounded off the line stays on it", "9.96 0 0 9.96 78.21504 356.13276 Tm (Hum) Tj 8.04 0 0 8.04 85.41 356.13 Tm (an) Tj", "\nHuman"},
	{"a Td of 0.05 stays on the line", "(INFORMA) Tj 46.1 0.05 Td (TION) Tj", "\nINFORMATION"},
	// 500.05 - 500 is 0.05000000000001137 in floating point.
	{"a Td of 0.05 stays on the line after rounding", "1 0 0 1 72 500 Tm (a) Tj 10 0.05 Td (b) Tj", "\nab"},
	{"a Td of 0.051 leaves the baseline: a space", "(a) Tj 0 0.051 Td (b) Tj", "\na b"},
	{"a Tm 0.051 off the line leaves the baseline: a space", "1 0 0 1 72 700 Tm (a) Tj 1 0 0 1 80 700.051 Tm (b) Tj", "\na b"},

	// Less than half the font size across the baseline is the same visual line: one space.
	{"just under half the font size up: a space", "(a) Tj 0 5.49 Td (b) Tj", "\na b"},
	{"half the font size up: a newline", "(a) Tj 0 5.5 Td (b) Tj", "\na\nb"},
	{"just under half the font size down: a space", "(a) Tj 0 -5.49 Td (b) Tj", "\na b"},
	{"half the font size down: a newline", "(a) Tj 0 -5.5 Td (b) Tj", "\na\nb"},
	{"a superscript stays on its line, after a space", "(word) Tj 0 3.5 Td (1) Tj 0 -3.5 Td (next) Tj", "\nword 1 next"},
	// A label and its value drawn as two runs, the value 0.3 units higher. Written as two lines of
	// text, the value lost its label's credit (SSN 100 down to 60); see page_walk_scan_test.go.
	{"a label drawn a little above its value", "(Employee SSN:) Tj 90 0.3 Td (" + testSSN + ") Tj", "\nEmployee SSN: " + testSSN},
	{"a footnote mark raised with Td", "(Employee SSN " + testSSN + ") Tj 150 5 Td (1) Tj 8 -5 Td ( on file) Tj", "\nEmployee SSN " + testSSN + " 1 on file"},

	// Runs, not operators: the moves between two runs are added up.
	{"two small moves add up to a new line", "(a) Tj 0 3 Td 0 3 Td (b) Tj", "\na\nb"},
	{"a move away and back with no text between writes nothing", "(a) Tj 0 -16 Td 0 16 Td (b) Tj", "\nab"},
	{"an empty string is not a run", "(a) Tj 0 -16 Td () Tj 0 16 Td (b) Tj", "\nab"},
	{"a jump to a block origin and a Td back to the line writes nothing", "1 0 0 1 72 700 Tm (a) Tj 1 0 0 1 72 750 Tm 40 -50 Td (b) Tj", "\nab"},

	// A run's size is its Tf size scaled by its matrix, and the larger of the two runs is the measure.
	{"the size in the matrix: under half", "/F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj 0 0.49 Td (b) Tj", "\na b"},
	{"the size in the matrix: half", "/F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj 0 0.5 Td (b) Tj", "\na\nb"},
	{"the size in the matrix: the tolerance stays in text space units", "/F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj 0 0.04 Td (b) Tj", "\nab"},
	{"a smaller mark measures against the line's size, up and down", "/F1 12 Tf (a) Tj /F1 7 Tf 0 5.9 Td (1) Tj /F1 12 Tf 0 -5.9 Td (b) Tj", "\na 1 b"},
	{"a smaller mark, each size set after the move", "/F1 12 Tf (a) Tj 0 5.9 Td /F1 7 Tf (1) Tj 0 -5.9 Td /F1 12 Tf (b) Tj", "\na 1 b"},
	{"a smaller mark set in the matrix", "/F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj 7 0 0 7 90 725.9 Tm (1) Tj 12 0 0 12 100 720 Tm (b) Tj", "\na 1 b"},
	{"a smaller run half the larger size away: a newline", "/F1 12 Tf (a) Tj /F1 6 Tf 0 -6 Td (b) Tj", "\na\nb"},
	{"a larger run after a smaller one measures against the larger", "/F1 6 Tf (a) Tj /F1 12 Tf 0 -5.9 Td (b) Tj", "\na b"},
	{"a size of 0: a newline", "/F1 0 Tf (a) Tj 0 0.3 Td (b) Tj", "\na\nb"},
	{"a negative size measures as its absolute value", "/F1 -12 Tf (a) Tj 0 0.3 Td (b) Tj", "\na b"},
	{"a negative size before a smaller one measures as its absolute value", "/F1 -12 Tf (a) Tj /F1 6 Tf 0 5.9 Td (b) Tj", "\na b"},
	{"a negative size after a smaller one measures as its absolute value", "/F1 6 Tf (a) Tj /F1 -12 Tf 0 -5.9 Td (b) Tj", "\na b"},

	// The text rise moves a run across its baseline as a Td would.
	{"a footnote mark raised with Ts", "(Employee SSN " + testSSN + ") Tj 5 Ts (1) Tj 0 Ts ( on file) Tj", "\nEmployee SSN " + testSSN + " 1 on file"},
	{"a rise of 0.05 writes nothing", "(a) Tj 0.05 Ts (b) Tj", "\nab"},
	{"a rise of half the font size: a newline", "(a) Tj 5.5 Ts (b) Tj", "\na\nb"},
	{"a rise that a move cancels writes nothing", "(a) Tj 0 3 Td -3 Ts (b) Tj", "\nab"},
	{"a rise scales with the matrix: under half", "/F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj 0.49 Ts (b) Tj", "\na b"},
	{"a rise scales with the matrix: half", "/F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj 0.5 Ts (b) Tj", "\na\nb"},
	{"a rise is kept into the next text object", "5 Ts (a) Tj ET BT (b) Tj 0 Ts (c) Tj", "\na\nb c"},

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
	// T* asks for a newline whatever its leading, and a word gap after it does not turn that into a
	// space. Only here can the two meet: in a one-byte font T*'s own "\n" is white space, and no
	// separator is written next to it.
	{"a gap after T* keeps its newline", "/F2 11 Tf 1 TL " + hex2("first") + " Tj T* [-333 " + hex2("second") + "] TJ", "\nfirst\ufffd\nsecond"},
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

// TestWalkReadsEachFontsEncodingOnce: the walk keeps one encoding per font for the page. Counted in
// allocations: a page that switches 200 times to a font with a ToUnicode CMap allocates about what a
// page that switches 200 times to a font without one does, plus one read of the CMap; reading the
// CMap again at every Tf costs about a hundred allocations a switch with this 1-range CMap. The
// library's GetPlainText read it again at every Tf before 5d80f2d4 and keeps it since, so the walk
// is measured against itself.
func TestWalkReadsEachFontsEncodingOnce(t *testing.T) {
	page := func(font string) pdf.Page {
		var b strings.Builder
		b.WriteString("BT ")
		for i := 0; i < 200; i++ {
			b.WriteString("/" + font + " 11 Tf " + hex2("word") + " Tj /F1 11 Tf (x) Tj ")
		}
		b.WriteString("ET\n")
		return firstPage(t, buildTwoFontPDF(b.String()))
	}
	withCMap, without := page("F2"), page("F1")
	if got, want := mustWalk(t, withCMap), mustPlain(t, withCMap); got != want {
		t.Fatalf("the walk and GetPlainText disagree on a page without separators:\n%q\n%q", got, want)
	}
	a := testing.AllocsPerRun(2, func() { _, _ = walkPageText(withCMap, true) })
	b := testing.AllocsPerRun(2, func() { _, _ = walkPageText(without, true) })
	if perSwitch := (a - b) / 200; perSwitch > 50 {
		t.Errorf("the walk allocated %.0f times on 200 switches to the CMap font and %.0f on 200 to a font "+
			"without one, %.0f more a switch; it reads the CMap again at every Tf", a, b, perSwitch)
	}
	t.Logf("allocations: %.0f with the CMap font, %.0f without", a, b)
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
		{"Ts with a name", "(a) Tj /X Ts (b) Tj", "\nab"},
		{"Ts with two", "(a) Tj 5 5 Ts (b) Tj", "\nab"},
		{"Ts with none", "(a) Tj Ts (b) Tj", "\nab"},
		{"Tf with a name for its size", "(a) Tj /F1 /X Tf 0 0.3 Td (b) Tj", "\na b"},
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

// TestWalkOnLongStreams: a TJ array of 200,000 entries is read in one pass, as GetPlainText reads it,
// and so are arrays nested maxNesting deep and deeper. No time is asserted; a walk that did not
// finish would fail the test binary's timeout.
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

	nested := func(depth int) string {
		return "BT /F1 11 Tf " + strings.Repeat("[", depth) + "(a)" + strings.Repeat("]", depth) + " TJ (b) Tj ET\n"
	}
	got, err = walkPageText(firstPage(t, buildSinglePagePDF(nested(maxNesting))), true)
	if err != nil || got != "\nb" {
		// GetPlainText skips a nested array inside TJ, and so does the walk.
		t.Errorf("nested arrays: %q, error %v; want %q", got, err, "\nb")
	}
	// Nested deeper, the rest of the array is skipped and the page is read on (content_read.go).
	got, err = walkPageText(firstPage(t, buildSinglePagePDF(nested(100*maxNesting))), true)
	if err != nil || got != "\nb" {
		t.Errorf("arrays nested %d deep: %q, error %v; want %q", 100*maxNesting, got, err, "\nb")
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

// wordLines are the words of wordsPlacedOneByOne's two lines: a name and a test card number, a phone
// number and an SSN, all synthetic.
var wordLines = [][]string{
	append([]string{"Cardholder", "Jordan", "Rivera", "card"}, strings.Fields("4012 8888 8888 1881")...),
	{"Phone", "206", "555", "0142", "SSN", testSSN},
}

// wordsPlacedOneByOne draws wordLines with a Tm for every word, as a text layer over a scan can be
// written, 20 units from one line to the next. The baseline of word i is its line's plus
// jitter[i % len(jitter)]. Each string is the word alone, or with a space after it if spaced.
func wordsPlacedOneByOne(jitter []float64, spaced bool) string {
	var b strings.Builder
	b.WriteString("BT /F1 12 Tf ")
	for line, words := range wordLines {
		x := 72.0
		for i, word := range words {
			shown := word
			if spaced {
				shown += " "
			}
			fmt.Fprintf(&b, "1 0 0 1 %.2f %.2f Tm (%s) Tj ", x, 720-20*float64(line)+jitter[i%len(jitter)], shown)
			x += float64(len(word)+1) * 0.56 * 12
		}
	}
	b.WriteString("ET\n")
	return b.String()
}

// TestWordsPlacedOneByOne: words whose baselines differ by up to 0.75 units (0.06 em) are one line of
// words; on exactly one baseline they stay glued, as telling a word gap there needs glyph widths
// (part A2 of #1113).
func TestWordsPlacedOneByOne(t *testing.T) {
	text := func(sep string) string {
		var lines []string
		for _, words := range wordLines {
			lines = append(lines, strings.Join(words, sep))
		}
		return "\n" + strings.Join(lines, "\n")
	}
	jitter := []float64{0, 0.31, -0.22, 0.4, -0.35, 0.18}
	got, err := walkPageText(firstPage(t, buildSinglePagePDF(wordsPlacedOneByOne(jitter, false))), true)
	if want := text(" "); err != nil || got != want {
		t.Errorf("baselines a little apart:\n  got  %q\n  want %q", got, want)
	}
	got, err = walkPageText(firstPage(t, buildSinglePagePDF(wordsPlacedOneByOne([]float64{0}, false))), true)
	if want := text(""); err != nil || got != want {
		t.Errorf("one baseline per line:\n  got  %q\n  want %q", got, want)
	}
}

// issue1113PDF builds the issue's mkpdf.py pages: five lines of words set three ways. kerned is the TeX
// idiom (TJ gaps of -333 and Td line moves), glyphs puts the spaces in the strings and moves with Td,
// and control gives every line its own text object.
func issue1113PDF(style string) []byte {
	lines := [][]string{
		{"Employee", "SSN", testSSN, "on", "file"},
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

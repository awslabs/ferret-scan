// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"unicode"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"
)

// A page's text, read by walking its content stream (#1113, part A1).
//
// # What was wrong
//
// The library's Page.GetPlainText writes the strings a page shows and nothing else. A content stream
// states word gaps and line breaks with operators, and it dropped all of them: a number inside a TJ
// array (TeX and many typesetters set every word gap that way), and the line moves Td, TD, T*, ' and
// ", and Tm. Measured on main f8edf75b with the issue's mkpdf.py, a page of five lines holding an
// SSN, a card number, a phone number, a date of birth and an NPI, set the TeX way, extracted as one
// run with no space in it and reported 0 findings, where the same page with the spaces in its
// strings reported 6. The issue measured 92.5% of word pairs glued on the GNU Bash reference manual
// (dvipdfm). Two of the three TeX documents of the public corpus came out with under 1% white space.
//
// # What the walk does
//
// It is GetPlainText's own operator switch, kept operator for operator so its output is the
// library's wherever the page states no separator, plus two rules:
//
//   - a TJ number of -150 or less (a move of at least 0.15 em to the right; TeX's word gap is about
//     -333, kerning stays within +-150) writes one space;
//   - a move to a new line writes one newline: Td or TD with a vertical part, T*, ', ", and a Tm
//     whose origin is off the current baseline (for upright text, a new f) or whose writing
//     direction differs. "Off" means more than baselineTolerance, which absorbs rounding.
//
// A separator is written only between two runes neither of which is white space, that is only where
// GetPlainText's text has no white space at all. So white space the page holds is never doubled or
// changed, and a page whose strings carry their own spaces comes out byte for byte as before. A
// move along the baseline (a Td or a Tm that stays on the line) writes nothing: telling a word gap
// from kerning there needs the font's glyph widths, which is the issue's part A2.
//
// Text is written in content-stream order and never sorted by position. Sorting by Y inverted
// reading order on 15 of 40 real PDFs (#666), which is why extractPageText stopped doing it.
//
// # What it keeps from the library on purpose
//
// The failures. GetPlainText panics on Tf, Tj or ' with the wrong number of operands and on a TJ
// with none, and the page then counts as one that could not be read; the walk does the same, so a
// page that failed before fails now and is disclosed as before. One exception: " (set spacing, move
// to the next line and show text) always failed in the library, whose " case falls through to the
// operand check of ', which wants one operand where " has three. The walk reads it, since the line
// break it states is one of the two rules above.
//
// Operators the library ignores and the walk now reads (Td, TD, TL, Tm, and the line move of T*)
// are only read when their operands are numbers, as many as the operator takes. Anything else is
// skipped and changes nothing, so no stream can make the walk fail where the library did not.
//
// # Cost
//
// The same pass over the same tokens as GetPlainText, plus a constant amount of work per operator:
// a look at the rune before a pending separator and, for the line operators, a few multiplications.
// The walk keeps no state that grows with the stream beyond the text it writes, which is what
// GetPlainText keeps too. It decodes with one encoding per font for the page, where GetPlainText
// parses a font's ToUnicode CMap again at every Tf; on a page that switches fonts often that makes
// the walk cheaper than the library (a pdfcpu font sample page: 0.33 s against 15 s).

// gapThreshold is the TJ adjustment, in thousandths of a text space unit, at or below which a gap
// is a word gap. -150 is 0.15 em: TeX's interword gap is about -333 and kerning pairs stay within
// +-150 (the issue's measurement on the GNU Bash manual).
const gapThreshold = -150

// baselineTolerance is how far, in text space units, a Td or Tm may move across the baseline and
// still stay on the line. It absorbs rounding, not layout. Measured on the first 50 pages of 568
// real PDFs (the public corpus, pdfcpu's test files and four manuals): of 57,034 Td moves with a
// vertical part, 515 were 0.05 or less, and of 37,827 Tm operators that moved the origin, 365 were.
// The ones read are a producer writing one origin to two decimals and the next with more (Acrobat
// Distiller among them), and a newline there split words ("INFORMA" from "TION", "Hum" from "an").
// 98.8% of the Td moves and 94% of the Tm moves were over 0.5 units, and the ones read between 0.1
// and 0.5 were sub- and superscripts. With the font size in the matrix, as Distiller writes it, 0.05
// units is 0.05 em; with an unscaled matrix it is 0.05 pt.
const baselineTolerance = 0.05

// rawEncoding is the library's nopEncoder, which is not exported: the bytes as they are. It is what
// GetPlainText decodes with before any Tf, and for a font the page does not define.
type rawEncoding struct{}

func (rawEncoding) Decode(raw string) string { return raw }

// textMatrix is a PDF matrix [a b c d e f]: a point (x, y) of text space is at
// (a*x + c*y + e, b*x + d*y + f) in user space (ISO 32000-1 8.3.4).
type textMatrix struct{ a, b, c, d, e, f float64 }

var identityMatrix = textMatrix{a: 1, d: 1}

// moved is the line matrix after a Td of (tx, ty): the translation [1 0 0 1 tx ty] times m
// (ISO 32000-1 9.4.2).
func (m textMatrix) moved(tx, ty float64) textMatrix {
	m.e, m.f = tx*m.a+ty*m.c+m.e, tx*m.b+ty*m.d+m.f
	return m
}

// startsNewLine reports whether a Tm setting n, made while m is the line matrix, starts a new line:
// n's origin is off m's baseline, or n writes in another direction.
//
// The origin's offset is solved in m's own text space, so the test holds for rotated and flipped
// text alike. For upright text (b = c = 0) it reduces to the issue's rule, a new f.
func (m textMatrix) startsNewLine(n textMatrix) bool {
	det := m.a*m.d - m.b*m.c
	if det == 0 || math.IsNaN(det) || math.IsInf(det, 0) {
		// A degenerate line matrix shows nothing readable; fall back to the issue's rule.
		return n.f != m.f
	}
	dx, dy := n.e-m.e, n.f-m.f
	if ty := (m.a*dy - m.b*dx) / det; math.Abs(ty) > baselineTolerance {
		return true
	}
	return n.a*m.b-n.b*m.a != 0
}

// pageWalker holds the state of one walk: the text written so far, the current font's encoding,
// and the text state the line operators need.
type pageWalker struct {
	buf        bytes.Buffer
	enc        pdf.TextEncoding
	separators bool

	// pending is the separator an operator asked for since the last rune was written: 0, ' ' or
	// '\n'. It is written, or dropped, when the next text arrives, because only then is it known
	// whether GetPlainText's own text has white space at that point.
	pending rune

	line    textMatrix // the text line matrix, Tlm
	leading float64    // TL, which T*, ' and " move by
}

// show writes s decoded with the current font, rune by rune as GetPlainText does: ranging over the
// decoded string turns each invalid UTF-8 byte into U+FFFD, and WriteString would not. A pending
// separator goes in first, unless the text on either side of it is already white space.
func (w *pageWalker) show(s string) {
	decoded := w.enc.Decode(s)
	if decoded == "" {
		return
	}
	if w.pending != 0 {
		first, _ := utf8.DecodeRuneInString(decoded)
		last, _ := utf8.DecodeLastRune(w.buf.Bytes())
		if w.buf.Len() > 0 && !unicode.IsSpace(first) && !unicode.IsSpace(last) {
			w.buf.WriteRune(w.pending)
		}
		w.pending = 0
	}
	for _, ch := range decoded {
		w.buf.WriteRune(ch)
	}
}

// separate asks for r before the next text. A newline outranks a space, so a word gap followed by a
// line move between the same two words writes one newline.
func (w *pageWalker) separate(r rune) {
	if w.separators && w.pending != '\n' {
		w.pending = r
	}
}

// newLine moves the line matrix to the next line by the leading, as T* does, and writes a newline.
func (w *pageWalker) newLine() {
	w.line = w.line.moved(0, -w.leading)
	w.separate('\n')
}

// numbers returns args as numbers, or false if any is not a number. Each is finite: the library's
// lexer fails the page on a real or integer it cannot parse, overflow included, before any operator
// sees it. Products of large operands can still overflow, and startsNewLine allows for that.
func numbers(args []pdf.Value) ([]float64, bool) {
	out := make([]float64, len(args))
	for i, a := range args {
		if k := a.Kind(); k != pdf.Integer && k != pdf.Real {
			return nil, false
		}
		out[i] = a.Float64()
	}
	return out, true
}

// walkPageText returns the text of p. With separators false it is the library's GetPlainText(nil),
// byte for byte, except that a page using " is read instead of failing; the tests compare the two.
func walkPageText(p pdf.Page, separators bool) (result string, err error) {
	defer func() {
		if r := recover(); r != nil {
			result = ""
			err = errors.New(fmt.Sprint(r))
		}
	}()

	if p.V.IsNull() || p.V.Key("Contents").Kind() == pdf.Null {
		return "", nil
	}
	strm := p.V.Key("Contents")

	fonts := make(map[string]*pdf.Font)
	for _, name := range p.Fonts() {
		f := p.Font(name)
		fonts[name] = &f
	}
	// One encoding per font name for the page. The library's Font.Encoder means to cache, but its
	// receiver is a copy, so GetPlainText parses a font's ToUnicode CMap again at every Tf. The
	// encoding is a pure function of the font dictionary, so the text is the same either way.
	encodings := make(map[string]pdf.TextEncoding)

	w := &pageWalker{enc: rawEncoding{}, separators: separators, line: identityMatrix}
	pdf.Interpret(strm, func(stk *pdf.Stack, op string) {
		n := stk.Len()
		args := make([]pdf.Value, n)
		for i := n - 1; i >= 0; i-- {
			args[i] = stk.Pop()
		}

		switch op {
		case "BT": // begin a text object: GetPlainText starts it on a new line
			w.buf.WriteString("\n")
			w.line = identityMatrix
		case "T*": // move to the start of the next line
			w.show("\n") // what GetPlainText writes, through the current font's encoding
			w.newLine()
		case "Tf": // set font and size
			if len(args) != 2 {
				panic("bad TL")
			}
			name := args[0].Name()
			if enc, ok := encodings[name]; ok {
				w.enc = enc
			} else {
				if font, ok := fonts[name]; ok {
					w.enc = font.Encoder()
				} else {
					w.enc = rawEncoding{}
				}
				encodings[name] = w.enc
			}
		case "\"": // set word and character spacing, move to the next line, show text
			if len(args) != 3 {
				panic("bad \" operator")
			}
			w.newLine()
			w.show(args[2].RawString())
		case "'": // move to the next line, show text
			if len(args) != 1 {
				panic("bad ' operator")
			}
			w.newLine()
			w.show(args[0].RawString())
		case "Tj": // show text
			if len(args) != 1 {
				panic("bad Tj operator")
			}
			w.show(args[0].RawString())
		case "TJ": // show text, with a position adjustment between strings
			v := args[0] // with no operand this fails the page, as in GetPlainText
			for i := 0; i < v.Len(); i++ {
				x := v.Index(i)
				switch x.Kind() {
				case pdf.String:
					w.show(x.RawString())
				case pdf.Integer, pdf.Real:
					if x.Float64() <= gapThreshold {
						w.separate(' ')
					}
				}
			}
		case "Td", "TD": // move to the start of the next line, by (tx, ty)
			xy, ok := numbers(args)
			if !ok || len(xy) != 2 {
				return
			}
			w.line = w.line.moved(xy[0], xy[1])
			if op == "TD" {
				w.leading = -xy[1]
			}
			if math.Abs(xy[1]) > baselineTolerance {
				w.separate('\n')
			}
		case "TL": // set the leading
			if l, ok := numbers(args); ok && len(l) == 1 {
				w.leading = l[0]
			}
		case "Tm": // set the text matrix and the text line matrix
			m, ok := numbers(args)
			if !ok || len(m) != 6 {
				return
			}
			next := textMatrix{m[0], m[1], m[2], m[3], m[4], m[5]}
			if w.line.startsNewLine(next) {
				w.separate('\n')
			}
			w.line = next
		}
	})
	return w.buf.String(), nil
}

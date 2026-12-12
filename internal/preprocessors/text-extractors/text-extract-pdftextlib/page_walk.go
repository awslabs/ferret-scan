// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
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
//   - each run of text is compared with the run drawn before it in the same text object: how far
//     its baseline is from the earlier one's, the text rise (Ts) included, and whether it writes in
//     the same direction. Up to baselineTolerance apart they share a baseline and nothing is
//     written. Less than half the font size apart, the run is on the same visual line, a little
//     above or below (a superscript or a footnote mark, a label drawn as a run of its own, a text
//     layer that places every word), and one space is written. Half the font size or more, or
//     another direction, is a new line and writes one newline. T*, ' and " always write one.
//
// A separator is written only between two runes neither of which is white space, that is only where
// GetPlainText's text has no white space at all. So white space the page holds is never doubled or
// changed, and a page whose strings carry their own spaces comes out byte for byte as before. A
// move along the baseline writes nothing: telling a word gap from kerning there needs the font's
// glyph widths, which is the issue's part A2.
//
// Text is written in content-stream order and never sorted by position. Sorting by Y inverted
// reading order on 15 of 40 real PDFs (#666), which is why extractPageText stopped doing it.
//
// # Half the font size, of the larger run
//
// pdftotext puts two words on one line when their baselines are less than half the font size apart
// (poppler, TextOutputDev.cc: maxIntraLineDelta = 0.5, "distance between subscript or superscript
// and the primary baseline, as a fraction of the font size"), in its content-stream mode as in its
// layout mode. The walk uses the same limit. Measured on the first 50 pages of the 560 readable
// public PDFs, the separators these moves ask for thin out between 0.5 and 0.6 em: 44 there, against
// 560 between 0.35 and 0.5 (footnote marks, superscripts, subscripts) and 348 between 0.6 and 0.9,
// where slide text set with a leading of 0.82 to 0.9 em sits, real lines that a limit of 0.9 joined.
//
// A run's size is its Tf size scaled by its text matrix, as pdftotext takes it, so a size set in Tf
// and a size set in the matrix measure alike. pdftotext measures the move against the earlier word;
// the walk measures it against the larger of the two runs, so a footnote mark set smaller than its
// line measures the same going up to it and coming back. Against the earlier run alone, the text
// after an 8-point mark on a 12-point line went to a line of its own: 45 times in one TeX paper of
// the corpus, after its footnote marks and the sub- and superscripts of its formulas.
//
// # Runs, not operators
//
// The walk compares where the runs are, not each move on its own. A producer can jump to the origin
// of a block with Tm and come back to the line it was on with Td: each move leaves the line, the two
// together do not. Read one move at a time, that wrote 33 newlines in a book chapter among pdfcpu's
// test files, 26 of them between two letters.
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
// Operators the library ignores and the walk now reads (Td, TD, TL, Tm, Ts, and the line move of T*)
// are only read when their operands are numbers, as many as the operator takes. Anything else is
// skipped and changes nothing, so no stream can make the walk fail where the library did not.
//
// # Cost
//
// The same pass over the same tokens as GetPlainText, plus a constant amount of work per operator
// and per run: a look at the rune before a separator and a few multiplications. The walk keeps no
// state that grows with the stream beyond the text it writes, which is what GetPlainText keeps too.
// It decodes with one encoding per font for the page, where GetPlainText parses a font's ToUnicode
// CMap again at every Tf; on a page that switches fonts often that makes the walk cheaper than the
// library (a pdfcpu font sample page: 0.33 s against 15 s).

// gapThreshold is the TJ adjustment, in thousandths of a text space unit, at or below which a gap
// is a word gap. -150 is 0.15 em: TeX's interword gap is about -333 and kerning pairs stay within
// +-150 (the issue's measurement on the GNU Bash manual).
const gapThreshold = -150

// baselineTolerance is how far, in text space units of the earlier run, two runs may be apart across
// the baseline and still share it. It absorbs rounding, not layout. Measured on the first 50 pages of
// 568 real PDFs (the public corpus, pdfcpu's test files and four manuals): of 57,034 Td moves with a
// vertical part, 515 were 0.05 or less, and of 37,827 Tm operators that moved the origin, 365 were.
// The ones read are a producer writing one origin to two decimals and the next with more (Acrobat
// Distiller among them), and a separator there split words ("INFORMA" from "TION", "Hum" from "an").
//
// It is in text space units, not in em: with the font size in the matrix, as Distiller writes it,
// 0.05 units is 0.05 em; with the size in Tf and an unscaled matrix it is 0.05 pt.
const baselineTolerance = 0.05

// roundingSlack keeps a move of exactly baselineTolerance within it. The distance is a difference
// of two positions on the page, so a Td of 0.05 can come out a few units in the last place over.
const roundingSlack = 1e-9

// sameLineLimit is the distance across the baseline, as a fraction of the larger font size of the two
// runs, from which a run starts a new line.
const sameLineLimit = 0.5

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

// place is where a run of text is drawn: the text line matrix, the text rise and the font size in
// force when it is shown.
type place struct {
	line textMatrix
	rise float64
	size float64
}

// origin is where the run's baseline starts in user space. The rise moves it along the text space's
// y axis (ISO 32000-1 9.3.7).
func (p place) origin() (x, y float64) {
	return p.line.e + p.rise*p.line.c, p.line.f + p.rise*p.line.d
}

// across is the part of the user-space vector (x, y) that crosses p's baseline, in p's text space
// units: the vector's y in p's own text space. False when p's matrix is degenerate or the result is
// not a finite number.
func (p place) across(x, y float64) (float64, bool) {
	m := p.line
	det := m.a*m.d - m.b*m.c
	v := (m.a*y - m.b*x) / det
	if det == 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// lineBreak is the separator the place of a run asks for, against the place of the run before it:
// 0 on the same baseline, a space on the same visual line, a newline on another line or in another
// direction.
func lineBreak(prev, cur place) rune {
	if cur.line.a*prev.line.b-cur.line.b*prev.line.a != 0 {
		return '\n' // another writing direction
	}
	px, py := prev.origin()
	cx, cy := cur.origin()
	dist, ok := prev.across(cx-px, cy-py)
	if !ok {
		// A degenerate matrix shows nothing readable; a new baseline height is a new line.
		if cy != py {
			return '\n'
		}
		return 0
	}
	dist = math.Abs(dist)
	if dist <= baselineTolerance+roundingSlack {
		return 0
	}
	// Each run's font size, in prev's text space: prev's is its Tf size; cur's is its Tf size
	// carried through its own matrix and read in prev's.
	size := math.Abs(prev.size)
	if s, ok := prev.across(cur.size*cur.line.c, cur.size*cur.line.d); ok {
		size = math.Max(size, math.Abs(s))
	}
	if dist < sameLineLimit*size {
		return ' '
	}
	return '\n'
}

// stronger is the separator that wins when two are asked for: a newline over a space over nothing.
func stronger(a, b rune) rune {
	if a == '\n' || b == '\n' {
		return '\n'
	}
	if a == ' ' || b == ' ' {
		return ' '
	}
	return 0
}

// pageWalker holds the state of one walk: the text written so far, the current font's encoding,
// and the text state the separators need.
type pageWalker struct {
	buf        bytes.Buffer
	enc        pdf.TextEncoding
	separators bool

	cmapBytes   int64 // decoded bytes of the CMaps this page has read
	differences int   // entries of the /Differences arrays this page has read
	textLimit   int   // the bytes of text this page may write

	// units is the most characters, in UTF-16 units, one byte of a string can decode to with the
	// current font: 1 but for a ToUnicode CMap that maps a code to several characters.
	units int

	// pending is the separator an operator asked for since the last rune was written: 0, ' ' or
	// '\n'. It is written, or dropped, when the next text arrives, because only then is it known
	// whether GetPlainText's own text has white space at that point.
	pending rune

	line    textMatrix // the text line matrix, Tlm
	leading float64    // TL, which T*, ' and " move by
	size    float64    // the font size, the second operand of Tf
	rise    float64    // the text rise, Ts

	// last is where the previous run was drawn. Before the first run of a text object it is a run of
	// an earlier one, or the zero place; what it asks for there meets the newline BT writes, and a
	// separator is never written next to white space.
	last place
}

// show writes s decoded with the current font, rune by rune as GetPlainText does: ranging over the
// decoded string turns each invalid UTF-8 byte into U+FFFD, and WriteString would not. The separator
// that the operators and the run's place ask for goes in first, unless the text on either side of it
// is already white space.
func (w *pageWalker) show(s string) {
	// The library decodes a whole string at once. With a CMap that maps a code to several
	// characters, a short string can decode to much more text than it holds, so the string is not
	// decoded when what it can decode to, at three bytes a unit, is past what the page may still
	// write. Every other encoding writes at most three bytes for a byte, and the check after the
	// string is enough.
	if w.units > 1 && int64(len(s))*int64(w.units)*3 > int64(w.textLimit-w.buf.Len()) {
		panic(limitError("more than %d bytes of text", w.textLimit))
	}
	decoded := w.enc.Decode(s)
	if decoded == "" {
		return
	}
	here := place{line: w.line, rise: w.rise, size: w.size}
	sep := w.pending
	if w.separators {
		sep = stronger(sep, lineBreak(w.last, here))
	}
	if sep != 0 {
		first, _ := utf8.DecodeRuneInString(decoded)
		last, _ := utf8.DecodeLastRune(w.buf.Bytes())
		if w.buf.Len() > 0 && !unicode.IsSpace(first) && !unicode.IsSpace(last) {
			w.buf.WriteRune(sep)
		}
	}
	w.pending = 0
	for _, ch := range decoded {
		w.buf.WriteRune(ch)
	}
	if w.buf.Len() > w.textLimit {
		panic(limitError("more than %d bytes of text", w.textLimit))
	}
	w.last = here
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
// sees it. Products of large operands can still overflow, and lineBreak allows for that.
func numbers(args []value) ([]float64, bool) {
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
// byte for byte, except that a page using " is read instead of failing, and that a page the
// library's read would not end is one that could not be read (content_read.go); the tests compare
// the two.
func walkPageText(p pdf.Page, separators bool) (string, error) {
	return walkPage(p, separators, maxDocumentText)
}

// walkPage is walkPageText for a page that may write textLimit bytes of text.
func walkPage(p pdf.Page, separators bool, textLimit int) (result string, err error) {
	defer func() {
		if r := recover(); r != nil {
			result = ""
			if e, ok := r.(error); ok {
				err = e
			} else {
				err = errors.New(fmt.Sprint(r))
			}
		}
	}()

	if p.V.IsNull() || p.V.Key("Contents").Kind() == pdf.Null {
		return "", nil
	}
	strm := p.V.Key("Contents")

	// The page's fonts, as Page.Fonts and Page.Font name them, from resources found within
	// maxPageTreeDepth parents.
	res, err := pageResources(p.V)
	if err != nil {
		return "", err
	}
	fontDict := res.Key("Font")
	fonts := make(map[string]*pdf.Font)
	for _, name := range fontDict.Keys() {
		fonts[name] = &pdf.Font{V: fontDict.Key(name)}
	}
	// One encoding per font name for the page. The library's Font.Encoder means to cache, but its
	// receiver is a copy, so GetPlainText parses a font's ToUnicode CMap again at every Tf. The
	// encoding is a pure function of the font dictionary, so the text is the same either way.
	encodings := make(map[string]fontCode)

	w := &pageWalker{enc: rawEncoding{}, units: 1, textLimit: textLimit, separators: separators, line: identityMatrix}
	interpretContent(&joinedStreams{contents: strm}, maxContentBytes, func(args []value, op string) {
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
			if k := args[1].Kind(); k == pdf.Integer || k == pdf.Real {
				w.size = args[1].Float64()
			}
			name := args[0].Name()
			fc, ok := encodings[name]
			if !ok {
				fc = fontCode{enc: rawEncoding{}, units: 1}
				if font, found := fonts[name]; found {
					fc = w.encoding(font)
				}
				encodings[name] = fc
			}
			w.enc, w.units = fc.enc, fc.units
		case "Ts": // set the text rise
			if r, ok := numbers(args); ok && len(r) == 1 {
				w.rise = r[0]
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
		case "TL": // set the leading
			if l, ok := numbers(args); ok && len(l) == 1 {
				w.leading = l[0]
			}
		case "Tm": // set the text matrix and the text line matrix
			m, ok := numbers(args)
			if !ok || len(m) != 6 {
				return
			}
			w.line = textMatrix{m[0], m[1], m[2], m[3], m[4], m[5]}
		}
	})
	return w.buf.String(), nil
}

// maxPageTreeDepth is how many /Parent or /Kids levels the walk follows from a page or to it. Real
// page trees are a few levels deep.
const maxPageTreeDepth = 1024

// pageResources is Page.Resources: the page's /Resources, or the nearest parent's, looked for in at
// most maxPageTreeDepth parents. A page whose /Parent chain goes on past that, as one that loops
// does, is reported as not read.
func pageResources(v pdf.Value) (pdf.Value, error) {
	for depth := 0; !v.IsNull(); v = v.Key("Parent") {
		if r := v.Key("Resources"); !r.IsNull() {
			return r, nil
		}
		if depth++; depth > maxPageTreeDepth {
			return pdf.Value{}, limitError("no /Resources within %d parents", maxPageTreeDepth)
		}
	}
	return pdf.Value{}, nil
}

// fontCode is how a font's strings are decoded: the encoding, and the most UTF-16 units one byte
// can decode to.
type fontCode struct {
	enc   pdf.TextEncoding
	units int
}

// encoding is f.Encoder(), the library's decoding of the font, with its costs bounded:
//
//   - a font decoded with a ToUnicode CMap (an /Encoding of /Identity-H or none) has the CMap read
//     by checkCMap first, so a CMap the reader cannot finish, or larger than maxCMapBytes, reports
//     the page as not read instead of reaching the library. Its longest string gives units: a code
//     decodes to at most half as many UTF-16 units as the longest string of the CMap holds bytes;
//   - a font with an encoding dictionary decodes each byte by a walk of its /Differences array, per
//     byte of text. The decoding of one byte does not depend on the bytes around it, so each byte
//     value is decoded by the library once, the first time it is shown, and is then a lookup
//     (byteTable); the text is the same.
func (w *pageWalker) encoding(f *pdf.Font) fontCode {
	enc := f.V.Key("Encoding")
	switch {
	case enc.Kind() == pdf.Dict:
		n := enc.Key("Differences").Len()
		if n > maxDifferences {
			panic(limitError("a /Differences array of %d entries", n))
		}
		if w.differences += n; w.differences > maxPageDifferences {
			panic(limitError("more than %d /Differences entries on one page", maxPageDifferences))
		}
		return fontCode{enc: &byteTable{enc: f.Encoder()}, units: 1}
	case enc.Kind() == pdf.Null, enc.Kind() == pdf.Name && enc.Name() == "Identity-H":
		units := 1
		if cm := f.V.Key("ToUnicode"); cm.Kind() == pdf.Stream {
			limit := int64(maxCMapBytes)
			if left := maxPageCMapBytes - w.cmapBytes; left < limit {
				limit = left
			}
			read, longest, err := checkCMap(cm, limit)
			w.cmapBytes += read
			if err != nil {
				panic(err)
			}
			units = max(1, longest/2)
		}
		return fontCode{enc: f.Encoder(), units: units}
	}
	return fontCode{enc: f.Encoder(), units: 1}
}

// byteTable decodes each byte as enc decodes it alone, asking enc once for each byte value.
type byteTable struct {
	enc  pdf.TextEncoding
	done [256]bool
	text [256]string
}

func (t *byteTable) Decode(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !t.done[c] {
			t.text[c], t.done[c] = t.enc.Decode(string([]byte{c})), true
		}
		b.WriteString(t.text[c])
	}
	return b.String()
}

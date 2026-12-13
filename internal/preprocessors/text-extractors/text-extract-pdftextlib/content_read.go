// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// The tokenizer and the operator loop below are adapted from lex.go and ps.go of
// github.com/ledongthuc/pdf, which carry this notice:
//
//	Copyright (c) 2009 The Go Authors. All rights reserved.
//
//	Redistribution and use in source and binary forms, with or without
//	modification, are permitted provided that the following conditions are
//	met:
//
//	   * Redistributions of source code must retain the above copyright
//	notice, this list of conditions and the following disclaimer.
//	   * Redistributions in binary form must reproduce the above
//	copyright notice, this list of conditions and the following disclaimer
//	in the documentation and/or other materials provided with the
//	distribution.
//	   * Neither the name of Google Inc. nor the names of its
//	contributors may be used to endorse or promote products derived from
//	this software without specific prior written permission.
//
//	THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
//	"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
//	LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
//	A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
//	OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
//	SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
//	LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
//	DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
//	THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
//	(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
//	OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package textextractpdftextlib

import (
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/ledongthuc/pdf"
)

// The reader of a page's content, in this package rather than the library's (pdf.Interpret).
//
// # Why
//
// The streams of a /Contents array are one stream, divided only between tokens (ISO 32000-1
// 7.8.2), and a producer may divide it between two tokens of one array. The library reads each
// stream of the array by itself, so it cannot read an array that one stream opens and the next
// one closes; and it reads a page with no limit of its own.
//
// This reader reads the streams of /Contents as one stream, so such a page is read, with its
// text. A page whose content ends inside an array or a hex string, as a stream cut short does,
// nests arrays and dictionaries deeper than maxNesting, or passes one of the limits below, is
// reported as a page that could not be read.
//
// # What it keeps
//
// It is the library's tokenizer and operator loop, token for token: the same white space,
// comments, strings, escapes, names, numbers and keywords, the same objects, and the same failures,
// so a page the library read gives the same text and a page the library could not read is still
// one that could not be read (the tests compare the two). Two streams are joined with a newline
// between them: the library read the end of a stream as white space, so a token at the end of one
// stream ends there and does not run into the first token of the next.
//
// # What it bounds
//
// Each limit is many times what the real files measured hold, and a page that reaches one is
// reported as not read: its text is not returned in part.
//
// Each limit is set where the work it refuses stops being cheap. The costs below were measured on
// the reader alone (this package's ExtractText, one process on a 16-core host) with the limit
// removed. A document reads maxPageReaders pages at a time, so a limit on what one page may hold
// in memory is set for that many pages at once: 50 pages each at the values limit peaked at
// 293 MB, and 50 pages each at the CMap limit of a page at 443 MB. None of the 264 public PDFs
// measured, nor any real page those numbers describe, comes near one.
const (
	// maxContentBytes is the decoded size of one page's content streams together. Reading content
	// costs time and no memory: 2.9 s for 160 MiB of path operators, 28.6 s for 1.6 GiB, which a
	// 2.4 MB file holds. At the limit a page costs about 1.2 s. The largest page of the 264 public
	// PDFs (the first 50 pages of each) holds 3.05 MB.
	maxContentBytes = 64 << 20

	// maxNesting is how many arrays and dictionaries one value may hold inside one another before
	// the rest of it is skipped (skipNested): a value is read on a goroutine's stack, one call of
	// readObject and one of readArray a level (368 bytes a level in the library's reader), and five
	// million levels end the process. Real content holds a few levels at most.
	maxNesting = 1000

	// maxHeldValues is how many values one page may hold between two operators: the operands and
	// the elements of the arrays and dictionaries among them. They are held until the operator, at
	// about 58 bytes each: 122 MB for 2.6 million, 1.5 GB for 26 million; 50 pages of a million
	// each peaked at 540 MB. The longest TJ array in real text is a line of a few hundred.
	maxHeldValues = 1 << 19

	// maxCMapBytes is the decoded size of one font's ToUnicode CMap. The library keeps a CMap in
	// memory, about 10 bytes for each byte of it: 96 MB for a CMap of 9.2 MB, 884 MB for 92 MB. A
	// CMap that lists 65,536 two-byte codes one by one is about 0.9 MB; the largest of the 264 files
	// measured holds 6 KB.
	maxCMapBytes = 4 << 20

	// maxPageCMapBytes is the decoded size of all the CMaps one page reads: each font name reads its
	// CMap once, and the CMaps are kept for the page. 384 MB for 80 names of a 0.9 MiB CMap, 3.6 GB
	// for 800; 50 pages of 14.7 MB of CMaps each peaked at 821 MB.
	maxPageCMapBytes = 8 << 20

	// maxDifferences is the length of one font's /Differences array, and maxPageDifferences their
	// length over the fonts of one page. Each byte value a font shows is decoded once, by a walk of
	// its array (byteTable): up to 256 walks a font, 0.9 s for 256 walks of 409,600 entries. One
	// entry per code at most is 256 names and as many numbers.
	maxDifferences     = 1 << 16
	maxPageDifferences = 1 << 18

	// maxDictsBegun is how many dictionaries the PostScript operator begin may have open at once.
	// Every keyword is looked up in each of them: a million keywords cost 0.26 s under 80 and 1.6 s
	// under 800. Page content opens none; a CMap opens two or three.
	maxDictsBegun = 8

	// maxPredictorColumns is the largest /Columns of a stream with a PNG predictor that is read: the
	// library allocates two rows before it reads one, 204 MB for 100 MiB columns, and a 700-byte
	// file can ask for gigabytes. A row of a real stream is a few thousand bytes.
	maxPredictorColumns = 8 << 20

	// maxDocumentText is how many bytes of text the pages of one document may write together. Each
	// page may write its share, maxDocumentText divided by the pages read, so what is read does not
	// depend on the order the pages are read in. Text is held in memory, about 5 bytes for each byte
	// of it: 459 MB for 80 MiB of text on one page, 3.9 GB for 800 MiB, which a 2.3 MB file holds,
	// and a 4 KB one through a CMap that maps one code to many characters. A page of a real document
	// holds some KB; the share of a page of a 50-page document is 655 KB.
	maxDocumentText = 32 << 20

	// maxStringText is the most text one string may decode to. The library decodes a string at
	// once and holds several bytes for each byte of the text: 586 MB for one string a CMap decodes
	// to 33 MB, which a 1 KB file holds. A string that could decode to more is not decoded; a real
	// string holds some KB.
	maxStringText = 4 << 20

	// maxTokenBytes is the longest token, a string or a name or a keyword, that is read. A token is
	// held whole while it is read: 194 MB for one string of 64 MiB. A real token holds some KB.
	maxTokenBytes = 4 << 20
)

// errReadLimit is the kind of every error the bounds report, so a check can tell a bound from a
// failure of the content itself.
var errReadLimit = errors.New("page content is not read to its end")

func limitError(format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", errReadLimit, fmt.Sprintf(format, args...))
}

// The tokens and objects, as the library's lex.go has them: a keyword (delimiters included), a
// name, and the library's io.EOF token for the end of the content.
type (
	cKeyword string
	cName    string
	cArray   []interface{}
	cDict    map[cName]interface{}
)

// value is one operand: what pdf.Value is to the library's operator loop, with the accessors the
// walk uses. Kind follows pdf.Value.Kind: an integer is an int64, a real a float64, and anything the
// library would not name (the end-of-content token stored in a dictionary) is Null.
type value struct{ v interface{} }

func (x value) Kind() pdf.ValueKind {
	switch x.v.(type) {
	case bool:
		return pdf.Bool
	case int64:
		return pdf.Integer
	case float64:
		return pdf.Real
	case string:
		return pdf.String
	case cName:
		return pdf.Name
	case cDict:
		return pdf.Dict
	case cArray:
		return pdf.Array
	}
	return pdf.Null
}

func (x value) Float64() float64 {
	switch n := x.v.(type) {
	case float64:
		return n
	case int64:
		return float64(n)
	}
	return 0
}

func (x value) Name() string {
	n, _ := x.v.(cName)
	return string(n)
}

func (x value) RawString() string {
	s, _ := x.v.(string)
	return s
}

func (x value) Len() int {
	a, _ := x.v.(cArray)
	return len(a)
}

func (x value) Index(i int) value {
	a, ok := x.v.(cArray)
	if !ok || i < 0 || i >= len(a) {
		return value{}
	}
	return value{a[i]}
}

// contentLexer is the library's buffer, reading one stream.
type contentLexer struct {
	r      io.Reader
	buf    []byte
	pos    int
	eof    bool
	tmp    []byte
	unread []interface{}

	read, limit int64 // decoded bytes read, and how many may be
	depth       int   // arrays and dictionaries open
	held        int   // values held since the last operator
	inString    bool  // a literal or hex string is being read
	// cmap is set for a CMap's lexer: a value nested past maxNesting fails the read instead of
	// being skipped, and widest is kept.
	cmap   bool
	widest int // the most bytes of UTF-8 one string read decodes to as UTF-16 (utf16Width)
}

func newContentLexer(r io.Reader, limit int64) *contentLexer {
	return &contentLexer{r: r, buf: make([]byte, 0, 4096), limit: limit}
}

func (b *contentLexer) errorf(format string, args ...interface{}) {
	panic(fmt.Errorf(format, args...))
}

// reload is the library's: the end of the input sets eof, any other read error fails the page.
//
// At the end of one stream of /Contents (errStreamEnd), a literal or hex string goes on in the next
// stream with nothing between its two parts, and any other token ends there: a newline is read in
// its place. That is how poppler reads the streams of an array (Lexer::getChar crosses into the next
// stream, Lexer::lookChar does not), and the library read a token at the end of a stream the same
// way, since it read each stream by itself. The standard allows a division only between tokens
// (ISO 32000-1 7.8.2); a string divided anyway is then read whole.
func (b *contentLexer) reload() {
	for {
		n, err := b.r.Read(b.buf[:cap(b.buf)])
		if n == 0 && err == errStreamEnd {
			if b.inString {
				continue
			}
			b.buf = append(b.buf[:0], '\n')
			b.pos = 0
			return
		}
		if n == 0 && err != nil {
			b.buf = b.buf[:0]
			b.pos = 0
			if err == io.EOF {
				b.eof = true
				return
			}
			b.errorf("malformed PDF: reading at offset %d: %v", b.read, err)
		}
		b.read += int64(n)
		if b.read > b.limit {
			panic(limitError("more than %d bytes of content", b.limit))
		}
		b.buf = b.buf[:n]
		b.pos = 0
		return
	}
}

// readByte returns the next byte, and a newline at the end of the input, as the library does.
func (b *contentLexer) readByte() byte {
	if b.pos >= len(b.buf) {
		b.reload()
		if b.pos >= len(b.buf) {
			return '\n'
		}
	}
	c := b.buf[b.pos]
	b.pos++
	return c
}

func (b *contentLexer) unreadByte() {
	if b.pos > 0 {
		b.pos--
	}
}

func (b *contentLexer) unreadToken(t interface{}) {
	b.unread = append(b.unread, t)
}

func (b *contentLexer) readToken() interface{} {
	if n := len(b.unread); n > 0 {
		t := b.unread[n-1]
		b.unread = b.unread[:n-1]
		return t
	}

	// The first byte that is neither white space nor in a comment.
	c := b.readByte()
	for {
		if isContentSpace(c) {
			if b.eof {
				return io.EOF
			}
			c = b.readByte()
		} else if c == '%' {
			for c != '\r' && c != '\n' {
				c = b.readByte()
			}
		} else {
			break
		}
	}

	switch c {
	case '<':
		if b.readByte() == '<' {
			return cKeyword("<<")
		}
		b.unreadByte()
		return b.readHexString()
	case '(':
		return b.readLiteralString()
	case '[', ']', '{', '}':
		return cKeyword(string(c))
	case '/':
		return b.readName()
	case '>':
		if b.readByte() == '>' {
			return cKeyword(">>")
		}
		b.unreadByte()
		fallthrough
	default:
		if isContentDelim(c) {
			b.errorf("unexpected delimiter %#q", rune(c))
		}
		b.unreadByte()
		return b.readKeyword()
	}
}

// readHexString is the library's, except that a hex string still open at the end of the input
// reports the page as not read.
func (b *contentLexer) readHexString() interface{} {
	b.inString = true
	tmp := b.tmp[:0]
	for {
		c := b.readByte()
		for isContentSpace(c) {
			if b.eof {
				panic(limitError("the content ends inside a hex string"))
			}
			c = b.readByte()
		}
		if c == '>' {
			break
		}
		c2 := b.readByte()
		for isContentSpace(c2) {
			if b.eof {
				panic(limitError("the content ends inside a hex string"))
			}
			c2 = b.readByte()
		}
		x := unhexDigit(c)<<4 | unhexDigit(c2)
		if x < 0 {
			b.errorf("malformed hex string %c %c", c, c2)
		}
		tmp = append(tmp, byte(x))
		b.checkToken(len(tmp))
	}
	b.inString = false
	if b.cmap {
		b.widest = max(b.widest, utf16Width(tmp))
	}
	b.tmp = tmp
	return string(tmp)
}

func unhexDigit(b byte) int {
	switch {
	case '0' <= b && b <= '9':
		return int(b) - '0'
	case 'a' <= b && b <= 'f':
		return int(b) - 'a' + 10
	case 'A' <= b && b <= 'F':
		return int(b) - 'A' + 10
	}
	return -1
}

// readLiteralString is the library's: a string still open at the end of the input ends there, with
// the newline readByte returned for the end.
func (b *contentLexer) readLiteralString() interface{} {
	b.inString = true
	tmp := b.tmp[:0]
	depth := 1
Loop:
	for !b.eof {
		c := b.readByte()
		b.checkToken(len(tmp))
		switch c {
		default:
			tmp = append(tmp, c)
		case '(':
			depth++
			tmp = append(tmp, c)
		case ')':
			if depth--; depth == 0 {
				break Loop
			}
			tmp = append(tmp, c)
		case '\\':
			switch c = b.readByte(); c {
			default:
				b.errorf("invalid escape sequence \\%c", c)
			case 'n':
				tmp = append(tmp, '\n')
			case 'r':
				tmp = append(tmp, '\r')
			case 'b':
				tmp = append(tmp, '\b')
			case 't':
				tmp = append(tmp, '\t')
			case 'f':
				tmp = append(tmp, '\f')
			case '(', ')', '\\':
				tmp = append(tmp, c)
			case '\r':
				if b.readByte() != '\n' {
					b.unreadByte()
				}
			case '\n':
				// a line continuation: nothing is written
			case '0', '1', '2', '3', '4', '5', '6', '7':
				x := int(c - '0')
				for i := 0; i < 2; i++ {
					c = b.readByte()
					if c < '0' || c > '7' {
						b.unreadByte()
						break
					}
					x = x*8 + int(c-'0')
				}
				if x > 255 {
					b.errorf("invalid octal escape \\%03o", x)
				}
				tmp = append(tmp, byte(x))
			}
		}
	}
	b.inString = false
	if b.cmap {
		b.widest = max(b.widest, utf16Width(tmp))
	}
	b.tmp = tmp
	return string(tmp)
}

func (b *contentLexer) readName() interface{} {
	tmp := b.tmp[:0]
	for {
		c := b.readByte()
		if isContentDelim(c) || isContentSpace(c) {
			b.unreadByte()
			break
		}
		if c == '#' {
			hi := unhexDigit(b.readByte())
			x := hi<<4 | unhexDigit(b.readByte())
			if x < 0 {
				b.errorf("malformed name")
			}
			tmp = append(tmp, byte(x))
			continue
		}
		tmp = append(tmp, c)
		b.checkToken(len(tmp))
	}
	b.tmp = tmp
	return cName(string(tmp))
}

func (b *contentLexer) readKeyword() interface{} {
	tmp := b.tmp[:0]
	for {
		c := b.readByte()
		if isContentDelim(c) || isContentSpace(c) {
			b.unreadByte()
			break
		}
		tmp = append(tmp, c)
		b.checkToken(len(tmp))
	}
	b.tmp = tmp
	s := string(tmp)
	switch {
	case s == "true":
		return true
	case s == "false":
		return false
	case isContentInteger(s):
		x, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			b.errorf("invalid integer %s", s)
		}
		return x
	case isContentReal(s):
		x, err := strconv.ParseFloat(s, 64)
		if err != nil {
			b.errorf("invalid real %s", s)
		}
		return x
	}
	return cKeyword(s)
}

func isContentInteger(s string) bool {
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if c < '0' || '9' < c {
			return false
		}
	}
	return true
}

func isContentReal(s string) bool {
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if len(s) == 0 {
		return false
	}
	ndot := 0
	for _, c := range s {
		if c == '.' {
			ndot++
			continue
		}
		if c < '0' || '9' < c {
			return false
		}
	}
	return ndot == 1
}

func isContentSpace(b byte) bool {
	switch b {
	case '\x00', '\t', '\n', '\f', '\r', ' ':
		return true
	}
	return false
}

func isContentDelim(b byte) bool {
	switch b {
	case '<', '>', '(', ')', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

// checkToken reports the page as not read when the token being read is longer than maxTokenBytes.
func (b *contentLexer) checkToken(n int) {
	if n > maxTokenBytes {
		panic(limitError("a token of more than %d bytes", maxTokenBytes))
	}
}

// hold counts one more value held, and reports the page as not read past maxHeldValues.
func (b *contentLexer) hold() {
	if b.held++; b.held > maxHeldValues {
		panic(limitError("more than %d values held between two operators", maxHeldValues))
	}
}

func (b *contentLexer) enter() { b.depth++ }

func (b *contentLexer) leave() { b.depth-- }

// readObject is the library's for content, where no object is a reference or a stream, except
// that an array or a dictionary that would nest deeper than maxNesting is skipped (skipNested).
func (b *contentLexer) readObject() interface{} {
	tok := b.readToken()
	if kw, ok := tok.(cKeyword); ok {
		switch kw {
		case "null":
			return nil
		case "<<", "[":
			if b.depth >= maxNesting {
				if b.cmap {
					panic(limitError("arrays and dictionaries nested more than %d deep", maxNesting))
				}
				return b.skipNested()
			}
			if kw == "<<" {
				return b.readDict()
			}
			return b.readArray()
		case ">>":
			return nil
		}
		b.errorf("unexpected keyword %q parsing object", kw)
	}
	return tok
}

// skipNested reads the rest of an array or a dictionary nested deeper than maxNesting without
// building it or holding its values, and returns null in its place. Such a value holds no text
// the walk shows: TJ shows the strings of its own array only, and no operator the walk reads takes
// text from inside an operand nested in another. So the page is read as the library reads it,
// with a stack of maxNesting levels at most. A value still open at the end of the content is one
// the read does not finish.
func (b *contentLexer) skipNested() interface{} {
	for open := 1; open > 0; {
		switch b.readToken() {
		case cKeyword("["), cKeyword("<<"):
			open++
		case cKeyword("]"), cKeyword(">>"):
			open--
		case io.EOF:
			panic(limitError("the content ends inside an array"))
		}
	}
	return nil
}

// readArray is the library's, except that an array still open at the end of the input reports the
// page as not read.
func (b *contentLexer) readArray() interface{} {
	b.enter()
	defer b.leave()
	var x cArray
	for {
		tok := b.readToken()
		if tok == cKeyword("]") {
			break
		}
		if tok == io.EOF {
			panic(limitError("the content ends inside an array"))
		}
		b.unreadToken(tok)
		x = append(x, b.readObject())
		b.hold()
	}
	return x
}

// readDict is the library's: a dictionary still open at the end of the input ends there.
func (b *contentLexer) readDict() interface{} {
	b.enter()
	defer b.leave()
	x := make(cDict)
	for {
		tok := b.readToken()
		if tok == cKeyword(">>") || tok == io.EOF {
			break
		}
		n, ok := tok.(cName)
		if !ok {
			b.errorf("unexpected non-name key %T(%v) parsing dictionary", tok, tok)
		}
		x[n] = b.readObject()
		b.hold()
	}
	return x
}

// interpretContent runs do for each operator of the content r holds, with the operands before it,
// as the library's Interpret does with its stack: do receives every operand held and the stack is
// empty after it. The PostScript operators Interpret handles itself (dict, currentdict, begin, end,
// def, pop) are handled here the same way.
func interpretContent(r io.Reader, limit int64, do func(args []value, op string)) {
	b := newContentLexer(r, limit)
	var stk []value
	var dicts []cDict
	defined := 0 // entries def has stored, which outlive the operator
	pop := func() value {
		n := len(stk)
		if n == 0 {
			return value{}
		}
		v := stk[n-1]
		stk = stk[:n-1]
		return v
	}
	push := func(v interface{}) {
		b.hold()
		stk = append(stk, value{v})
	}
Reading:
	for {
		tok := b.readToken()
		if tok == io.EOF {
			break
		}
		if kw, ok := tok.(cKeyword); ok {
			switch kw {
			case "null", "[", "]", "<<", ">>":
				// an object: read below
			default:
				for i := len(dicts) - 1; i >= 0; i-- {
					if v, ok := dicts[i][cName(kw)]; ok {
						push(v)
						continue Reading
					}
				}
				do(stk, string(kw))
				stk = stk[:0]
				b.held = 0
				continue
			case "dict":
				pop()
				push(make(cDict))
				continue
			case "currentdict":
				if len(dicts) == 0 {
					panic("no current dictionary")
				}
				push(dicts[len(dicts)-1])
				continue
			case "begin":
				d, ok := pop().v.(cDict)
				if !ok {
					panic("cannot begin non-dict")
				}
				if len(dicts) >= maxDictsBegun {
					panic(limitError("more than %d dictionaries begun", maxDictsBegun))
				}
				dicts = append(dicts, d)
				continue
			case "end":
				if len(dicts) <= 0 {
					panic("mismatched begin/end")
				}
				dicts = dicts[:len(dicts)-1]
				continue
			case "def":
				if len(dicts) <= 0 {
					panic("def without open dict")
				}
				val := pop()
				key, ok := pop().v.(cName)
				if !ok {
					continue
				}
				if defined++; defined > maxHeldValues {
					panic(limitError("more than %d entries defined", maxHeldValues))
				}
				dicts[len(dicts)-1][key] = val.v
				continue
			case "pop":
				pop()
				continue
			}
		}
		b.unreadToken(tok)
		push(b.readObject())
	}
}

// utf16Width is how many bytes of UTF-8 s decodes to as big-endian UTF-16, at most, plus two: a
// bfrange of the CMap adds to the last byte of its destination, which can widen the last unit.
func utf16Width(s []byte) int {
	n := 2
	for i := 0; i+1 < len(s); i += 2 {
		switch u := rune(s[i])<<8 | rune(s[i+1]); {
		case u < 0x80:
			n++
		case u < 0x800:
			n += 2
		default:
			n += 3 // and a surrogate pair is 4 bytes for its two units
		}
	}
	return n
}

// errStreamEnd is what joinedStreams returns at the end of each stream of /Contents but the last.
// What the end of a stream means is the lexer's to decide (contentLexer.reload).
var errStreamEnd = errors.New("end of one content stream")

// joinedStreams reads the streams of a page's /Contents as one: a stream, or each stream of an
// array in turn, with errStreamEnd between two of them. Each stream is opened only when the one
// before it has been read, so an array of many streams holds one decoder at a time. A /Contents
// that is neither reads as the library reads it: the first read fails.
type joinedStreams struct {
	contents pdf.Value
	next     int       // the index of the next stream to open
	cur      io.Reader // the stream being read, or nil
	ended    bool      // cur reached its end, which the next read reports
}

func (j *joinedStreams) count() int {
	if j.contents.Kind() == pdf.Array {
		return j.contents.Len()
	}
	return 1
}

func (j *joinedStreams) Read(p []byte) (int, error) {
	for {
		if j.ended {
			j.ended = false
			if j.next < j.count() {
				return 0, errStreamEnd
			}
			return 0, io.EOF
		}
		if j.cur == nil {
			if j.next >= j.count() {
				return 0, io.EOF
			}
			if j.contents.Kind() == pdf.Array {
				j.cur = openStream(j.contents.Index(j.next))
			} else {
				j.cur = openStream(j.contents)
			}
			j.next++
		}
		n, err := j.cur.Read(p)
		if err == io.EOF {
			j.cur, j.ended, err = nil, true, nil
		}
		if n > 0 || err != nil {
			return n, err
		}
	}
}

// openStream is v.Reader(), the library's decoding of a stream, unless a PNG predictor in the
// stream's /DecodeParms asks for rows longer than maxPredictorColumns.
func openStream(v pdf.Value) io.Reader {
	if v.Kind() == pdf.Stream {
		params := []pdf.Value{v.Key("DecodeParms")}
		if v.Key("Filter").Kind() == pdf.Array {
			params = params[:0]
			for i := 0; i < v.Key("Filter").Len(); i++ {
				params = append(params, v.Key("DecodeParms").Index(i))
			}
		}
		for _, p := range params {
			if p.Key("Predictor").Kind() == pdf.Null {
				continue
			}
			if c := p.Key("Columns").Int64(); c > maxPredictorColumns {
				panic(limitError("a predictor of %d columns", c))
			}
		}
	}
	return v.Reader()
}

// checkCMap reads a font's ToUnicode CMap as the library will, with the same tokenizer and the same
// objects but without running its operators, and returns an error when the CMap ends inside an
// array or a hex string, nests deeper than maxNesting, begins more than maxDictsBegun
// dictionaries, or is larger than limit. A CMap the tokenizer fails on is not reported here: the
// library fails on it in the same place, and the page is one that could not be read, as before.
// widest is the most bytes of text one code of the CMap can write: a code writes the UTF-16 of a
// string of the CMap, or U+FFFD.
func checkCMap(cm pdf.Value, limit int64) (read int64, widest int, err error) {
	b := newContentLexer(nil, limit)
	b.cmap = true
	defer func() {
		read, widest = b.read, max(3, b.widest)
		if r := recover(); r != nil {
			if e, ok := r.(error); ok && errors.Is(e, errReadLimit) {
				err = e
			}
		}
	}()
	b.r = openStream(cm)
	begun := 0
	for {
		tok := b.readToken()
		if tok == io.EOF {
			return b.read, max(3, b.widest), nil
		}
		if kw, ok := tok.(cKeyword); ok {
			switch kw {
			case "null", "[", "]", "<<", ">>":
			case "begin":
				if begun++; begun > maxDictsBegun {
					panic(limitError("more than %d dictionaries begun", maxDictsBegun))
				}
				b.held = 0
				continue
			case "end":
				begun--
				b.held = 0
				continue
			default:
				b.held = 0
				continue
			}
		}
		b.unreadToken(tok)
		b.readObject()
		b.hold()
	}
}

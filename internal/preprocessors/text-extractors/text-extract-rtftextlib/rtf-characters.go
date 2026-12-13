// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import "unicode/utf8"

// The characters an RTF file writes as control words, control symbols and \'hh bytes (#1276).
//
// A reader of the document sees each of them, so the validators have to see them too. Deleting them
// joined the text on both sides: an SSN followed by `\emdash on file` read with `on` glued to its last
// digits and was not reported, where the same text as .docx or UTF-8 was. Word writes them in ordinary typing: AutoFormat
// turns a typed `--` into an em dash and a typed `'` into a typographic apostrophe, and the tab key
// writes \tab. What each one stands for is the RTF 1.5 specification's "Special Characters" table.

// specialWords are the control words that stand for one character. The character itself is emitted,
// not an ASCII stand-in: internal/textnorm already maps dashes and spaces for matching, and the .docx
// and .txt paths hand the validators the same characters, so a finding reads the same in all three.
// The three spaces are read as a plain space, as the .docx reader reads U+00A0.
var specialWords = map[string]string{
	"emdash": "\u2014", "endash": "\u2013", "bullet": "\u2022",
	"lquote": "\u2018", "rquote": "\u2019", "ldblquote": "\u201C", "rdblquote": "\u201D",
	"emspace": " ", "enspace": " ", "qmspace": " ",
}

// specialSymbol returns what a control symbol stands for: \~ is a no-break space, read as a space as
// the .docx reader reads U+00A0, and \_ is a non-breaking hyphen. \- (an optional hyphen), \: (an index
// subentry) and \| (a formula character) stand for nothing a reader sees and stay empty, as do the
// zero-width and direction marks and the generated dates, page numbers and note marks.
func specialSymbol(c byte) string {
	switch c {
	case '~':
		return " "
	case '_':
		return "\u2011"
	}
	return ""
}

// noBreakAsSpace returns the text of a decoded character, with a no-break space (\'a0 in most code
// pages, \u160) read as a space, the way \~ is read.
func noBreakAsSpace(r rune) string {
	if r == '\u00A0' {
		return " "
	}
	return string(r)
}

// codePage decodes the bytes a document writes as \'hh. A single-byte code page maps each byte to one
// character (singleBytePages). A double-byte one writes a character as a lead byte and a trail byte.
type codePage struct {
	upper  *[128]rune // bytes 0x80 to 0xFF of a single-byte code page
	double int        // the number of a double-byte code page, else 0
}

// windows1252 is the code page of a document that names none, or one this reader does not know.
var windows1252 = codePage{upper: singleBytePages[1252]}

// pageNumbered returns the code page \ansicpgN, \cpgN or a font's character set names, and whether this
// reader knows it. Shift-JIS (932), GBK (936), Korean (949) and Big5 (950) are known as double-byte
// pages: a lead byte and its trail byte are kept together, so a trail byte that is ASCII is not read as
// a letter of its own, and the pair reads as U+FFFD. Decoding them would need tables of several hundred
// kilobytes (the golang.org/x/text decoders add 643 KB to the binary).
func pageNumbered(n int) (codePage, bool) {
	if t, ok := singleBytePages[n]; ok {
		return codePage{upper: t}, true
	}
	switch n {
	case 932, 936, 949, 950:
		return codePage{double: n}, true
	}
	return codePage{}, false
}

// charsetCodePages maps a font's \fcharsetN to the code page its bytes are in. A charset that is not
// listed (0 ANSI, 1 default, 2 symbol and the rare others) reads in the document's code page.
var charsetCodePages = map[int]int{
	77: 10000, 128: 932, 129: 949, 134: 936, 136: 950, 161: 1253, 162: 1254, 163: 1258,
	177: 1255, 178: 1256, 186: 1257, 204: 1251, 222: 874, 238: 1250,
}

// isLead reports a lead byte of a double-byte code page: 0x81 to 0xFE, except that Shift-JIS keeps 0xA0
// to 0xDF for single-byte katakana (which read as U+FFFD here) and leaves 0xFD to 0xFF undefined.
func (cp codePage) isLead(b byte) bool {
	switch cp.double {
	case 0:
		return false
	case 932:
		return (b >= 0x81 && b <= 0x9F) || (b >= 0xE0 && b <= 0xFC)
	}
	return b >= 0x81 && b <= 0xFE
}

// isTrail reports a byte that can follow a lead byte in any of the four double-byte code pages.
func isTrail(b byte) bool { return (b >= 0x40 && b <= 0x7E) || (b >= 0x80 && b <= 0xFE) }

// decodeByte decodes one byte that is not the lead byte of a pair. ok is false for a byte that stands
// for no character: one the code page leaves undefined, or one that decodes to a control character other
// than a tab or a line end (DEL, C1, most of C0). No reader shows those, and LibreOffice drops them too.
func (cp codePage) decodeByte(b byte) (r rune, ok bool) {
	switch {
	case b < 0x80:
		r = rune(b)
	case cp.upper != nil:
		r = cp.upper[b-0x80]
	default:
		r = utf8.RuneError
	}
	if r == 0 || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || (r >= 0x7F && r <= 0x9F) {
		return 0, false
	}
	return r, true
}

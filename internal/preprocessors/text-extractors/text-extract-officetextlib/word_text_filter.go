// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import "strings"

// keepWordText returns the XML of a Word part with the character data of every element that is not a
// text element removed (#1278).
//
// A Word part holds character data in elements that are not text: a floating drawing's position
// (wp:posOffset, in EMU), its relative size (wp14:pctWidth, wp14:pctHeight), its alignment word
// (wp:align), the link details of an embedded object (o:FieldCodes), a field's binary data
// (w:fldData). The reader used to strip every tag and keep all of it, so a picture anchored at the
// start of a paragraph put "285750019050000" in front of the paragraph's first word, and a value
// that starts or ends the paragraph was not reported, while the numbers themselves were reported as a
// card or a phone number.
//
// The text elements are the ones the redactor rewrites and reads: t (w:t, and m:t and a:t where they
// stand in a Word part), delText, and the field instructions instrText and delInstrText. Every tag is
// kept as it is, so the rules that follow (paragraphs, cells, tabs, fields) see what they saw before.
// Whitespace between elements is kept too: it is layout, not text, and it separated runs before.
//
// A space is written where a drawing, a picture or an embedded object stood, between the text on its
// two sides, so that a value that ends the text before a drawing and a word after it are not read as one word. It is
// written only between two pieces of text on one line: not at the start or the end of a line, not
// next to a space, and not across a paragraph, a cell, a tab or a break.
//
// A manual line break (w:br of any type, w:cr) is written as a line break (#1293), so that the text on
// the two sides of a break is two lines, as it is on the page.
//
// A non-breaking hyphen (w:noBreakHyphen, Ctrl+Shift+Hyphen) is not a character in the part but an empty
// element between two pieces of text. It is written as a hyphen (#1295), as the document shows it, so
// that a value written with them is read as it is typed: "Castillo", the element and "Reyes" is
// "Castillo-Reyes". It is written like text: a drawing before it puts the same space before it that it
// puts before a word. w:softHyphen stays nothing: it marks a place where a word may break, and is no
// character of the word. The Office redactor writes the same byte at the same place in its view of the
// part (partSpans in internal/redactors/office/spanredact.go); the two are pinned by a test there.
//
// One pass, linear in the part.
func keepWordText(xml string) string {
	var out strings.Builder
	out.Grow(len(xml))
	inText := false
	inTabs := false  // inside a paragraph's tab-stop list (w:tabs): its w:tab entries are not tabs (#1293)
	pending := false // a drawing ended and no text has followed it yet
	var last byte    // the last byte of text written on this line; 0 at the start of a line
	i := 0
	for i < len(xml) {
		if xml[i] != '<' {
			j := strings.IndexByte(xml[i:], '<')
			if j < 0 {
				j = len(xml) - i
			}
			data := xml[i : i+j]
			i += j
			if !inText && isAllLineSpace(data) {
				// Layout whitespace between elements (a pretty-printed part) separated runs before and
				// still does: dropping it would glue a field's instruction to its result.
				out.WriteString(data)
				if data != "" {
					pending, last = false, data[len(data)-1]
				}
			} else if inText && data != "" {
				if pending {
					if last != 0 && !isLineSpace(last) && !isLineSpace(data[0]) {
						out.WriteByte(' ')
					}
					pending = false
				}
				out.WriteString(data)
				last = data[len(data)-1]
			}
			continue
		}
		if strings.HasPrefix(xml[i:], "<!--") {
			// A comment is not text, and may hold a ">" that must not end it early.
			end := strings.Index(xml[i+4:], "-->")
			if end < 0 {
				return out.String()
			}
			i += 4 + end + 3
			continue
		}
		end := strings.IndexByte(xml[i:], '>')
		if end < 0 {
			// An unterminated tag: what the later tag strip leaves as text stays text only in a text
			// element.
			if inText {
				out.WriteString(xml[i:])
			}
			break
		}
		tag := xml[i : i+end+1]
		i += end + 1

		closing := len(tag) > 1 && tag[1] == '/'
		selfClosing := len(tag) > 2 && tag[len(tag)-2] == '/'
		name := wordTagLocalName(tag)
		// A tab-stop list is layout, not characters: w:tabs and the w:tab entries inside it are dropped,
		// so that the tab rule that follows sees only the tab characters (#1293). They change nothing
		// else: no text stands inside them.
		if name == "tabs" {
			inTabs = !closing && !selfClosing
			continue
		}
		if name == "tab" && inTabs {
			continue
		}
		out.WriteString(tag)
		// A manual line break (w:br of any type, w:cr) ends the line, as a paragraph does (#1293). The
		// newline stands outside any text element, where the rules that follow read it as a line break.
		// w:softHyphen and w:lastRenderedPageBreak stay nothing.
		if (name == "br" || name == "cr") && !closing && !inText {
			out.WriteByte('\n')
		}
		if name == "noBreakHyphen" && !closing && !inText {
			if pending {
				if last != 0 && !isLineSpace(last) {
					out.WriteByte(' ')
				}
				pending = false
			}
			out.WriteByte('-')
			last = '-'
		}
		switch name {
		case "t", "delText", "instrText", "delInstrText":
			if closing || selfClosing {
				inText = false
			} else {
				inText = true
			}
		case "drawing", "pict", "object":
			if closing || selfClosing {
				pending = true
			}
		case "p", "tc", "tr", "tab", "ptab", "br", "cr":
			pending, last = false, 0
		}
	}
	return out.String()
}

func isAllLineSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isLineSpace(s[i]) {
			return false
		}
	}
	return true
}

func isLineSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// wordTagLocalName returns the local name of a start, end or empty tag, "" for a declaration or a
// processing instruction: "<w:t xml:space=...>" and "</w:t>" give "t".
func wordTagLocalName(tag string) string {
	s := tag[1:]
	if s != "" && s[0] == '/' {
		s = s[1:]
	}
	if s == "" || s[0] == '?' || s[0] == '!' {
		return ""
	}
	n := 0
	for n < len(s) {
		c := s[n]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' || c == '>' {
			break
		}
		n++
	}
	name := s[:n]
	if k := strings.LastIndexByte(name, ':'); k >= 0 {
		name = name[k+1:]
	}
	return name
}

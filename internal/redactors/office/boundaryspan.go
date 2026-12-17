// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"bytes"
	"encoding/xml"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Rewriting a value the scanner read ACROSS a node boundary (#914).
//
// The scanner's Office reader joins text nodes with a separator that is in no node: a space after every
// DrawingML run (a:t) of a slide, notes page or master, and a newline after every DrawingML paragraph
// (a:p); a newline after every OpenDocument paragraph (text:p) of a text or a presentation, and a space
// after every one of a spreadsheet's cells; a tab after every non-empty worksheet cell and a newline after
// every non-empty row. The newline is the paragraph boundary of #914: the reader drops the whitespace
// around it and folds a run of them into one, and the views do the same. A value it reports across such a join -- "<first> <last>" in one
// paragraph and "English ..." in the next, "600", "600" and "1250" in three adjacent cells -- is in no
// single node, so the per-node rewrite cannot reach it, and the run-joined rewrite of #627 cannot either,
// because that view joins nodes with nothing.
//
// This builds, per part, the text the scanner reads with the scanner's separators, maps every byte of it
// back to the node it came from, and rewrites each occurrence of a reported value in every node it covers:
// with the simple strategy, the replacement in the first node and the rest of the value removed from the
// others; with a replacement as long as the value (format-preserving, and a same-length synthetic), each
// node gets its own slice of it, so a masked cell stays a cell of the same width. The separator itself is
// not in any node and needs no rewrite. A covered spreadsheet cell is retyped as text (an inline string,
// an OpenDocument string cell), because an application shows a typed cell from its value, not from the
// text the scanner reads.
//
// The views are a MODEL of the reader, and they are not the check. scannerview.go reads the copy back
// through the reader itself and refuses the write if a reported value is still there, so a shape this
// model does not cover becomes a disclosed refusal rather than a silent survivor.

// boundaryToken is one node of a view: the bytes a rewrite replaces and the text the scanner reads there.
type boundaryToken struct {
	part       string
	start, end int    // [start,end) of the part's bytes that the rewrite replaces
	decoded    string // the text the scanner reads from those bytes

	// cell is set for a worksheet cell whose text the scanner takes from its <v> value: a shared-string
	// index or a literal. Such a cell is rewritten as an inline string (or, with a formula, as a string
	// result), so the copy stays a valid sheet whatever the replacement looks like, and a shared string --
	// which other cells may show -- is never edited for a value that only some of them are part of.
	cell *xlsxCell

	// odfCell is the start tag of the OpenDocument table cell the text sits in, if any. A spreadsheet
	// application shows a typed cell from its office:value attribute, not from the paragraph the scanner
	// reads, so a cell whose text is rewritten is also retyped as a string cell and loses those attributes;
	// otherwise the copy would show the original number while every check here read it as gone.
	odfCell *[2]int
}

// xlsxCell locates the two pieces of a <c> element a rewrite touches.
type xlsxCell struct {
	tagStart, tagEnd int  // the <c ...> start tag
	vStart, vEnd     int  // the <v>...</v> element, tags included
	formula          bool // the cell has an <f>; it is kept and the text becomes its cached string result

	// shared is set when the cell's text is the shared string sstIdx (#1277). Rewriting such a cell
	// leaves that entry in xl/sharedStrings.xml, which the rewrite then settles (see
	// rewriteOrphanedSharedStrings).
	shared bool
	sstIdx int
}

// boundarySpan maps [at,end) of a view's text to the token tok, whose decoded text it reproduces from dec.
// A token is more than one span when the view collapses spaces inside it, as the scanner does for slides
// and OpenDocument text.
type boundarySpan struct {
	at, end int
	tok     int
	dec     int
}

// boundaryView is the scanner's text for one part, with every byte that came from a node mapped back to it.
type boundaryView struct {
	sb    bytes.Buffer
	spans []boundarySpan
	last  byte

	// collapse folds a run of spaces to one, which is what the scanner does to a slide's or an
	// OpenDocument part's text after joining it (a sheet's text is not folded).
	collapse bool
}

func (v *boundaryView) write(s string) {
	if s == "" {
		return
	}
	v.sb.WriteString(s)
	v.last = s[len(s)-1]
}

// addText appends token tok's text, splitting it into spans wherever a folded space is dropped.
func (v *boundaryView) addText(tok int, s string) {
	from := 0
	flush := func(upto int) {
		if upto > from {
			at := v.sb.Len()
			v.write(s[from:upto])
			v.spans = append(v.spans, boundarySpan{at: at, end: v.sb.Len(), tok: tok, dec: from})
		}
	}
	if v.collapse {
		for i := 0; i < len(s); i++ {
			if s[i] != ' ' {
				continue
			}
			follows := v.last == ' ' || v.last == '\n'
			if i > from {
				follows = s[i-1] == ' '
			}
			if follows {
				flush(i)
				from = i + 1
			}
		}
	}
	flush(len(s))
}

// addSeparator appends a byte the scanner writes between nodes and that is in no node.
func (v *boundaryView) addSeparator(sep byte) {
	if v.collapse && sep == ' ' && (v.last == ' ' || v.last == '\n') {
		return
	}
	if v.collapse && sep == '\n' {
		// The reader drops the spaces before a paragraph's newline, and folds two newlines into one.
		if v.last == '\n' {
			return
		}
		v.trimTrailingSpaces()
	}
	v.sb.WriteByte(sep)
	v.last = sep
}

// trimTrailingSpaces drops the spaces at the end of the view, and the part of any span that covered them.
func (v *boundaryView) trimTrailingSpaces() {
	n := v.sb.Len()
	for n > 0 && v.sb.Bytes()[n-1] == ' ' {
		n--
	}
	if n == v.sb.Len() {
		return
	}
	v.sb.Truncate(n)
	for len(v.spans) > 0 && v.spans[len(v.spans)-1].end > n {
		last := &v.spans[len(v.spans)-1]
		if last.at >= n {
			v.spans = v.spans[:len(v.spans)-1]
			continue
		}
		last.end = n
	}
	if n > 0 {
		v.last = v.sb.Bytes()[n-1]
	} else {
		v.last = 0
	}
}

// elementView builds the view of a part whose text the scanner takes from the character data inside
// every `local` element, with sep after each one: a:t for slides, text:p for OpenDocument. A non-empty
// para names the element that ends a paragraph, which writes a newline after the runs before it (a:p).
// With cells set, each token also records the OpenDocument table cell it sits in (see boundaryToken.odfCell).
func elementView(part string, content []byte, local string, sep byte, para string, cells bool, toks *[]boundaryToken) (*boundaryView, bool) {
	v := &boundaryView{collapse: true}
	depth := 0
	var open [][2]int // the table cells enclosing the current position, innermost last
	dec := xml.NewDecoder(bytes.NewReader(content))
	for {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		end := int(dec.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == local {
				depth++
			}
			if cells && (t.Name.Local == "table-cell" || t.Name.Local == "covered-table-cell") {
				open = append(open, [2]int{start, end})
			}
		case xml.EndElement:
			if t.Name.Local == local && depth > 0 {
				depth--
				v.addSeparator(sep)
			}
			if para != "" && t.Name.Local == para {
				v.addSeparator('\n')
			}
			if cells && (t.Name.Local == "table-cell" || t.Name.Local == "covered-table-cell") && len(open) > 0 {
				open = open[:len(open)-1]
			}
		case xml.CharData:
			if depth > 0 && len(t) > 0 {
				k := len(*toks)
				tk := boundaryToken{part: part, start: start, end: end, decoded: string(t)}
				if len(open) > 0 {
					c := open[len(open)-1]
					tk.odfCell = &c
				}
				*toks = append(*toks, tk)
				v.addText(k, string(t))
			}
		}
	}
	return v, true
}

// odfValueAttrRe and odfValueTypeRe find the attributes that type an OpenDocument cell and hold its value
// apart from its text.
var (
	odfValueAttrRe = regexp.MustCompile(`\soffice:(?:value|date-value|time-value|boolean-value|string-value)\s*=\s*(?:"[^"]*"|'[^']*')`)
	odfValueTypeRe = regexp.MustCompile(`(\s(?:office|calcext):value-type\s*=\s*)(?:"[^"]*"|'[^']*')`)
)

// asODFStringCell returns a table cell's start tag retyped as a string cell, without the attributes that
// hold a value apart from its text.
func asODFStringCell(tag []byte) []byte {
	out := odfValueAttrRe.ReplaceAll(tag, nil)
	return odfValueTypeRe.ReplaceAll(out, []byte(`${1}"string"`))
}

// sharedCellRe is the scanner's own test for a shared-string cell, applied to the same bytes (the
// cell's start tag), so the two agree on which cells hold an index.
var sharedCellRe = regexp.MustCompile(`\bt="s"`)

// sstEntryTagRe and sstTextTagRe are the scanner's own tests for the start tag of a shared-string entry
// and of a run of text in it, with the namespace prefix a workbook may write on every element (`<x:si>`,
// `<x:t>`): the same bytes the scanner's patterns match, so the two agree on which entries they count.
var (
	sstEntryTagRe = regexp.MustCompile(`^<(?:[\w.-]+:)?si>$`)
	sstTextTagRe  = regexp.MustCompile(`^<(?:[\w.-]+:)?t[\s>/]`)
)

// xlsxSharedStrings reads the shared-string table the way the scanner does: one entry per <si>, its
// text every <t> inside it concatenated. Only a <si> start tag with no attributes counts, with or
// without a prefix, because that is what the scanner's pattern matches, and an entry it skipped would shift every index after it.
func xlsxSharedStrings(content []byte) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inSI, inT := false, 0
	dec := xml.NewDecoder(bytes.NewReader(content))
	for {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		end := int(dec.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			switch {
			case t.Name.Local == "si" && sstEntryTagRe.Match(content[start:end]):
				inSI, inT = true, 0
				cur.Reset()
			case t.Name.Local == "t" && inSI && sstTextTagRe.Match(content[start:end]):
				inT++
			}
		case xml.EndElement:
			switch {
			case t.Name.Local == "t" && inT > 0:
				inT--
			case t.Name.Local == "si" && inSI:
				out = append(out, cur.String())
				inSI = false
			}
		case xml.CharData:
			if inSI && inT > 0 {
				cur.Write(t)
			}
		}
	}
	return out, true
}

// xlsxSheetView builds the view of one worksheet: every non-empty cell's text followed by a tab, every
// non-empty row followed by a newline. A cell's text is its <v> value -- the shared string it indexes
// when the cell is t="s" and the table is not empty, else the value itself -- or failing that the first
// <t> it holds (an inline string). That is the scanner's order of preference, cell by cell.
func xlsxSheetView(part string, content []byte, sst []string, toks *[]boundaryToken) (*boundaryView, bool) {
	v := &boundaryView{}
	type cellState struct {
		active  bool
		cell    xlsxCell
		shared  bool
		hasV    bool
		inV     bool
		vText   strings.Builder
		tCount  int
		inT     bool
		tTokens []boundaryToken
	}
	var c cellState
	rowHasText := false

	emit := func() {
		if c.hasV {
			text := c.vText.String()
			if c.shared && len(sst) > 0 {
				text = ""
				if i, err := strconv.Atoi(strings.TrimSpace(c.vText.String())); err == nil && i >= 0 && i < len(sst) {
					text = sst[i]
					c.cell.shared, c.cell.sstIdx = true, i
				}
			}
			if text == "" || c.cell.vEnd <= c.cell.vStart {
				return
			}
			k := len(*toks)
			cell := c.cell
			*toks = append(*toks, boundaryToken{part: part, start: cell.tagStart, end: cell.vEnd, decoded: text, cell: &cell})
			v.addText(k, text)
			v.addSeparator('\t')
			rowHasText = true
			return
		}
		wrote := false
		for _, tk := range c.tTokens {
			if tk.decoded == "" {
				continue
			}
			k := len(*toks)
			*toks = append(*toks, tk)
			v.addText(k, tk.decoded)
			wrote = true
		}
		if wrote {
			v.addSeparator('\t')
			rowHasText = true
		}
	}

	dec := xml.NewDecoder(bytes.NewReader(content))
	for {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		end := int(dec.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "row":
				rowHasText = false
			case "c":
				c = cellState{active: true, shared: sharedCellRe.Match(content[start:end])}
				c.cell.tagStart, c.cell.tagEnd = start, end
			case "v":
				if c.active && !c.hasV {
					c.hasV, c.inV = true, true
					c.cell.vStart = start
				}
			case "f":
				if c.active {
					c.cell.formula = true
				}
			case "t":
				if c.active {
					c.tCount++
					c.inT = c.tCount == 1
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				if c.inV {
					c.inV = false
					c.cell.vEnd = end
				}
			case "t":
				c.inT = false
			case "c":
				if c.active {
					emit()
					c = cellState{}
				}
			case "row":
				if rowHasText {
					v.addSeparator('\n')
				}
				rowHasText = false
			}
		case xml.CharData:
			if c.inV {
				c.vText.Write(t)
			}
			if c.inT && len(t) > 0 {
				c.tTokens = append(c.tTokens, boundaryToken{part: part, start: start, end: end, decoded: string(t)})
			}
		}
	}
	return v, true
}

// cellTypeAttrRe finds a cell's own t attribute (not a prefixed one) in its start tag.
var cellTypeAttrRe = regexp.MustCompile(`(\s)t\s*=\s*("[^"]*"|'[^']*')`)

// withCellType returns a <c ...> start tag with its t attribute set to typ, added if it had none.
func withCellType(tag []byte, typ string) []byte {
	out := make([]byte, 0, len(tag)+16)
	if loc := cellTypeAttrRe.FindSubmatchIndex(tag); loc != nil {
		out = append(out, tag[:loc[4]]...)
		out = append(out, '"')
		out = append(out, typ...)
		out = append(out, '"')
		return append(out, tag[loc[5]:]...)
	}
	end := len(tag) - 1 // a start tag with children ends in '>'
	out = append(out, tag[:end]...)
	out = append(out, ` t="`...)
	out = append(out, typ...)
	out = append(out, '"')
	return append(out, tag[end:]...)
}

// tagPrefix returns the namespace prefix of the element a start tag opens, with its colon (`x:` for
// `<x:c r="A1">`), or "" for an unprefixed one. An element the redactor writes into a prefixed part
// takes the prefix of the element it sits in, since the part binds no default namespace.
func tagPrefix(tag []byte) string {
	name := tag
	if len(name) > 0 && name[0] == '<' {
		name = name[1:]
	}
	for i, ch := range name {
		if ch == ':' {
			return string(name[:i+1])
		}
		if ch == '>' || ch == '/' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			break
		}
	}
	return ""
}

// rewriteXLSXCell returns the bytes replacing [tagStart,vEnd) of a cell whose text becomes text.
func rewriteXLSXCell(content []byte, c *xlsxCell, text string) []byte {
	var b bytes.Buffer
	b.Grow(c.vEnd - c.tagStart + len(text) + 48)
	pfx := tagPrefix(content[c.tagStart:c.tagEnd])
	if c.formula {
		b.Write(withCellType(content[c.tagStart:c.tagEnd], "str"))
		b.Write(content[c.tagEnd:c.vStart])
		b.WriteString("<" + pfx + "v>")
		escapeCharData(&b, text)
		b.WriteString("</" + pfx + "v>")
		return b.Bytes()
	}
	b.Write(withCellType(content[c.tagStart:c.tagEnd], "inlineStr"))
	b.Write(content[c.tagEnd:c.vStart])
	b.WriteString("<" + pfx + "is><" + pfx + `t xml:space="preserve">`)
	escapeCharData(&b, text)
	b.WriteString("</" + pfx + "t></" + pfx + "is>")
	return b.Bytes()
}

// boundaryViews builds the views the scanner's reader implies for docType, over every part it reads
// with a separator. DOCX has none here: its reader joins runs inside a paragraph with nothing, which the
// run-joined rewrite already covers, and a value across its paragraph or cell joins is left to the
// refusal.
func boundaryViews(files map[string][]byte, names []string, docType OfficeDocumentType, name string) ([]*boundaryView, []boundaryToken) {
	var views []*boundaryView
	var toks []boundaryToken
	switch docType {
	case DocumentTypePPTX:
		for _, part := range names {
			lower := strings.ToLower(part)
			if !strings.HasSuffix(lower, ".xml") ||
				!(strings.HasPrefix(lower, "ppt/slides/") || strings.HasPrefix(lower, "ppt/notesslides/") ||
					strings.HasPrefix(lower, "ppt/slidemasters/")) {
				continue
			}
			if v, ok := elementView(part, files[part], "t", ' ', "p", false, &toks); ok {
				views = append(views, v)
			}
		}
	case DocumentTypeODF:
		// The scanner reads a spreadsheet's cells apart from its paragraphs and joins them with a space; a
		// text or a presentation ends every paragraph, a table cell's included, with a newline (#914).
		sep := byte('\n')
		if ext := strings.ToLower(filepath.Ext(name)); ext == ".ods" || ext == ".ots" {
			sep = ' '
		}
		for _, part := range names {
			if lower := strings.ToLower(part); lower != "content.xml" && lower != "styles.xml" {
				continue
			}
			if v, ok := elementView(part, files[part], "p", sep, "", true, &toks); ok {
				views = append(views, v)
			}
		}
	case DocumentTypeXLSX:
		var sst []string
		for _, name := range names {
			if strings.EqualFold(name, "xl/sharedStrings.xml") {
				sst, _ = xlsxSharedStrings(files[name])
				break
			}
		}
		for _, name := range names {
			lower := strings.ToLower(name)
			if !strings.HasPrefix(lower, "xl/worksheets/") || !strings.HasSuffix(lower, ".xml") {
				continue
			}
			if v, ok := xlsxSheetView(name, files[name], sst, &toks); ok {
				views = append(views, v)
			}
		}
	}
	return views, toks
}

// boundarySpanRange returns the first and last span of v touched by [a,b), or (-1,-1).
func boundarySpanRange(spans []boundarySpan, a, b int) (int, int) {
	first := sort.Search(len(spans), func(i int) bool { return spans[i].end > a })
	if first == len(spans) || spans[first].at >= b {
		return -1, -1
	}
	last := first
	for last+1 < len(spans) && spans[last+1].at < b {
		last++
	}
	return first, last
}

// boundaryPiece is the part of one occurrence that falls in one token, in that token's coordinates.
type boundaryPiece struct {
	tok    int
	lo, hi int
	with   string
}

// rewriteAcrossBoundaries rewrites every occurrence of values that the views of contents hold across a
// node boundary, and returns, per value rewritten, the parts it was rewritten in.
//
// values must be longest first, so that where two start at the same place the longer is written, as in
// every other rewrite here; occurrences never overlap (see the marker pass below). repl gives each
// value's replacement. slice allows a replacement as long as its value to be cut at the node boundaries;
// simple never is, because its token belongs whole in one node.
//
// An occurrence inside a single node is skipped: the per-node rewrite has already run, so one there is a
// value that pass chose not to write, and the residue checks own that decision.
func rewriteAcrossBoundaries(contents *OfficeZipContents, name string, docType OfficeDocumentType, values []string, repl map[string]string, slice bool) map[string][]string {
	parts, _ := rewriteAcrossBoundariesDetail(contents, name, docType, values, repl, slice)
	return parts
}

// rewriteAcrossBoundariesDetail is rewriteAcrossBoundaries, and also returns the values that a rewritten
// spreadsheet cell left in a shared string it could not settle (#1277): the caller refuses the document
// for those, because the scanner's reader cannot see an entry no cell points to.
func rewriteAcrossBoundariesDetail(contents *OfficeZipContents, name string, docType OfficeDocumentType, values []string, repl map[string]string, slice bool) (map[string][]string, []string) {
	if len(values) == 0 {
		return nil, nil
	}
	names := contents.orderedNames()
	views, toks := boundaryViews(contents.Files, names, docType, name)
	if len(views) == 0 {
		return nil, nil
	}

	subs := make(map[int][]subEdit)
	tokVals := make(map[int]map[string]bool) // shared-string cell token -> the values rewritten in it
	partsFor := make(map[string]map[string]bool)

	// One pass per view finds the occurrences of every value at once: a strings.Replacer over all of them
	// writes a marker naming the value at each occurrence, and the markers are read back with their
	// offsets. Searching value by value was O(values x view), the shape this repo keeps paying for; this is
	// one scan of each view whatever the number of values. The replacer takes the leftmost occurrence and,
	// at one position, the first value in argument order, which is the longest: occurrences never overlap.
	// A view holds decoded character data, which cannot contain NUL, so the markers are unambiguous.
	markArgs := make([]string, 0, 2*len(values))
	for i, val := range values {
		if _, ok := repl[val]; ok && val != "" {
			markArgs = append(markArgs, val, "\x00"+strconv.Itoa(i)+"\x00")
		}
	}
	if len(markArgs) == 0 {
		return nil, nil
	}
	marker := strings.NewReplacer(markArgs...)

	for _, v := range views {
		text := v.sb.String()
		marked := marker.Replace(text)
		if len(marked) == len(text) && marked == text {
			continue
		}
		at := 0 // offset in text of the start of rest
		for rest := marked; ; {
			open := strings.IndexByte(rest, 0)
			if open < 0 {
				break
			}
			at += open
			rest = rest[open+1:]
			end := strings.IndexByte(rest, 0)
			if end < 0 {
				break
			}
			idx, err := strconv.Atoi(rest[:end])
			rest = rest[end+1:]
			if err != nil || idx < 0 || idx >= len(values) {
				break
			}
			val := values[idx]
			a, b := at, at+len(val)
			at = b
			with := repl[val]

			k0, k1 := boundarySpanRange(v.spans, a, b)
			if k0 < 0 || (k0 == k1 && v.spans[k0].at <= a && b <= v.spans[k0].end) {
				continue
			}

			pieces := make([]boundaryPiece, 0, k1-k0+1)
			cut := slice && len(with) == len(val)
			for pass := 0; pass < 2; pass++ {
				pieces = pieces[:0]
				first := true
				for k := k0; k <= k1; k++ {
					s := v.spans[k]
					lo, hi := s.at, s.end
					if a > lo {
						lo = a
					}
					if b < hi {
						hi = b
					}
					if lo >= hi {
						continue
					}
					p := boundaryPiece{tok: s.tok, lo: s.dec + (lo - s.at), hi: s.dec + (hi - s.at)}
					switch {
					case cut:
						p.with = with[lo-a : hi-a]
					case first:
						p.with = with
					}
					first = false
					pieces = append(pieces, p)
				}
				if !cut {
					break
				}
				// A slice that cuts a multi-byte character is not text; give the whole replacement
				// to the first node instead.
				valid := true
				for _, p := range pieces {
					if !utf8.ValidString(p.with) {
						valid = false
						break
					}
				}
				if valid {
					break
				}
				cut = false
			}

			for _, p := range pieces {
				if p.with == toks[p.tok].decoded[p.lo:p.hi] {
					continue // a slice that keeps the node's bytes (a kept digit) needs no rewrite
				}
				subs[p.tok] = append(subs[p.tok], subEdit{lo: p.lo, hi: p.hi, with: p.with})
				if toks[p.tok].cell != nil && toks[p.tok].cell.shared {
					if tokVals[p.tok] == nil {
						tokVals[p.tok] = make(map[string]bool)
					}
					tokVals[p.tok][val] = true
				}
				if partsFor[val] == nil {
					partsFor[val] = make(map[string]bool)
				}
				partsFor[val][toks[p.tok].part] = true
			}
		}
	}
	if len(subs) == 0 {
		return nil, nil
	}

	edits := make(map[string][]spanEdit)
	retyped := make(map[string]map[int]bool) // part -> start of each ODF cell tag already retyped
	sstRewrites := make(map[int]*sstRewrite)
	order := make([]int, 0, len(subs))
	for k := range subs {
		order = append(order, k)
	}
	sort.Ints(order)
	for _, k := range order {
		t := toks[k]
		decoded := t.decoded
		list := subs[k]
		sort.Slice(list, func(i, j int) bool { return list[i].lo > list[j].lo })
		for _, e := range list {
			if e.lo < 0 || e.hi > len(decoded) || e.lo > e.hi {
				continue
			}
			decoded = decoded[:e.lo] + e.with + decoded[e.hi:]
		}
		var with []byte
		if t.cell != nil {
			with = rewriteXLSXCell(contents.Files[t.part], t.cell, decoded)
		} else {
			var buf bytes.Buffer
			escapeCharData(&buf, decoded)
			with = buf.Bytes()
		}
		edits[t.part] = append(edits[t.part], spanEdit{srcStart: t.start, srcEnd: t.end, with: with})
		if t.cell != nil && t.cell.shared && decoded != t.decoded {
			r := sstRewrites[t.cell.sstIdx]
			if r == nil {
				r = &sstRewrite{text: decoded, vals: make(map[string]bool)}
				sstRewrites[t.cell.sstIdx] = r
			}
			for v := range tokVals[k] {
				r.vals[v] = true
			}
		}
		if c := t.odfCell; c != nil && decoded != t.decoded {
			if retyped[t.part] == nil {
				retyped[t.part] = make(map[int]bool)
			}
			if !retyped[t.part][c[0]] {
				retyped[t.part][c[0]] = true
				tag := contents.Files[t.part][c[0]:c[1]]
				edits[t.part] = append(edits[t.part], spanEdit{srcStart: c[0], srcEnd: c[1], with: asODFStringCell(tag)})
			}
		}
	}
	for _, name := range names {
		if es := edits[name]; len(es) > 0 {
			contents.addFile(name, applyEdits(contents.Files[name], es))
		}
	}

	var sstLeft []string
	if docType == DocumentTypeXLSX && len(sstRewrites) > 0 {
		sstLeft = rewriteOrphanedSharedStrings(contents, names, sstRewrites)
	}

	out := make(map[string][]string, len(partsFor))
	for val, set := range partsFor {
		parts := make([]string, 0, len(set))
		for p := range set {
			parts = append(parts, p)
		}
		sort.Strings(parts)
		out[val] = parts
	}
	return out, sstLeft
}

// sstRewrite is what a rewritten shared-string cell now shows: the text its cell was given, and the
// reported values that were rewritten in it.
type sstRewrite struct {
	text string
	vals map[string]bool
}

// sheetPartPrefixes are the parts that hold cells which may point to a shared string.
var sheetPartPrefixes = []string{"xl/worksheets/", "xl/macrosheets/", "xl/dialogsheets/"}

func isSheetPart(name string) bool {
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".xml") {
		return false
	}
	for _, p := range sheetPartPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// sharedStringRefs returns which of the wanted shared-string indices some cell of content still points
// to, by the scanner's own test (a t="s" cell whose first <v> holds the index). ok is false when content
// does not tokenize, in which case nothing can be said about it.
func sharedStringRefs(content []byte, wanted map[int]*sstRewrite, into map[int]bool) bool {
	dec := xml.NewDecoder(bytes.NewReader(content))
	shared, inV, seenV := false, false, false
	var text strings.Builder
	for {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		end := int(dec.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "c":
				shared = sharedCellRe.Match(content[start:end])
				inV, seenV = false, false
				text.Reset()
			case "v":
				if shared && !seenV {
					inV, seenV = true, true
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				if inV {
					inV = false
					if i, err := strconv.Atoi(strings.TrimSpace(text.String())); err == nil {
						if _, w := wanted[i]; w {
							into[i] = true
						}
					}
				}
			case "c":
				shared = false
			}
		case xml.CharData:
			if inV {
				text.Write(t)
			}
		}
	}
}

// sharedStringSpans returns the byte range of every <si> entry the scanner counts (a <si> start
// tag without attributes, the same rule as xlsxSharedStrings), in index order.
func sharedStringSpans(content []byte) ([][2]int, bool) {
	var out [][2]int
	open := -1
	dec := xml.NewDecoder(bytes.NewReader(content))
	for {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		end := int(dec.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "si" && sstEntryTagRe.Match(content[start:end]) {
				open = start
			}
		case xml.EndElement:
			if t.Name.Local == "si" && open >= 0 {
				out = append(out, [2]int{open, end})
				open = -1
			}
		}
	}
}

// rewriteOrphanedSharedStrings settles the shared strings that boundary rewrites of spreadsheet cells
// left behind (#1277).
//
// A reported value across cells is rewritten in the cells, each becoming an inline string; the shared
// string a cell pointed to is in no node of that value, so it is still in xl/sharedStrings.xml, and the
// scanner's reader never reads it again because no cell points to it. An entry that no cell points to any
// more gets the text its cell was given, in place: the entry stays, so no index of any sheet moves. An
// entry another cell still points to keeps its text, which that cell shows and the scanner did not report
// there. An entry is rewritten whole as one plain run, so a rich-text entry's runs and its phonetic runs
// go with it; nothing shows it.
//
// It returns the reported values whose entry could not be settled and still holds its original text, for
// the caller to refuse: a sheet that does not tokenize may point to any entry, so nothing is rewritten
// then, and an entry that reads back other than as written counts as not settled.
func rewriteOrphanedSharedStrings(contents *OfficeZipContents, names []string, rewrites map[int]*sstRewrite) []string {
	sstName := ""
	for _, n := range names {
		if strings.EqualFold(n, "xl/sharedStrings.xml") {
			sstName = n
			break
		}
	}
	unsettled := func(idx map[int]bool) []string {
		set := make(map[string]bool)
		for i, r := range rewrites {
			if idx == nil || idx[i] {
				for v := range r.vals {
					set[v] = true
				}
			}
		}
		out := make([]string, 0, len(set))
		for v := range set {
			out = append(out, v)
		}
		sort.Strings(out)
		return out
	}
	if sstName == "" {
		return unsettled(nil)
	}

	referenced := make(map[int]bool)
	for _, n := range names {
		if isSheetPart(n) && !sharedStringRefs(contents.Files[n], rewrites, referenced) {
			return unsettled(nil)
		}
	}
	content := contents.Files[sstName]
	spans, ok := sharedStringSpans(content)
	if !ok {
		return unsettled(nil)
	}

	var edits []spanEdit
	want := make(map[int]string)
	for i, r := range rewrites {
		if referenced[i] {
			continue
		}
		if i < 0 || i >= len(spans) {
			continue // the scanner's table has no such entry either
		}
		var b bytes.Buffer
		pfx := tagPrefix(content[spans[i][0]:spans[i][1]])
		b.WriteString("<" + pfx + "si><" + pfx + `t xml:space="preserve">`)
		escapeCharData(&b, r.text)
		b.WriteString("</" + pfx + "t></" + pfx + "si>")
		edits = append(edits, spanEdit{srcStart: spans[i][0], srcEnd: spans[i][1], with: b.Bytes()})
		want[i] = r.text
	}
	if len(edits) == 0 {
		return nil
	}
	contents.addFile(sstName, applyEdits(content, edits))

	got, ok := xlsxSharedStrings(contents.Files[sstName])
	var bad map[int]bool
	for i, text := range want {
		if !ok || i >= len(got) || got[i] != text {
			if bad == nil {
				bad = make(map[int]bool)
			}
			bad[i] = true
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return unsettled(bad)
}

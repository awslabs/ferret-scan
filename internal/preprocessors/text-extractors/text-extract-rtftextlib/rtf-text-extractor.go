// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package textextractrtftextlib extracts the prose from a Rich Text Format document.
//
// # Why this exists
//
// An .rtf is ASCII markup, so the byte-sniffing plaintext path claimed it and handed the whole
// document — control words included — to every validator. That is not a theoretical mismatch. Measured
// at f91ad60 on a file produced by macOS `textutil`, the engine behind TextEdit and Pages:
//
//	src.html:  Employee SSN: 452-11-<b>9384</b>
//	real.rtf:  0 findings          <- reported as a successfully scanned, clean file
//	real.txt:  2 findings          <- SSN and the card number, from identical content
//
//	exit code with --fail-on-incomplete: 0
//
// A real producer splits a value across formatting runs, so the bytes reaching the validators are
//
//	Employee SSN: 452-11-\f1\b 9384
//
// and no SSN pattern can match across the control words. The tool reports the file as clean, which by
// the sink rule is a disclosure: only reported findings reach the redactor, so the value stays
// cleartext in a file the operator was told was fine.
//
// # What the issue got wrong, and why it matters for the design
//
// Issue #421 is titled "an SSN in an RTF file is reported as an unsupported type". Measured at HEAD,
// that is false in three ways, and each one changes the fix:
//
//   - `.rtf` IS scanned — `files_processed: 1, files_skipped: 0`. It is not refused, it is scanned
//     wrongly, so this is a text-extraction bug rather than a registration gap.
//   - A plain-ASCII RTF with no formatting runs reports NORMALLY. The defect needs a real producer.
//   - `.ps`/`.eps` are scanned too, contrary to the issue's note.
//
// The trigger is narrower and more common than "any RTF": any value a producer split across runs. A
// completely UNFORMATTED textutil file still loses a value, because the trailing `\` line-break escape
// alone is enough to break a match.
//
// There is a second, quieter half the issue does not mention: silent BAND DEMOTION. When the label and
// the value land on different source lines the value loses its proximity boost, so a bold textutil file
// reports SSN at MEDIUM where its decoded twin reports HIGH — and a `--confidence high` run drops it
// entirely, on a file that was nominally scanned.
//
// # What is extracted, and what is refused
//
// An allowlist by construction: this reader emits only character data from document destinations. RTF
// keeps its metadata, fonts, colours, stylesheets and embedded binaries in named destinations, and every
// one of those is skipped wholesale rather than filtered afterwards, so a construct nobody anticipated
// is dropped by default rather than reaching a validator.
//
// Deliberately NOT extracted, each measured or specified:
//
//   - `\*\pict` — an embedded image, carried as megabytes of hex. Feeding hex to the validators is the
//     documented way an image becomes a HIGH-band finding. (Note the issue's "Hazard 2" claims this
//     already happens on the plaintext path and produces findings; measured, a 302KB RTF with a 300KB
//     hex `\pict` yields exactly 1 finding — the planted SSN — and 0 false positives. The hazard is
//     real for THIS reader if it did not skip the destination, which is why it does.)
//   - `\fonttbl`, `\colortbl`, `\stylesheet`, `\listtable`, `\rsidtbl` — machine tables. Font names are
//     not prose and produce PERSON_NAME hits.
//   - `\info` — title, author, company. Deliberately left to the OFFICE METADATA path rather than
//     folded into body text, so a finding's provenance stays honest: an author name reported as
//     document body would misattribute where it came from.
//   - `\*\...` — any destination marked ignorable by the specification. The spec says a reader that
//     does not understand it must skip it, and that is exactly the safe default here.
package textextractrtftextlib

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// TextContent is the extracted prose plus what the caller needs to report coverage.
//
// Shaped to match the SVG extractor's return so processRTF can mirror processSVG: the fields the
// router carries for coverage disclosure are the same ones, and a second shape would drift.
type TextContent struct {
	// Spans maps the extracted Text back to the source bytes, for redaction. See Span.
	Spans []Span

	Text   string
	Format string

	// ExtractionWarning and ExtractionCause carry a partial or failed read to the coverage
	// report. Without them a file that could not be parsed reports zero findings with nothing
	// said, which is the silence this package exists to remove.
	ExtractionWarning string
	ExtractionCause   coverage.Cause

	// NotRTF reports that the file is NAMED .rtf but carries no RTF signature.
	//
	// A flag rather than an error, and the reason is measured on the SVG precedent: prose-only
	// extraction of a MISLABELLED file loses recall outright. #573 measured a plain text file
	// holding an SSN and an email renamed to .svg — 2 findings through the plaintext path, 0 once
	// the name routed it to a prose-only reader. Recovering precision on real documents must not
	// cost recall on a renamed one, so the caller reads the file as the text it is instead.
	NotRTF bool
}

// Span maps a run of extracted text back to the source bytes it came from.
//
// It exists so a value the producer SPLIT across formatting runs can still be redacted. macOS textutil
// writes `452-11-9384` as `452-11-\f1\b 9384`, so the extractor reassembles it and the value is
// reported — but the reassembled form occurs nowhere in the file, and a byte substitution finds nothing
// to replace. Before this map, redaction of such a file was refused outright rather than done wrong.
//
// Half-open on both sides: [OutStart, OutEnd) in the extracted text corresponds to
// [SrcStart, SrcEnd) in the original RTF.
type Span struct {
	OutStart, OutEnd int
	SrcStart, SrcEnd int
}

// SourceRanges returns the source byte ranges covering [outStart, outEnd) of the extracted text, in
// order, clipped to the requested window.
//
// Returns nil when the window is not fully covered — a caller must be able to tell "here are the bytes
// to rewrite" from "part of this value came from somewhere I cannot point at", because rewriting a
// partially-mapped value would leave some of it behind. That is the failure this whole map exists to
// avoid, so it is reported rather than approximated.
func SourceRanges(spans []Span, outStart, outEnd int) [][2]int {
	if outEnd <= outStart {
		return nil
	}
	var ranges [][2]int
	covered := outStart
	for _, sp := range spans {
		if sp.OutEnd <= outStart || sp.OutStart >= outEnd {
			continue
		}
		if sp.OutStart > covered {
			return nil // a gap: something in this window came from no recorded source range
		}
		// Clip the span to the requested window, in output coordinates, then map to source.
		lo, hi := sp.OutStart, sp.OutEnd
		if lo < outStart {
			lo = outStart
		}
		if hi > outEnd {
			hi = outEnd
		}
		// Only a span whose output and source lengths agree can be offset arithmetically. A \uN escape
		// emits one rune from many source bytes, so its length differs and it is taken WHOLE rather
		// than sliced — slicing it would compute a source offset inside a control word.
		if sp.OutEnd-sp.OutStart == sp.SrcEnd-sp.SrcStart {
			ranges = append(ranges, [2]int{sp.SrcStart + (lo - sp.OutStart), sp.SrcStart + (hi - sp.OutStart)})
		} else {
			ranges = append(ranges, [2]int{sp.SrcStart, sp.SrcEnd})
		}
		covered = sp.OutEnd
		if covered >= outEnd {
			break
		}
	}
	if covered < outEnd {
		return nil
	}
	return ranges
}

// shiftSpans re-bases output offsets after TrimSpace and drops what falls outside the trimmed text.
//
// Clipping a span has to move BOTH ends of the mapping. Trimming three leading spaces off a span means
// its source range starts three bytes later too — adjusting only the output offset leaves the map
// silently off by the trimmed width, which is exactly the off-by-N a document with no leading
// whitespace would never reveal. Measured before the fix: a value's mapped source came back as
// "  Leading space then SSN: 452-11-9384" instead of "452-11-9384".
//
// A span that needs clipping but is NOT length-preserving is DROPPED rather than guessed at: its output
// and source lengths differ (an escape), so there is no per-byte correspondence to clip along. Dropping
// it makes SourceRanges refuse any window covering it, which is the safe direction.
func shiftSpans(spans []Span, lead, trimmedLen int) []Span {
	out := spans[:0]
	for _, sp := range spans {
		sp.OutStart -= lead
		sp.OutEnd -= lead
		if sp.OutEnd <= 0 || sp.OutStart >= trimmedLen {
			continue
		}
		oneToOne := sp.OutEnd-sp.OutStart == sp.SrcEnd-sp.SrcStart
		if sp.OutStart < 0 {
			if !oneToOne {
				continue
			}
			sp.SrcStart += -sp.OutStart
			sp.OutStart = 0
		}
		if sp.OutEnd > trimmedLen {
			if !oneToOne {
				continue
			}
			sp.SrcEnd -= sp.OutEnd - trimmedLen
			sp.OutEnd = trimmedLen
		}
		if sp.OutStart >= sp.OutEnd || sp.SrcStart >= sp.SrcEnd {
			continue
		}
		out = append(out, sp)
	}
	return out
}

// maxRTFBytes bounds the input this reader will parse.
//
// 64MB. RTF is a text format and a document of prose does not approach this; a file that does is
// carrying embedded binaries, which are skipped rather than parsed, so the cap protects the parser
// rather than the caller's patience. Refused loudly — a silent truncation would report partial
// coverage as complete, which is the failure this whole package exists to remove.
const maxRTFBytes = 64 << 20

// skippedDestinations are the control words whose entire group is discarded.
//
// Matched on the destination NAME at the point it opens, not by scanning for the word anywhere, so a
// document whose prose happens to contain "pict" is unaffected.
var skippedDestinations = map[string]bool{
	"fonttbl": true, "colortbl": true, "stylesheet": true, "listtable": true,
	"listoverridetable": true, "rsidtbl": true, "generator": true, "info": true,
	"pict": true, "object": true, "objdata": true, "datafield": true,
	"themedata": true, "colorschememapping": true, "latentstyles": true,
	"datastore": true, "mmathPr": true, "template": true, "xmlnstbl": true,
	"filetbl": true, "revtbl": true, "protusertbl": true, "upr": true,
	"bkmkstart": true, "bkmkend": true, "fldinst": true,
	// sp is a shape property ({\sp{\sn name}{\sv value}}): read only by the every-group mode.
	"sp": true,
}

// everyGroupSkipped are the destinations the every-group mode (ExtractEveryGroup) still skips: pictures,
// embedded objects and the other groups whose content is hex or binary data, not character data.
var everyGroupSkipped = map[string]bool{
	"pict": true, "object": true, "objdata": true, "datafield": true, "themedata": true,
	"colorschememapping": true, "datastore": true, "blipuid": true, "wgrffmtfilter": true, "panose": true,
}

// readThrough are the destinations marked \* that this reader reads although the specification lets a
// reader skip them: a shape (its text is the text box, #1270) and a comment.
var readThrough = map[string]bool{"shpinst": true, "annotation": true}

// generatedFields are the fields whose result is text the producer generated (a page number, a date, a
// table of contents that repeats the headings of the body), so it is not read (#1270).
var generatedFields = map[string]bool{
	"PAGE": true, "NUMPAGES": true, "SECTIONPAGES": true, "PAGEREF": true, "DATE": true, "TIME": true,
	"CREATEDATE": true, "SAVEDATE": true, "PRINTDATE": true, "EDITTIME": true, "TOC": true,
}

// frame is a group the reader keeps a note about until its '}': a field (drop says whether its result
// is generated text), a shape (read says that its \shpinst was read, so its Word 95 copy \shprslt is
// not), or a block (a comment or the text of a shape, which are set off from the text around them).
type frame struct {
	depth int
	kind  byte // 'f' field, 's' shape, 'b' block
	flag  bool
}

// maxFrames bounds the notes kept. Groups nested deeper keep none, which reads their text as a plain
// group would be read.
const maxFrames = 1024

// breakingWords are control words that end a run of text and therefore emit whitespace.
//
// This is the half that fixes the defect. A producer writes `452-11-\f1\b 9384`, and the naive repair
// — deleting control words — would join the digits into `452-11-9384`, which is right here but wrong in
// general: `\par` and `\cell` separate genuinely different fields, and joining them across a table row
// would fabricate values that appear nowhere in the document. So a word that means "same run, different
// formatting" is dropped and a word that means "new paragraph, cell or line" emits a separator.
//
// Getting this backwards in either direction is a defect: drop too much and adjacent fields fuse into a
// value nobody wrote; separate too much and the split value this package exists to reassemble stays
// split.
//
// \tab is not among them: it is a tab, read as the tab character, as the .docx reader reads <w:tab/>
// and as the specification asks ("A tab (character value 9) should be treated as a \tab control
// word"). As a line break it put a label and its value on two lines, and the value lost the label's
// boost: `Employee SSN:\tab ` and a number gave SSN 60 MEDIUM where the .docx and .txt twins gave 100
// HIGH (#1276). It is mapped to its control word (see parse). A cell still ends a line, as a cell's
// paragraph does in the .docx reader.
var breakingWords = map[string]bool{
	"par": true, "line": true, "cell": true, "row": true, "sect": true, "page": true,
	"nestcell": true, "nestrow": true, "lastrow": true,
	"column": true, "softline": true, "softpage": true, "pard": true, "sectd": true,
	"trowd": true, "intbl": true, "plain": true, "header": true, "footer": true,
}

// paragraphWords are the words that end a paragraph, a row or a section. Inside a destination whose
// content never holds one (a font table, a style sheet, the document properties, a picture), one of
// them shows that the destination was not closed where it was meant to end (#1264). See parse.
var paragraphWords = map[string]bool{
	"par": true, "pard": true, "sect": true, "sectd": true, "row": true, "cell": true, "page": true, "line": true,
}

// holdsParagraphs are the skipped destinations whose content can hold a paragraph mark: a field's
// result, an object's result and the \upr pair of a Unicode and an ANSI rendering. A group marked \*
// can be anything, so it is never read on from either.
var holdsParagraphs = map[string]bool{"fldrslt": true, "object": true, "upr": true, "*": true}

// groupState is the formatting state the reader needs, saved at '{' and restored at its '}', as the
// specification scopes it: \ucN, the number of fallback characters after a \uN ("On exiting the group,
// the previous \uc value is restored"), and the current font, whose character set decides what a \'hh
// byte is. One value for the whole file made a group that set \uc2 delete a character after every
// later \uN of the body, so a space after an accented letter vanished and two words joined (#1276).
type groupState struct {
	uc   int
	font int
}

// maxGroupStates bounds the saved states. Groups nested deeper than this keep the state of the group
// at this depth, which is wrong only for a file no producer writes, and the skip and the end-of-input
// check still count every group. Without a bound, a file of nothing but '{' would hold one saved state
// per byte.
const maxGroupStates = 1024

// maxFonts bounds the font table this reader keeps. Word writes a few hundred fonts at most; a font past
// the bound reads in the document's code page.
const maxFonts = 4096

// ExtractText reads filePath and returns its prose.
func ExtractText(filePath string) (*TextContent, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", filePath, err)
	}
	if info.Size() > maxRTFBytes {
		return tooLarge(fmt.Sprintf("rtf file too large to parse: %d bytes exceeds %d", info.Size(), maxRTFBytes))
	}
	data, err := os.ReadFile(filePath) // #nosec G304 -- a path the caller already resolved and stat'd
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filePath, err)
	}
	return ExtractFromBytes(filePath, data)
}

// ExtractFromBytes extracts prose from RTF bytes already in memory, for embedded parts.
func ExtractFromBytes(name string, data []byte) (*TextContent, error) {
	if len(data) > maxRTFBytes {
		return tooLarge(fmt.Sprintf("rtf content too large to parse: %d bytes exceeds %d", len(data), maxRTFBytes))
	}
	if !HasSignature(data) {
		// Reported, not refused. See TextContent.NotRTF.
		return &TextContent{NotRTF: true}, nil
	}
	return extractFromBytes(data, false), nil
}

// ExtractEveryGroup reads the character data of every group of an RTF document except a picture, an
// embedded object and the other hex or binary data: field instructions, the Word 95 copy of a text
// box, the properties, the font table and the style sheet included (#1270). It is for a check that a
// value is gone from a document, which has to look where the scan does not. A document that is not
// RTF gives an empty text.
func ExtractEveryGroup(data []byte) string {
	if len(data) > maxRTFBytes || !HasSignature(data) {
		return ""
	}
	return extractFromBytes(data, true).Text
}

func extractFromBytes(data []byte, every bool) *TextContent {
	out, warnings, spans := parse(string(data), every)
	tc := &TextContent{Text: out, Format: "Rich Text Format", Spans: spans}
	if len(warnings) > 0 {
		tc.ExtractionWarning = strings.Join(warnings, "; ")
		tc.ExtractionCause = coverage.CauseCutShort
	}
	return tc
}

// HasSignature reports whether data begins with the signature the specification requires, `{\rtf`,
// optionally behind a UTF-8 BOM.
//
// Checked on the BYTES rather than trusting the extension. A file named .rtf without it is not parsed
// as RTF: ExtractFromBytes returns NotRTF, and the caller reads the file as text, as the plain-text reader
// does, instead of handing back empty text, which would read as "scanned, nothing found".
//
// Exported because the router decides on the same answer (#1252). It reads at most the first 8 bytes,
// so the router can ask it about the 512-byte prefix it reads for its text sniff, and the two cannot
// disagree about which file is RTF.
func HasSignature(data []byte) bool {
	const sig = `{\rtf`
	if len(data) < len(sig) {
		return false
	}
	// Tolerate a UTF-8 BOM, which some producers emit ahead of the signature.
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	// Compared on the first len(sig) bytes only. strings.HasPrefix(string(data), sig) converted the
	// whole input, which for a document near maxRTFBytes is a copy of the file per call.
	return len(data) >= len(sig) && string(data[:len(sig)]) == sig
}

// parse walks the document once, emitting character data from document destinations only.
//
// Single pass, O(n) in the input, with a bounded group stack. The validators downstream have been
// audited for quadratic behaviour and an extractor that rescanned per group would reintroduce it.
//
// One exception, and only for a file that is not well formed. A skipped group whose '}' is missing
// (deleted by a hand edit, or eaten by a \binN count that is too small) skips until the document's
// last '}', and the whole body after it is lost (#1264). Such a file ends with a group still open, and
// a paragraph mark inside a destination that cannot hold one shows where the group was meant to end.
// So when the first pass ends with a group open and saw such a mark, a second pass reads on from the
// mark. A well-formed file closes every group and is read once, exactly as before.
func parse(s string, every bool) (string, []string, []Span) {
	text, warnings, spans, retry := parseOnce(s, false, every)
	if retry {
		text, warnings, spans, _ = parseOnce(s, true, every)
	}
	return text, warnings, spans
}

// parseOnce is one pass of parse. With readOn, a paragraph mark inside a skipped destination that
// cannot hold one ends the skip. retry reports that the input ends with a group open and that such a
// mark was seen, so a pass with readOn would read text this one skipped.
func parseOnce(s string, readOn, every bool) (text string, warnings []string, spans []Span, retry bool) {
	var (
		out       strings.Builder
		depth     int
		skipDepth = -1 // depth at which the current skipped destination opened; -1 = not skipping
		// skipWord names the skipped destination ("*" for a group marked ignorable), so a paragraph
		// mark inside it can be judged and the font table can be read.
		skipWord string
		i        int
		// cur is the state of the group being read; saved holds the states of the groups around it.
		cur          = groupState{uc: 1, font: -1}
		saved        []groupState
		pendingBreak bool
		// overran records that a \bin blob ran past the end of the input, which skipBinary has
		// already disclosed.
		overran bool
		// The code pages \'hh bytes are decoded in: the document's, from \ansicpgN, and each font's,
		// from its \fcharsetN or \cpgN in the font table. deff is the default font (\deffN), which
		// \plain returns to; defining is the font table entry being read.
		docPage  = windows1252
		fonts    map[int]codePage
		deff     = -1
		defining = -1
		markSeen bool // a paragraph mark inside a skipped destination that cannot hold one
		readOnAt bool // this pass read on from such a mark
		// frames are the notes about the fields, shapes and blocks being read (see frame).
		frames []frame
		// fontDepth is the depth of the font table when the every-group mode reads it, else -1.
		fontDepth = -1
	)
	out.Grow(len(s) / 2)

	// spans map runs of extracted output back to the source bytes they came from, so a redactor can
	// find a value in the ORIGINAL markup even when the producer split it across formatting runs.
	// Without this a reassembled value occurs nowhere literally and cannot be substituted -- which is
	// why redaction of such a file was refused outright rather than done wrong.
	//
	// Recorded per RUN rather than per byte: adjacent emits that are contiguous in both the output and
	// the source extend the previous span instead of appending, so the slice is proportional to the
	// number of formatting runs rather than to the document size. A newline inserted for pendingBreak
	// belongs to no source range and is attributed to the emit that triggered it, which is harmless
	// because a redactor only ever looks up ranges inside a matched value and a match never begins
	// with the separator.

	flush := func() {
		if pendingBreak {
			// The separator is DELIBERATELY not recorded. It corresponds to a control word
			// (\par, \cell, ...), not to content, so there are no source bytes a redactor could
			// overwrite with part of a value. Leaving it unmapped makes SourceRanges refuse any window
			// that crosses a paragraph break — which is correct: a value spanning one cannot be
			// substituted in place, and refusing beats rewriting the wrong bytes.
			out.WriteByte('\n')
			pendingBreak = false
		}
	}

	emit := func(str string, srcStart, srcEnd int) {
		if str == "" {
			return
		}
		flush()
		start := out.Len()
		out.WriteString(str)
		if srcEnd <= srcStart {
			// No source bytes to point at. Recorded as nothing rather than as an empty range, so the
			// gap is visible to SourceRanges instead of being an invalid span.
			return
		}
		// Merge only when BOTH sides are length-preserving, so every merged span keeps
		// OutEnd-OutStart == SrcEnd-SrcStart and can therefore be sliced by offset arithmetic. An
		// escape (\'hh emits one byte from four, \uN one rune from several) is never merged: doing so
		// produced spans whose output was "-11" while their source was "11", and slicing those computes
		// an offset inside a control word.
		oneToOne := len(str) == srcEnd-srcStart
		if n := len(spans); oneToOne && n > 0 &&
			spans[n-1].OutEnd == start && spans[n-1].SrcEnd == srcStart &&
			spans[n-1].OutEnd-spans[n-1].OutStart == spans[n-1].SrcEnd-spans[n-1].SrcStart {
			spans[n-1].OutEnd = out.Len()
			spans[n-1].SrcEnd = srcEnd
			return
		}
		spans = append(spans, Span{OutStart: start, OutEnd: out.Len(), SrcStart: srcStart, SrcEnd: srcEnd})
	}

	// pageOf is the code page a \'hh byte is in: the current font's, else the document's.
	pageOf := func() codePage {
		if cp, ok := fonts[cur.font]; ok {
			return cp
		}
		return docPage
	}

	// fontTable reads one control word of the font table: \fN opens an entry, and \fcharsetN or \cpgN
	// gives the entry's code page. Only a code page other than the document's is kept.
	fontTable := func(word, param string) {
		v, err := strconv.Atoi(param)
		if err != nil {
			return
		}
		cpNum := 0
		switch word {
		case "f":
			defining = v
			return
		case "fcharset":
			cpNum = charsetCodePages[v]
		case "cpg":
			cpNum = v
		default:
			return
		}
		cp, known := pageNumbered(cpNum)
		if defining < 0 || !known {
			return
		}
		if fonts == nil {
			fonts = map[int]codePage{}
		}
		if _, ok := fonts[defining]; ok || len(fonts) < maxFonts {
			fonts[defining] = cp
		}
	}

	// push notes a group, up to the bound.
	push := func(f frame) {
		if len(frames) < maxFrames {
			frames = append(frames, f)
		}
	}

	// noteInstruction reads the first word of the field instruction that starts at j and notes, on the
	// field it belongs to, whether its result is generated text.
	noteInstruction := func(s string, j int) {
		if n := len(frames); n > 0 && frames[n-1].kind == 'f' && frames[n-1].depth == depth-1 {
			frames[n-1].flag = generatedFields[instructionWord(s, j)]
		}
	}

	for i < len(s) {
		c := s[i]

		switch c {
		case '{':
			depth++
			if depth <= maxGroupStates {
				saved = append(saved, cur)
			}
			i++
			continue
		case '}':
			if skipDepth >= 0 && depth == skipDepth {
				skipDepth = -1
			}
			if fontDepth == depth {
				fontDepth = -1
			}
			for n := len(frames); n > 0 && frames[n-1].depth >= depth; n-- {
				if frames[n-1].kind == 'b' && frames[n-1].depth == depth {
					pendingBreak = true // the end of a comment or of a text box
				}
				frames = frames[:n-1]
			}
			if depth > 0 {
				if depth <= maxGroupStates && len(saved) > 0 {
					cur = saved[len(saved)-1]
					saved = saved[:len(saved)-1]
				}
				depth--
			}
			i++
			continue
		case '\\':
			// The escape's own start, captured BEFORE i advances. The emit sites below need the
			// source range the escape OCCUPIES ([escStart, next)), and i is already past it by then --
			// passing i gave every escape an empty range, so its span was dropped and any value
			// containing one became unmappable and therefore unredactable.
			escStart := i
			word, param, hasParam, next := readControl(s, i)
			i = next

			// \binN is stepped over by its declared length in EVERY group, a skipped destination
			// included. Its bytes are binary and may hold braces and backslashes: read one by one
			// inside a skipped \pict, a '}' among them closed the group early and the rest of the
			// picture's bytes were emitted as prose (#1197).
			if word == "bin" {
				disclosed := len(warnings)
				i, warnings = skipBinary(s, i, param, hasParam, warnings)
				overran = overran || len(warnings) > disclosed
				continue
			}

			if fontDepth >= 0 && hasParam {
				fontTable(word, param)
			}

			if skipDepth >= 0 {
				// The font table is skipped, but read: its entries say which code page a font's
				// bytes are in.
				if skipWord == "fonttbl" && hasParam {
					fontTable(word, param)
				}
				if word == "fldinst" && !every {
					noteInstruction(s, next)
				}
				// A paragraph mark inside a destination that cannot hold one: the destination was
				// not closed where it was meant to end (#1264). The first pass notes it; a second
				// pass, run only when the input ends with a group open, reads on from here.
				if !paragraphWords[word] || holdsParagraphs[skipWord] {
					continue
				}
				if !readOn {
					markSeen = true
					continue
				}
				skipDepth, readOnAt = -1, true
			}

			switch {
			case isIgnorableMarker(s, next-1) && readsThrough(s, next, every):
				// A group marked \* that this reader reads (a shape, a comment) or, in the every-group
				// mode, any group but a picture and the like: its words are read as they come.
			case isIgnorableMarker(s, next-1):
				// \* marks the NEXT destination ignorable. The specification says a reader that
				// does not understand a destination must skip it, so this is the safe default and
				// the property that makes the allowlist hold: a construct nobody anticipated is
				// dropped rather than reaching a validator.
				//
				// Measured need: macOS textutil emits {\*\expandedcolortbl;;}, which is in no
				// vocabulary here, and without this its semicolons leaked into the extracted text.
				skipDepth, skipWord = depth, "*"
			case word == "" && param == "":
				// A control symbol: a literal \\ \{ \}, an escaped newline, or a character.
				if next-1 < len(s) {
					switch sym := s[next-1]; sym {
					case '\\', '{', '}':
						emit(string(sym), escStart, next)
					case '\n', '\r':
						pendingBreak = true
					default:
						emit(specialSymbol(sym), escStart, next)
					}
				}
			case word == "'":
				// \'hh — a byte in the code page of the current font, else of the document. Two hex
				// digits or it stands for nothing (readControl). In a double-byte code page a lead
				// byte and the byte after it are one character, and both are its source.
				if len(param) != 2 {
					break
				}
				v, err := strconv.ParseUint(param, 16, 8)
				if err != nil {
					break
				}
				cp, b := pageOf(), byte(v)
				if cp.isLead(b) {
					if trail, end, ok := dbcsTrail(s, next); ok && isTrail(trail) {
						i = end
					}
					emit("\uFFFD", escStart, i) // see pageNumbered
					break
				}
				if r, ok := cp.decodeByte(b); ok {
					emit(noBreakAsSpace(r), escStart, next)
				}
			case word == "u":
				// \uNNNN — a Unicode scalar, optionally negative as a signed 16-bit value, followed by
				// \ucN fallback characters for readers that do not know it. The span covers the
				// fallback too, so a redaction removes it with the value: it was left after the marker
				// (`[PERSON-NAME-REDACTED]\'e9`), and a value written whole in \uN escapes left its
				// whole fallback spelling (#1276).
				end := skipUnicodeFallback(s, i, cur.uc)
				if v, err := strconv.ParseInt(param, 10, 32); err == nil {
					r := rune(v)
					if v < 0 {
						r = rune(uint16(v))
					}
					if utf16.IsSurrogate(r) {
						r = 0xFFFD
					}
					emit(noBreakAsSpace(r), escStart, end)
				}
				i = end
			case word == "uc":
				if v, err := strconv.Atoi(param); err == nil && v >= 0 {
					cur.uc = v
				}
			case word == "tab":
				// A tab, with a span over its control word and its delimiter, as the special
				// characters have. Unlike a line break it can sit inside a reported value, since the
				// checks match across white space: a first name, \tab and a last name are one
				// PERSON_NAME, as in the .docx and .txt twins. Unmapped, that value's window had a gap,
				// the redactor could not place it, and the whole file was refused (#1276).
				emit("\t", escStart, next)
			case specialWords[word] != "":
				emit(specialWords[word], escStart, next)
			case word == "f" || word == "deff":
				if v, err := strconv.Atoi(param); err == nil {
					cur.font = v
					if word == "deff" {
						deff = v
					}
				}
			case word == "ansicpg":
				if v, err := strconv.Atoi(param); err == nil {
					if cp, ok := pageNumbered(v); ok {
						docPage = cp
					}
				}
			case every && word == "fonttbl":
				fontDepth, defining = depth, -1
			case word == "fldinst" && !every:
				noteInstruction(s, next)
				skipDepth, skipWord, defining = depth, word, -1
			case (!every && skippedDestinations[word]) || (every && everyGroupSkipped[word]):
				// Skip this destination and everything nested in it.
				skipDepth, skipWord, defining = depth, word, -1
			case !every && word == "field":
				push(frame{depth: depth, kind: 'f'})
			case !every && word == "shp":
				push(frame{depth: depth, kind: 's'})
			case !every && word == "shpinst":
				if n := len(frames); n > 0 && frames[n-1].kind == 's' && frames[n-1].depth == depth-1 {
					frames[n-1].flag = true
				}
			case !every && word == "shprslt":
				// The Word 6 and 95 copy of a shape whose text was read from \shptxt: reading it too
				// reported the text twice.
				if n := len(frames); n > 0 && frames[n-1].kind == 's' && frames[n-1].depth == depth-1 && frames[n-1].flag {
					skipDepth, skipWord = depth, word
				}
			case !every && word == "fldrslt":
				if n := len(frames); n > 0 && frames[n-1].kind == 'f' && frames[n-1].depth == depth-1 && frames[n-1].flag {
					skipDepth, skipWord = depth, word // generated text: a page number, a date, a table of contents
				}
			case word == "shptxt" || word == "annotation":
				// The text of a text box and of a comment is set off from the text around it.
				push(frame{depth: depth, kind: 'b'})
				pendingBreak = true
			case breakingWords[word]:
				if word == "plain" {
					cur.font = deff // \plain returns to the default character formatting
				}
				pendingBreak = true
			}
			continue
		}

		if skipDepth >= 0 {
			i++
			continue
		}

		switch {
		case c == '\r' || c == '\n':
			// Raw newlines in the markup are formatting, not content. The specification says to
			// ignore them; a producer wraps mid-value, which is one of the ways a value gets split.
			i++
			continue
		case c < 0x80:
			emit(string(c), i, i+1)
			i++
		default:
			// A byte above 0x7F written as itself rather than as \'hh, which some producers do: the
			// same byte, in the same code page. In a double-byte code page the byte after a lead byte
			// is its trail byte whatever it is, a brace or a backslash included, as LibreOffice reads
			// it (its fdo#79384 test file writes Shift-JIS text this way).
			cp, end := pageOf(), i+1
			if cp.isLead(c) {
				if end < len(s) && isTrail(s[end]) {
					end++
				}
				emit("\uFFFD", i, end)
			} else if r, ok := cp.decodeByte(c); ok {
				emit(noBreakAsSpace(r), i, end)
			}
			i = end
		}
	}

	// A file that ends inside a group was cut short or lost a '}' (#1264). Measured before this, with a
	// number after a skipped group whose '}' was missing: the whole body after the group was skipped,
	// no finding, exit 0, also under --fail-on-incomplete, and nothing said. A well-formed document
	// closes every group, so this cannot fire on one. A blob that ran past the end of the input is
	// already disclosed by skipBinary.
	switch {
	case overran || depth == 0:
	case skipDepth >= 0:
		// Still inside a skipped group: everything after it opened was skipped with it. It is what a
		// wrong \binN count leaves when the raw bytes after it hold an unmatched '{', and what a file
		// cut off inside a picture leaves (#1252).
		warnings = append(warnings, fmt.Sprintf(
			"rtf: a group the reader skips (a picture, a font table or the like) is not closed before the end of the file, "+
				"which ends inside %d group(s): it was cut short or a '}' is missing, and the text after that group opened was not read",
			depth))
	case readOnAt:
		warnings = append(warnings, fmt.Sprintf(
			"rtf: the file ends inside %d group(s): a '}' is missing, and a group the reader skips held a paragraph mark; "+
				"the text from that mark on was read, and other text after a skipped group may not have been", depth))
	default:
		warnings = append(warnings, fmt.Sprintf(
			"rtf: the file ends inside %d group(s): it was cut short or a '}' is missing, and text after a group the reader "+
				"skips may not have been read", depth))
	}
	retry = !readOn && depth > 0 && markSeen && !overran

	// TrimSpace shifts every output offset, so the map has to be corrected for it or a redactor would
	// substitute at the wrong place. Computed from the raw string rather than assumed to be zero.
	raw := out.String()
	trimmed := strings.TrimSpace(raw)
	lead := strings.Index(raw, trimmed)
	if trimmed == "" {
		lead = 0
	}
	spans = shiftSpans(spans, lead, len(trimmed))

	return trimmed, warnings, spans, retry
}

// readsThrough reports whether the group marked \* whose destination word starts at j is read: a shape
// or a comment, and in the every-group mode every group but the ones of everyGroupSkipped.
func readsThrough(s string, j int, every bool) bool {
	if j >= len(s) || s[j] != '\\' {
		return every
	}
	word, _, _, _ := readControl(s, j)
	if every {
		return !everyGroupSkipped[word]
	}
	return readThrough[word]
}

// instructionWord returns the first word of the field instruction that starts at j, upper case: the
// name of the field type (PAGE, HYPERLINK, MERGEFIELD). Control words, groups and white space before it
// are passed over. It reads at most a few hundred bytes.
func instructionWord(s string, j int) string {
	end := j + 512
	if end > len(s) {
		end = len(s)
	}
	for j < end {
		switch c := s[j]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '{':
			j++
		case c == '}':
			return ""
		case c == '\\':
			_, _, _, next := readControl(s, j)
			j = next
		default:
			k := j
			for k < end && s[k] != ' ' && s[k] != '\\' && s[k] != '{' && s[k] != '}' && s[k] != '\r' && s[k] != '\n' {
				k++
			}
			return strings.ToUpper(s[j:k])
		}
	}
	return ""
}

// dbcsTrail returns the trail byte of a double-byte character whose lead byte was a \'hh ending at
// j: the next \'hh, the byte of a literal escape \\ \{ \}, or a plain byte (a trail byte can be ASCII),
// with the index past it.
func dbcsTrail(s string, j int) (trail byte, end int, ok bool) {
	if j >= len(s) {
		return 0, j, false
	}
	switch c := s[j]; {
	case c == '\\' && j+1 < len(s):
		switch d := s[j+1]; d {
		case '\\', '{', '}':
			return d, j + 2, true
		case '\'':
			if j+3 < len(s) && isHex(s[j+2]) && isHex(s[j+3]) {
				v, err := strconv.ParseUint(s[j+2:j+4], 16, 8)
				return byte(v), j + 4, err == nil
			}
		}
		return 0, j, false
	case c == '{' || c == '}' || c == '\\' || c == '\r' || c == '\n':
		return 0, j, false
	default:
		return c, j + 1, true
	}
}

// readControl parses one control word or symbol starting at the backslash.
//
// Returns the word, its parameter, whether a parameter was present, and the index just past the
// sequence including the single optional space delimiter the specification allows.
func readControl(s string, i int) (word, param string, hasParam bool, next int) {
	i++ // consume the backslash
	if i >= len(s) {
		return "", "", false, i
	}

	c := s[i]
	if c == '\'' {
		// \'hh — two hex digits. A byte is taken as a digit only if it is one, so a brace or a
		// backslash after a cut escape is read as markup. Taking any two bytes made `\'e}` consume the
		// '}' that closed its group, the group stayed open, and every word after it was skipped (#1264).
		j := i + 1
		for j < len(s) && j < i+3 && isHex(s[j]) {
			j++
		}
		return "'", s[i+1 : j], j > i+1, j
	}
	if !isAlpha(c) {
		// A control SYMBOL: \\ \{ \} \~ \- and the escaped newline. One character, no delimiter.
		return "", "", false, i + 1
	}

	start := i
	for i < len(s) && isAlpha(s[i]) {
		i++
	}
	word = s[start:i]

	pStart := i
	if i < len(s) && (s[i] == '-' || isDigit(s[i])) {
		i++
		for i < len(s) && isDigit(s[i]) {
			i++
		}
		param, hasParam = s[pStart:i], true
	}

	// A single space after a control word is its delimiter and is not content. Any further spaces
	// ARE content, which is why exactly one is consumed.
	if i < len(s) && s[i] == ' ' {
		i++
	}
	return word, param, hasParam, i
}

// skipBinary steps over the N bytes a \binN declares, starting at i, the byte after the control word
// and its delimiter. A \bin with no parameter, or a zero or negative one, declares nothing. A blob that
// runs past the end of the file is disclosed, since the document after it was not read.
func skipBinary(s string, i int, param string, hasParam bool, warnings []string) (int, []string) {
	if !hasParam {
		return i, warnings
	}
	n, err := strconv.Atoi(param)
	if err != nil || n <= 0 {
		return i, warnings
	}
	if n <= len(s)-i {
		return i + n, warnings
	}
	return len(s), append(warnings,
		"rtf: a \\bin blob declared more bytes than the file contains; the rest of the document was not read")
}

// skipUnicodeFallback advances past the codepage fallback characters that follow a \u escape.
//
// A producer writes both the Unicode scalar and a legacy approximation of it, so emitting both would
// duplicate the character — and a duplicated digit changes a value. The count comes from \ucN.
func skipUnicodeFallback(s string, i, n int) int {
	for ; n > 0 && i < len(s); n-- {
		switch s[i] {
		case '\\':
			// A fallback written as an escape counts as one character.
			_, _, _, next := readControl(s, i)
			i = next
		case '{', '}':
			// Not a fallback character; stop rather than consuming structure.
			return i
		default:
			i++
		}
	}
	return i
}

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isHex(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// isIgnorableMarker reports whether the control symbol at position i is the \* ignorable marker.
//
// Checked on the byte rather than on the parsed word, because \* is a control SYMBOL: readControl
// returns an empty word for it, so it cannot be matched by name.
func isIgnorableMarker(s string, i int) bool {
	return i >= 0 && i < len(s) && s[i] == '*'
}

// tooLarge is the refusal of an input over maxRTFBytes. It returns the error together with a content
// that says why, so that the caller can report the file as too large, with this reader's own limit,
// and not as a file whose contents do not match the format (#1272). The file is well-formed; it is the
// reader's cap that refuses it.
func tooLarge(msg string) (*TextContent, error) {
	return &TextContent{
		ExtractionCause: coverage.CauseTooLarge,
		ExtractionWarning: fmt.Sprintf("RTF over %d MiB is not read, so file content was NOT scanned",
			maxRTFBytes>>20),
	}, fmt.Errorf("%s", msg)
}

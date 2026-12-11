// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package sarif

import "unicode/utf8"

// columnKind is the unit of every startColumn and endColumn this formatter writes, declared on
// every run as run.columnKind.
//
// # Why a declared unit
//
// SARIF 2.1.0 §3.14.27: a producer that processes text artifacts and has results "SHALL contain a
// property named columnKind", whose only values are utf16CodeUnits and unicodeCodePoints, and
// §3.30.2: "Column numbers are expressed in the measurement unit specified by theRun.columnKind".
// There is no byte unit. The detector records 1-based UTF-8 byte columns (detector.Match), which
// json, yaml, csv, text and junit print as bytes; this formatter used to write those bytes with no
// columnKind, so every report with a result broke the SHALL, and on a line with non-ASCII text
// before a finding the region named the wrong characters in either unit. Measured on an address
// after `Ansprechpartnerin für Rückfragen – Büro München: `: startColumn 56, while the address starts
// at character 50 (#1230).
//
// # Why UTF-16 code units and not code points
//
// The two units agree on every character of the Basic Multilingual Plane, which covers every
// two- and three-byte UTF-8 character. They differ only on a character outside it (an emoji, say),
// which is one code point and two UTF-16 code units.
//
// GitHub code scanning, the consumer the README names, documents region.startColumn and endColumn
// without a unit, and says "code scanning will only use the following supported properties"; the
// run properties it lists are tool.driver, tool.extensions, invocation.workingDirectory.uri and
// results, so columnKind is not among them and GitHub reads the columns in its own unit whatever a
// report declares. GitHub's own analyzer, CodeQL, declares utf16CodeUnits: every SARIF file under
// github/codeql-action's src/testdata carries "columnKind": "utf16CodeUnits". That is the unit
// GitHub's display is built for, and the one an editor that counts UTF-16 (VS Code, a browser)
// uses without recomputing. A consumer that honours columnKind handles either unit (§3.14.27: it
// "SHALL recompute column numbers in its (the consumer's) native measurement unit").
const columnKind = "utf16CodeUnits"

// columnIndexStride is the distance between the checkpoints of a long line's index (see
// lineIndex). A conversion walks at most this many bytes plus one character.
const columnIndexStride = 512

// columnDirectWalkMax is the longest line converted by walking it from its start. Up to here one
// conversion costs at most this many bytes, which bounds the work per finding; a longer line is
// indexed once instead. The line carrying a finding is 3,424 bytes at p90 (see
// shared.ContextSnippetCap), so at least nine findings in ten are converted without an index.
const columnDirectWalkMax = 4096

// columnConverter turns the detector's 1-based UTF-8 byte columns into 1-based UTF-16 code unit
// columns, the unit columnKind declares.
//
// Counting is done in the line the detector reported (Context.FullLine), the decoded line the
// byte columns are measured in. A plain-text file or stdin that is not valid UTF-8 is read as
// ISO-8859-1, one character per byte (internal/preprocessors DecodeToUTF8), so its columns count
// one per byte of the file, as a consumer that reads it the same way counts them.
//
// Text a preprocessor extracts can still hold bytes that are not valid UTF-8: 11 of 15,791 findings
// on the public corpus sit on such a line, all extracted from .pdf, .doc, .ppt and .MOV files. Each
// such byte counts as one column.
// That is the count of the report's own snippet, because encoding/json writes one U+FFFD for each
// byte that is not valid UTF-8, so the region names the same characters the snippet shows.
//
// One converter serves one report: VulnerabilityMapper is built per Format call. It remembers the
// index of every long line it converted, so N findings on one long line walk that line once rather
// than N times. Per-finding work proportional to the line length is the shape #521 removed from
// this formatter's snippets: 2,633 findings spread along one 892KB line would otherwise walk more
// than a gigabyte.
type columnConverter struct {
	long map[lineIndexKey][]*lineIndex
}

// lineIndexKey finds a long line's index without hashing the line itself, which would cost the
// line's length on every lookup. Lines that share a key are told apart by comparing the text. The
// findings of one line normally carry one FullLine string (detector.DetachMatches keeps one copy
// per distinct line), and Go compares two strings that share their bytes without reading them.
type lineIndexKey struct {
	file   string
	number int
	length int
}

// lineIndex holds, for every multiple k of columnIndexStride, the first character start at or after
// k*columnIndexStride (at[k]) and the UTF-16 length of the line before it (units[k]).
type lineIndex struct {
	line  string
	at    []int
	units []int
}

// span converts the byte span [startByte, endByte) of a finding into UTF-16 columns.
//
// ok is false when the span cannot be converted: the finding has no line to count in, a column
// lies outside the line or inside a character, or the end precedes the start. The caller then
// omits both columns, which SARIF reads as the whole line (§3.30.6: startColumn defaults to 1;
// §3.30.8: endColumn to the end of the line). That region still holds the finding, which a
// converted guess might not.
func (c *columnConverter) span(file string, number int, line string, startByte, endByte int) (start, end int, ok bool) {
	from, to := startByte-1, endByte-1
	// An end past the line, which is where any non-empty span of a finding with no line ends,
	// or an end before the start. A start before the line needs no test of its own: no walk
	// lands on a negative offset, so the walks below report it.
	if to > len(line) || to < from {
		return 0, 0, false
	}

	var startUnits, endUnits int
	if len(line) <= columnDirectWalkMax {
		// One walk: to the start, then on to the end.
		if startUnits, ok = walkUTF16(line, 0, 0, from); !ok {
			return 0, 0, false
		}
		if endUnits, ok = walkUTF16(line, from, startUnits, to); !ok {
			return 0, 0, false
		}
	} else {
		idx := c.index(file, number, line)
		if startUnits, ok = idx.unitsAt(from); !ok {
			return 0, 0, false
		}
		if endUnits, ok = idx.unitsAt(to); !ok {
			return 0, 0, false
		}
	}
	return startUnits + 1, endUnits + 1, true
}

// index returns the long line's index, building it on first use.
func (c *columnConverter) index(file string, number int, line string) *lineIndex {
	key := lineIndexKey{file: file, number: number, length: len(line)}
	for _, idx := range c.long[key] {
		if idx.line == line {
			return idx
		}
	}
	idx := newLineIndex(line)
	if c.long == nil {
		c.long = make(map[lineIndexKey][]*lineIndex)
	}
	c.long[key] = append(c.long[key], idx)
	return idx
}

// newLineIndex walks line once, recording a checkpoint at the first character start at or after
// every multiple of columnIndexStride.
func newLineIndex(line string) *lineIndex {
	n := len(line)/columnIndexStride + 1
	idx := &lineIndex{line: line, at: make([]int, 0, n), units: make([]int, 0, n)}
	units, next := 0, 0
	for i := 0; ; {
		if i >= next {
			// A character is at most 4 bytes and the stride is 512, so no threshold is skipped.
			idx.at = append(idx.at, i)
			idx.units = append(idx.units, units)
			next += columnIndexStride
		}
		if i >= len(line) {
			return idx
		}
		var size int
		units, size = stepUTF16(line, i, units)
		i += size
	}
}

// unitsAt is the UTF-16 length of the indexed line before byte offset off (0 <= off <= the line's
// length, which span checks), and whether off is a character start (or the end of the line).
//
// Every multiple of the stride up to the line's length has a checkpoint, so at[off/stride] exists.
// It is the first character start at or after that multiple, so it is at most off whenever off is a
// character start; when off is not one, the walk does not land on it and says so.
func (idx *lineIndex) unitsAt(off int) (int, bool) {
	k := off / columnIndexStride
	return walkUTF16(idx.line, idx.at[k], idx.units[k], off)
}

// walkUTF16 counts on from a character start `from` whose UTF-16 offset is fromUnits to byte
// offset off, and reports whether off is a character start (or the end of the line).
func walkUTF16(line string, from, fromUnits, off int) (int, bool) {
	units, i := fromUnits, from
	for i < off {
		var size int
		units, size = stepUTF16(line, i, units)
		i += size
	}
	return units, i == off
}

// stepUTF16 reads the character at byte offset i, returning the UTF-16 count after it and its size
// in bytes. A byte that does not start a valid UTF-8 sequence is one character of size one, as
// utf8.DecodeRuneInString reads it.
func stepUTF16(line string, i, units int) (int, int) {
	if line[i] < utf8.RuneSelf {
		return units + 1, 1
	}
	r, size := utf8.DecodeRuneInString(line[i:])
	if r >= 0x10000 {
		return units + 2, size // a surrogate pair
	}
	return units + 1, size
}

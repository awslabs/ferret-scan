// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package detector

import "testing"

// Two findings for the same value on one line must get DIFFERENT columns.
//
// Without a per-line occurrence cursor every consumer that needed a position fell
// back to strings.Index, which always returns the FIRST occurrence. Both findings
// then claimed the same characters: SARIF annotated those twice and never annotated
// the second occurrence's, and gitlab-sast hashed the two into one id and had half
// its findings dropped on ingest.
func TestAssignLineColumnsGivesRepeatedValuesDistinctColumns(t *testing.T) {
	const line = "Contact a@b.com or a@b.com for access."
	matches := []Match{
		{Text: "a@b.com", LineNumber: 1, Context: ContextInfo{FullLine: line}},
		{Text: "a@b.com", LineNumber: 1, Context: ContextInfo{FullLine: line}},
	}
	AssignLineColumns(matches)

	if matches[0].StartColumn == matches[1].StartColumn {
		t.Fatalf("both matches got column %d; they are different occurrences",
			matches[0].StartColumn)
	}
	// Columns are 1-based and must actually address the value in the line.
	for i, m := range matches {
		if m.StartColumn <= 0 {
			t.Fatalf("match %d has no column", i)
		}
		start, end := m.StartColumn-1, m.EndColumn-1
		if end > len(line) || line[start:end] != m.Text {
			t.Errorf("match %d columns %d-%d address %q, want %q",
				i, m.StartColumn, m.EndColumn, line[start:min(end, len(line))], m.Text)
		}
	}
	// Left to right, so the reported order matches reading order.
	if matches[0].StartColumn > matches[1].StartColumn {
		t.Errorf("columns %d then %d are out of order", matches[0].StartColumn, matches[1].StartColumn)
	}
}

// Three occurrences must each get their own column — an off-by-one in the cursor
// would pair up the last two.
func TestAssignLineColumnsHandlesThreeOccurrences(t *testing.T) {
	const line = "x 42 y 42 z 42"
	matches := []Match{
		{Text: "42", LineNumber: 3, Context: ContextInfo{FullLine: line}},
		{Text: "42", LineNumber: 3, Context: ContextInfo{FullLine: line}},
		{Text: "42", LineNumber: 3, Context: ContextInfo{FullLine: line}},
	}
	AssignLineColumns(matches)

	seen := map[int]bool{}
	for i, m := range matches {
		if m.StartColumn == 0 {
			t.Fatalf("match %d has no column", i)
		}
		if seen[m.StartColumn] {
			t.Errorf("column %d assigned twice", m.StartColumn)
		}
		seen[m.StartColumn] = true
		if line[m.StartColumn-1:m.EndColumn-1] != "42" {
			t.Errorf("column %d does not address the value", m.StartColumn)
		}
	}
}

// A match with no resolvable position must keep column 0, meaning "absent".
//
// A synthesised match text — a social-media cluster, a consolidated
// intellectual-property span — never occurs literally in the line, so there is no
// honest column for it. Reporting a guessed one would annotate characters that are
// not the finding.
func TestAssignLineColumnsLeavesUnresolvableMatchesAtZero(t *testing.T) {
	matches := []Match{
		{Text: "value", LineNumber: 1, Context: ContextInfo{FullLine: ""}},                    // no line
		{Text: "", LineNumber: 1, Context: ContextInfo{FullLine: "some line"}},                // no text
		{Text: "not-in-the-line", LineNumber: 1, Context: ContextInfo{FullLine: "some line"}}, // synthesised
		{Text: "line", LineNumber: 1, Context: ContextInfo{FullLine: "some line"}},            // resolvable
	}
	AssignLineColumns(matches)

	for i := 0; i < 3; i++ {
		if matches[i].StartColumn != 0 || matches[i].EndColumn != 0 {
			t.Errorf("match %d got columns %d-%d, want 0 (absent) — a guessed position "+
				"annotates the wrong characters", i, matches[i].StartColumn, matches[i].EndColumn)
		}
	}
	if matches[3].StartColumn != 6 {
		t.Errorf("resolvable match got column %d, want 6", matches[3].StartColumn)
	}
}

// A producer that already knows its own offset must not be overwritten. Most
// validators compute an offset and discard it; this is the seam that lets them keep
// it without this pass second-guessing them.
func TestAssignLineColumnsPreservesAnExistingColumn(t *testing.T) {
	const line = "aa bb aa"
	matches := []Match{
		{Text: "aa", LineNumber: 1, StartColumn: 7, EndColumn: 9, Context: ContextInfo{FullLine: line}},
	}
	AssignLineColumns(matches)
	if matches[0].StartColumn != 7 || matches[0].EndColumn != 9 {
		t.Errorf("columns became %d-%d, want the producer's 7-9",
			matches[0].StartColumn, matches[0].EndColumn)
	}
}

// Offsets must never be shared across lines that merely have the same NUMBER.
//
// An Office package numbers lines per part, so a metadata match in
// docProps/core.xml and a body match in word/document.xml both arrive as "line 1"
// with offsets measured against different strings. Treating them as one line would
// let one consume the other's occurrence and hand back a column that addresses the
// wrong text.
func TestAssignLineColumnsSeparatesSameNumberedLinesWithDifferentText(t *testing.T) {
	bodyLine := "SSN 449-87-4100 in the body"
	propLine := "Title: record for 449-87-4100"
	matches := []Match{
		{Text: "449-87-4100", LineNumber: 1, Context: ContextInfo{FullLine: bodyLine}},
		{Text: "449-87-4100", LineNumber: 1, Context: ContextInfo{FullLine: propLine}},
	}
	AssignLineColumns(matches)

	if got := bodyLine[matches[0].StartColumn-1 : matches[0].EndColumn-1]; got != "449-87-4100" {
		t.Errorf("body match column addresses %q", got)
	}
	if got := propLine[matches[1].StartColumn-1 : matches[1].EndColumn-1]; got != "449-87-4100" {
		t.Errorf("property match column addresses %q — the two lines share a number but not a "+
			"coordinate system, so neither may consume the other's occurrence", got)
	}
}

// The assignment must be a pure function of the input order, so the same scan
// reports the same columns every run.
func TestAssignLineColumnsIsDeterministic(t *testing.T) {
	build := func() []Match {
		const line = "a 7 b 7 c 7 d 7"
		out := make([]Match, 0, 4)
		for i := 0; i < 4; i++ {
			out = append(out, Match{Text: "7", LineNumber: 2, Context: ContextInfo{FullLine: line}})
		}
		return out
	}
	first := build()
	AssignLineColumns(first)
	for run := 0; run < 20; run++ {
		next := build()
		AssignLineColumns(next)
		for i := range first {
			if first[i].StartColumn != next[i].StartColumn {
				t.Fatalf("run %d: match %d column %d != %d", run, i, next[i].StartColumn, first[i].StartColumn)
			}
		}
	}
}

// ResolveLineSpans is shared with the redaction overlap pass, so its contract is
// pinned here too: spans on different lines must carry different LineIDs, and an
// unresolvable match must report OK=false rather than offset 0.
func TestResolveLineSpansContract(t *testing.T) {
	matches := []Match{
		{Text: "aa", LineNumber: 1, Context: ContextInfo{FullLine: "aa bb"}},
		{Text: "bb", LineNumber: 2, Context: ContextInfo{FullLine: "xx bb"}},
		{Text: "zz", LineNumber: 3, Context: ContextInfo{FullLine: "nothing here"}},
	}
	spans := ResolveLineSpans(matches)
	if len(spans) != len(matches) {
		t.Fatalf("got %d spans for %d matches", len(spans), len(matches))
	}
	if !spans[0].OK || !spans[1].OK {
		t.Fatal("resolvable matches reported OK=false")
	}
	if spans[0].LineID == spans[1].LineID {
		t.Error("matches on different lines share a LineID; their offsets would be compared")
	}
	if spans[2].OK {
		t.Error("a match whose text is absent from its line must not report a span")
	}
	if spans[2].Start != 0 || spans[2].End != 0 {
		t.Error("an unresolved span must be the zero value")
	}
	if spans[0].Start != 0 || spans[0].End != 2 {
		t.Errorf("span[0] = %d-%d, want 0-2", spans[0].Start, spans[0].End)
	}
}

// Two lines that share a NUMBER but not their text must get different LineIDs.
//
// This asserts the identity directly rather than through a resulting column, because a
// column assertion passes by coincidence: with a wrongly shared cursor, strings.Index
// on the second line usually still lands on the right occurrence, and when it does not
// the first-occurrence fallback rescues it. A mutation dropping the line-TEXT check
// from the memo therefore survived every column-level test in this package.
//
// The identity is what actually matters. Offsets carrying the same LineID are treated
// as one coordinate system by the redaction overlap pass, and comparing offsets across
// two different Office parts that both report "line 1" is what once dropped a body
// match and left an SSN in cleartext.
func TestResolveLineSpansSeparatesSameNumberedLines(t *testing.T) {
	// Same reported line number, different text — an Office package numbers lines per
	// part, so this is the ordinary case, not a contrived one.
	matches := []Match{
		{Text: "449-87-4100", LineNumber: 1,
			Context: ContextInfo{FullLine: "SSN 449-87-4100 in the body"}},
		{Text: "449-87-4100", LineNumber: 1,
			Context: ContextInfo{FullLine: "Title: record for 449-87-4100"}},
	}
	spans := ResolveLineSpans(matches)

	if !spans[0].OK || !spans[1].OK {
		t.Fatal("both matches should resolve")
	}
	if spans[0].LineID == spans[1].LineID {
		t.Errorf("two lines sharing number 1 but differing in text both got LineID %d — "+
			"their offsets are in different coordinate systems and must never be compared",
			spans[0].LineID)
	}

	// And the cursor must not be shared either: a shared cursor on a line holding the
	// value TWICE resolves the first match to the SECOND occurrence.
	twice := []Match{
		{Text: "AA", LineNumber: 7, Context: ContextInfo{FullLine: "xxxxxxxxxx AA yyy"}},
		{Text: "AA", LineNumber: 7, Context: ContextInfo{FullLine: "AA zzzzzzzzzzzz AA"}},
	}
	ts := ResolveLineSpans(twice)
	if ts[1].Start != 0 {
		t.Errorf("second line's first match resolved to offset %d, want 0 — a cursor carried "+
			"over from the previous line skipped past the real first occurrence", ts[1].Start)
	}
}

// Empty input must not panic and must return an empty parallel slice.
func TestResolveLineSpansEmpty(t *testing.T) {
	if got := ResolveLineSpans(nil); len(got) != 0 {
		t.Errorf("ResolveLineSpans(nil) = %v, want empty", got)
	}
	AssignLineColumns(nil) // must not panic
}

// AtLineOffset turns a 0-based byte offset into the 1-based, end-exclusive columns, and an offset the
// producer does not know into no position at all (#1206).
func TestAtLineOffset(t *testing.T) {
	const line = "Visit 203.0.113.7 today, DOB 03.14.85"
	m := Match{Text: "03.14.85", Context: ContextInfo{FullLine: line}}
	got := AtLineOffset(m, 29)
	if got.StartColumn != 30 || got.EndColumn != 38 {
		t.Fatalf("AtLineOffset(29) = %d-%d, want 30-38", got.StartColumn, got.EndColumn)
	}
	if line[got.StartColumn-1:got.EndColumn-1] != m.Text {
		t.Errorf("columns %d-%d name %q, want %q", got.StartColumn, got.EndColumn,
			line[got.StartColumn-1:got.EndColumn-1], m.Text)
	}
	if m.StartColumn != 0 {
		t.Error("AtLineOffset changed its argument; it must return a positioned copy")
	}
	for _, c := range []struct {
		name   string
		m      Match
		offset int
	}{
		{"unknown offset", Match{Text: "03.14.85", StartColumn: 4, EndColumn: 12}, -1},
		{"empty text", Match{Text: "", StartColumn: 4, EndColumn: 12}, 3},
	} {
		got := AtLineOffset(c.m, c.offset)
		if got.StartColumn != 0 || got.EndColumn != 0 {
			t.Errorf("%s: columns %d-%d, want 0-0, no position, so AssignLineColumns searches",
				c.name, got.StartColumn, got.EndColumn)
		}
	}
}

// A producer's column survives an earlier copy of its text on the line: that copy is exactly what the
// search would hand the match, and why the producer set its own (#1206).
func TestAssignLineColumnsKeepsAProducerColumnPastAnEarlierCopy(t *testing.T) {
	const line = "Visit 203.12.19.85 today, DOB 12.19.85"
	matches := []Match{
		AtLineOffset(Match{Text: "12.19.85", LineNumber: 1, Context: ContextInfo{FullLine: line}}, 30),
		{Text: "203.12.19.85", LineNumber: 1, Context: ContextInfo{FullLine: line}},
	}
	AssignLineColumns(matches)
	if matches[0].StartColumn != 31 || matches[0].EndColumn != 39 {
		t.Errorf("the date got columns %d-%d, want its own 31-39; 11-19 are the address's last "+
			"three groups", matches[0].StartColumn, matches[0].EndColumn)
	}
	if matches[1].StartColumn != 7 || matches[1].EndColumn != 19 {
		t.Errorf("the searched address got columns %d-%d, want 7-19",
			matches[1].StartColumn, matches[1].EndColumn)
	}
}

// A producer's column that does not name the match's own bytes on the reported line is dropped, and
// the match is positioned by the search as if it had carried none. Each case is a way a column can be
// computed against something other than the reported line.
func TestAssignLineColumnsDropsAProducerColumnThatMissesItsText(t *testing.T) {
	const line = "aa bb aa cc"
	for _, c := range []struct {
		name       string
		start, end int
		fullLine   string
		wantStart  int // the searched column, 0 when the search cannot place it either
	}{
		{"one byte early", 6, 8, line, 1},
		{"one byte late", 8, 10, line, 1},
		{"end not the text's length", 7, 10, line, 1},
		{"end before start", 7, 3, line, 1},
		{"past the end of the line", 11, 13, line, 1},
		{"far past the end of the line", 400, 402, line, 1},
		{"a column on a match with no line", 7, 9, "", 0},
		{"a column into a shorter copy of the line", 7, 9, "aa bb", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			matches := []Match{{Text: "aa", LineNumber: 1, StartColumn: c.start, EndColumn: c.end,
				Context: ContextInfo{FullLine: c.fullLine}}}
			AssignLineColumns(matches)
			got := matches[0]
			if got.StartColumn != c.wantStart {
				t.Fatalf("columns %d-%d, want start %d: a producer column that names other bytes "+
					"must not be published", got.StartColumn, got.EndColumn, c.wantStart)
			}
			if c.wantStart == 0 {
				if got.EndColumn != 0 {
					t.Errorf("end column %d on a match with no position", got.EndColumn)
				}
				return
			}
			if c.fullLine[got.StartColumn-1:got.EndColumn-1] != got.Text {
				t.Errorf("the fallback column %d-%d does not name the text", got.StartColumn, got.EndColumn)
			}
		})
	}
}

// Matches the search positions get the columns they would have got had no producer set its own: a
// positioned match still takes its turn in the occurrence order, so converting one validator moves no
// other validator's column.
func TestAssignLineColumnsSearchedColumnsDoNotDependOnProducerColumns(t *testing.T) {
	const line = "k 7 7 x 7 7"
	build := func() []Match {
		var out []Match
		for i := 0; i < 4; i++ {
			out = append(out, Match{Text: "7", LineNumber: 1, Context: ContextInfo{FullLine: line}})
		}
		return out
	}
	searched := build()
	AssignLineColumns(searched)

	for positioned := 0; positioned < 4; positioned++ {
		matches := build()
		// The producer places its match on the LAST occurrence, wherever the match sits in the order.
		matches[positioned] = AtLineOffset(matches[positioned], len(line)-1)
		AssignLineColumns(matches)
		for i := range matches {
			if i == positioned {
				if matches[i].StartColumn != len(line) {
					t.Errorf("positioned match %d moved to column %d", i, matches[i].StartColumn)
				}
				continue
			}
			if matches[i].StartColumn != searched[i].StartColumn {
				t.Errorf("with match %d positioned, searched match %d got column %d, want %d as with "+
					"no producer column", positioned, i, matches[i].StartColumn, searched[i].StartColumn)
			}
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import (
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/tabular"
)

// A label heading the value's column (#1115, #1118). A CSV, TSV or Markdown table prints the label
// once, in its header row, and each value on a row of its own, so the value's line holds no label:
// a pesel, nric or steuerIdNr column was never reported, and so never redacted.
//
// The header cell is read as the key of every value in its column: the cell with a colon after it
// goes through labelBefore and keyLabelBefore as "<cell>: <value>" would. So a header names a type
// when the cell ends with one of the type's labels, after at most maxFillerWords filler words
// ("PESEL Nr.", "nric_no", "employeeTaxFileNumber"), and the value scores what it scores after
// "<cell>:", a check digit that fails included (LOW, checksum_valid=false). Two differences: a strict
// acronym (NAS, FIN, EPIC) counts only before a separator written in the text, so a column named nas
// or fin names nothing, and a label that is an everyday word (label.word: run) never names a column,
// so neither does a run or test run column.
//
// The table is tabular.Analyze's, the one the other label-gated validators read: content whose first
// line is a header row with a consistent delimiter. It is analysed at most once per document, and
// only when that first line holds a label of some type, so any other document pays one fold of one line.

// analyzeTable is tabular.Analyze behind a variable, so a test can count the calls.
var analyzeTable = tabular.Analyze

// headerLabel is what a column's header cell names for one type: the label and the text between it
// and the colon headerState puts after the cell.
type headerLabel struct {
	l   label
	gap string
}

// headerState is the column-header path's per-document state.
type headerState struct {
	table *tabular.Table // nil: no column of the document names a type
	// byHeader maps a column's header, as tabular.Table.HeaderAt returns it, to what its cell names.
	byHeader map[string]map[string]headerLabel
	// types holds every type some column names: on a data row these types' shapes run even when the
	// line itself holds none of their labels.
	types map[string]bool

	boundsLine int // the line bounds was computed for, -1 for none
	bounds     *tabular.LineBounds
}

// newHeaderState reads the column headers of content, whose lines are lines.
func newHeaderState(content string, lines []string) headerState {
	none := headerState{boundsLine: -1}
	i := headerCandidate(lines)
	if i < 0 {
		return none
	}
	folded := fold(lines[i])
	if !lineMayHaveLabel(folded) && !lineMayHaveKeyLabel(squeezeKeySeps(folded)) {
		return none
	}
	table := analyzeTable(content)
	if !table.IsTable() || table.HeaderLine() != i {
		return none
	}
	headers := table.Headers()
	cells := splitCells(lines[i], table.Delimiter())
	if len(cells) != len(headers) {
		return none
	}
	byHeader := map[string]map[string]headerLabel{}
	for c, cell := range cells {
		raw := strings.Trim(strings.TrimSpace(cell), `"`)
		if strings.ToLower(tabular.NormalizeHeader(raw)) != headers[c] {
			return none // not the cell tabular read: read no header rather than the wrong one
		}
		named := headerNames(raw)
		if prev, seen := byHeader[headers[c]]; seen {
			// Two columns HeaderAt cannot tell apart: keep what both name.
			for t := range prev {
				if _, ok := named[t]; !ok {
					delete(prev, t)
				}
			}
			continue
		}
		byHeader[headers[c]] = named
	}
	types := map[string]bool{}
	for _, named := range byHeader {
		for t := range named {
			types[t] = true
		}
	}
	if len(types) == 0 {
		return none
	}
	return headerState{table: table, byHeader: byHeader, types: types, boundsLine: -1}
}

// headerNames returns the types a header cell names, read as the key "<cell>:".
func headerNames(cell string) map[string]headerLabel {
	named := map[string]headerLabel{}
	if cell == "" {
		return named
	}
	key := cell + ":"
	for _, t := range Types {
		l, gap, ok := labelBefore(key, len(key), len(key), t)
		if !ok {
			l, gap, ok = keyLabelBefore(key, len(key), t)
		}
		if ok && !l.strict && !l.word {
			named[t] = headerLabel{l: l, gap: gap}
		}
	}
	return named
}

// headerCandidate returns the index of the line tabular.Analyze reads as a header: the first line
// that is not blank or a comment. -1 when there is none.
func headerCandidate(lines []string) int {
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, ";") {
			continue
		}
		return i
	}
	return -1
}

// splitCells splits a header row on the delimiter outside double quotes, as tabular does.
func splitCells(s string, d byte) []string {
	var out []string
	start, inQuote := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inQuote = !inQuote
		case c == d && !inQuote:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// dataRow reports whether line lineNum is a row under a header that names a type.
func (h *headerState) dataRow(lineNum int) bool {
	return h.table != nil && lineNum > h.table.HeaderLine()
}

// label returns what the header of the column holding line[start] names for dataType.
func (h *headerState) label(line string, lineNum, start int, dataType string) (label, string, bool) {
	if h.boundsLine != lineNum {
		h.boundsLine, h.bounds = lineNum, h.table.Bounds(line)
	}
	header := h.table.HeaderAt(h.bounds, start)
	if header == "" {
		return label{}, "", false
	}
	hl, ok := h.byHeader[header][dataType]
	return hl.l, hl.gap, ok
}

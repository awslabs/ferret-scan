// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package execguard

import (
	"slices"
	"strings"
	"sync"

	"github.com/awslabs/ferret-scan/v2/internal/tabular"
	"github.com/awslabs/ferret-scan/v2/internal/textnorm"
)

// LineReach says how far a validator's decision about one line reads: whether it reports a finding on
// line i, and with what text and context, depends on lines i-Before through i+After, on the document's
// tabular header (tabular.Analyze), and on nothing else in the document.
//
// It is what lets the normalized second pass re-run a validator over only the lines the normalization
// changed instead of the whole normalized document (#1114). A validator that reads more than this (a
// document-wide analysis, state carried across an unbounded run of lines) has no LineReach and keeps the
// whole-document re-run.
type LineReach struct {
	// Before is how many lines above a line its findings can depend on (a label on the line above).
	Before int
	// After is how many lines below.
	After int
}

// width is how many lines either side of a changed line the scope takes, at least one.
//
// A finding the second pass can add on line i depends on some changed line j inside i's reach, so i lies
// in [j-After, j+Before]; deciding it reads [i-Before, i+After], which lies inside [j-w, j+w] for
// w = Before+After. The floor of one keeps a label on the next or previous line in scope for a validator
// that declares no reach at all.
func (r LineReach) width() int {
	return max(1, r.Before+r.After)
}

// Document is one document's content and what the normalized second pass needs to know about it: whether
// the pass runs at all, the normalized copy, the lines the normalization changed and the line-scoped
// copies handed to the validators. Each part is computed at most once however many validators are
// dispatched over the document, and nothing beyond the trigger check is computed for a document the pass
// does not run on, which is every pure-ASCII one.
//
// A Document is safe for concurrent use: the document fan-out dispatches its validators in parallel over
// one Document.
type Document struct {
	content string

	triggerOnce sync.Once
	trigger     bool

	prepOnce sync.Once
	// normalized is content canonicalised by textnorm.Normalize.
	normalized string
	// origLines and normLines are the lines of content and of normalized. Normalization never touches a
	// newline, so both have the same length and a line number means the same thing in both.
	origLines, normLines []string
	// changed lists, ascending, the 0-based lines whose normalized text differs from the original.
	changed []int
	// tableLines are the lines of normalized that tabular.Analyze reads: its header candidate and the
	// data rows it samples. A scoped copy keeps them, so every validator that consults the column header
	// of a data row reads the same header in the scoped copy as in the whole normalized document.
	tableLines []int
	// normTable is tabular.Analyze(normalized), the table every scoped copy must reproduce.
	normTable *tabular.Table
	// sameTable reports whether the original and the normalized document read as the same table (or
	// both as none). When they differ, the normalization changed the column header itself, so a finding
	// on ANY data row may be new and no line scope is safe.
	sameTable bool

	mu     sync.Mutex
	copies map[LineReach]*scopedCopy
}

// scopedCopy is what one LineReach hands a validator in the second pass.
type scopedCopy struct {
	// text is the normalized document with every line outside the scope emptied. Lines keep their
	// numbers because every newline is kept, so a finding's LineNumber is the document line.
	text string
	// covered[i] reports whether line i's whole reach lies inside the scope, so the validator read on it
	// exactly what it reads in the whole normalized document. nil means every line is covered: text is
	// the whole normalized document.
	covered []bool
}

// NewDocument wraps content for ValidateDocument. It computes nothing until a validator needs it.
func NewDocument(content string) *Document {
	return &Document{content: content}
}

// Content returns the document's original content.
func (d *Document) Content() string { return d.content }

// triggered reports whether the second pass runs on this document at all. The gate is today's, per
// document: a normalizable character next to an ASCII digit somewhere in the content (see
// textnorm.HasNormalizableNearDigit for why it is that and not any normalizable character). Evaluated
// once per document, not once per validator.
func (d *Document) triggered() bool {
	d.triggerOnce.Do(func() { d.trigger = textnorm.HasNormalizableNearDigit(d.content) })
	return d.trigger
}

// prepare computes the normalized copy, the changed lines and the table facts, once.
func (d *Document) prepare() {
	d.prepOnce.Do(func() {
		d.normalized, _ = textnorm.Normalize(d.content)
		if d.normalized == d.content {
			return
		}
		d.origLines = strings.Split(d.content, "\n")
		d.normLines = strings.Split(d.normalized, "\n")
		if len(d.origLines) != len(d.normLines) {
			// Cannot happen while no mapping touches a newline; if one ever did, a line number would
			// no longer mean the same line in both, so no scope is trusted and nothing is mapped.
			d.origLines, d.normLines = nil, nil
			return
		}
		for i := range d.normLines {
			if d.normLines[i] != d.origLines[i] {
				d.changed = append(d.changed, i)
			}
		}
		d.tableLines = tableReadLines(d.normLines)
		d.normTable = tabular.Analyze(d.normalized)
		d.sameTable = sameTable(tabular.Analyze(d.content), d.normTable)
	})
}

// secondPassInput returns what the second pass hands a validator with reach r (nil: the whole normalized
// document), and the lines whose findings count. ok is false when normalization changed nothing.
func (d *Document) secondPassInput(r *LineReach) (sc *scopedCopy, ok bool) {
	d.prepare()
	if d.normLines == nil {
		return nil, false
	}
	whole := &scopedCopy{text: d.normalized}
	if r == nil || !d.sameTable {
		return whole, true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, cached := d.copies[*r]; cached {
		return c, true
	}
	c := d.buildScoped(*r)
	if c == nil {
		c = whole
	}
	if d.copies == nil {
		d.copies = make(map[LineReach]*scopedCopy)
	}
	d.copies[*r] = c
	return c, true
}

// buildScoped builds the scoped copy for r, or returns nil when the scope covers every line or when the
// copy would not read as the same table as the whole normalized document.
func (d *Document) buildScoped(r LineReach) *scopedCopy {
	n := len(d.normLines)
	w := r.width()
	in := make([]bool, n)
	for _, j := range d.changed {
		for i := max(0, j-w); i <= min(n-1, j+w); i++ {
			in[i] = true
		}
	}
	for _, i := range d.tableLines {
		in[i] = true
	}

	kept, size := 0, n
	for i, keep := range in {
		if keep {
			kept++
			size += len(d.normLines[i])
		}
	}
	if kept == n {
		return nil
	}

	var b strings.Builder
	b.Grow(size)
	for i, line := range d.normLines {
		if i > 0 {
			b.WriteByte('\n')
		}
		if in[i] {
			b.WriteString(line)
		}
	}
	text := b.String()

	// The copy keeps the lines tabular.Analyze reads, so it reads as the same table. Checked rather than
	// assumed: if tabular ever samples more rows than tableReadLines keeps, the copy falls back to the
	// whole document instead of handing a validator a different column header.
	if !sameTable(tabular.Analyze(text), d.normTable) {
		return nil
	}

	covered := make([]bool, n)
	for i := range in {
		if !in[i] {
			continue
		}
		covered[i] = true
		for k := max(0, i-r.Before); k <= min(n-1, i+r.After); k++ {
			if !in[k] {
				covered[i] = false
				break
			}
		}
	}
	return &scopedCopy{text: text, covered: covered}
}

// tableReadLines returns the lines tabular.Analyze reads: the first line that is neither blank nor a
// comment (its header candidate) and the first sampleRows non-blank lines after it. It mirrors
// tabular.Analyze's own walk; buildScoped checks the result instead of trusting the mirror.
func tableReadLines(lines []string) []int {
	const sampleRows = 20 // tabular's sampleRows
	header := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, ";") {
			continue
		}
		header = i
		break
	}
	if header < 0 {
		return nil
	}
	out := []int{header}
	for i := header + 1; i < len(lines) && len(out) <= sampleRows; i++ {
		if strings.TrimSpace(lines[i]) != "" {
			out = append(out, i)
		}
	}
	return out
}

// sameTable reports whether two analyses describe the same table, or both no table.
func sameTable(a, b *tabular.Table) bool {
	if a.IsTable() != b.IsTable() {
		return false
	}
	if !a.IsTable() {
		return true
	}
	return a.Delimiter() == b.Delimiter() && a.HeaderLine() == b.HeaderLine() && slices.Equal(a.Headers(), b.Headers())
}

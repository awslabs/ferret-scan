// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// quotedSecretValue is the value half of the two quoted assignment patterns compileKeywordPatterns
// builds for each stem (`stem = "value"` and `"stem": "value"`). It has one capture group per quote
// grammar, tried in this order from the opening quote (#1112):
//
//  1. A double-quoted string with backslash escapes, as JSON, YAML double-quoted scalars, shells and
//     most source languages write one: `\"`, like any other backslash pair, is part of the value,
//     and only an unescaped `"` ends it. At least 8 characters, an escape counting as one.
//  2. A single-quoted string, ended by the next `'`. A `"` inside it is part of the value.
//  3. The pattern used before #1112, kept as the fallback: either quote opens, either quote closes,
//     and the value is the 8 or more bytes between. It still takes what 1 and 2 cannot: mixed
//     quotes (`"value'`), a value shorter than 8 once each escape counts as one, and a value that
//     ends in an odd run of backslashes with no unescaped `"` after it on the line (`"value\"`).
//
// Before #1112 the value was 3 alone, so it stopped at the first quote character of either kind,
// escaped or not: a JSON password of 10 characters, an escaped quote and 11 more characters was
// reported as its first 10 characters and the backslash, and redaction left the other 11 in
// cleartext. Text is the raw bytes between the quotes, escapes not decoded, so redaction covers the
// whole literal.
//
// 1 and 2 end at or after the quote 3 ends at, and they end later only by reading the value past a
// quote character. So a value moves only where it holds a quote: it is now reported whole, with a
// new Text and suppression hash, or, where fewer than 8 bytes came before the inner quote, it is a
// new finding. Reading past the inner quote is wrong where that quote really closed the value: a
// backslash is a literal in PowerShell, in a single-quoted YAML or shell string and in a Windows
// path, and a mixed quote closes a value for the grammar before #1112. The value then runs on to the
// next quote on the line, which can open a later assignment to the same key; the pattern's scan
// resumes after that quote and does not match the later assignment. The long value also scores on
// its own, often lower than the value up to its inner quote. The rule that keeps #1112 additive:
//
//	every finding the grammar before #1112 reports on a line is either reported with the same Text
//	and Confidence, or contained in a reported finding whose Confidence is at least as high.
//
// appendLegacyQuoted and dropContainedFallbacks keep it for the values of these patterns, and the
// structural sources' containment rule (spanInsideAnyReported, spansInsideReported) for what they
// find inside a long value. Every other finding keeps its span, Text and hash.
const quotedSecretValue = `(?:"((?:[^"\\\n]|\\.){8,})"|'([^'\n]{8,})'|["']([^"']{8,})["'])`

// valueBefore1112 is the value half of the two quoted keyword patterns before #1112, which is also
// quotedSecretValue's third alternative.
const valueBefore1112 = `["']([^"']{8,})["']`

// firstGroup returns the span of the first capture group that took part in m, one row of
// FindAllStringSubmatchIndex, or -1, -1 when none did or the pattern has no group. The alternatives
// of quotedSecretValue each capture in their own group, and exactly one of them takes part in a
// match.
func firstGroup(m []int) (start, end int) {
	for i := 2; i+1 < len(m); i += 2 {
		if m[i] >= 0 {
			return m[i], m[i+1]
		}
	}
	return -1, -1
}

// appendLegacyQuoted makes the quoted grammar of #1112 additive over the one before it, for one
// keyword pattern and its matches on one line (found). When one of the matches read past an inner
// quote (readPastInnerQuote), the same pattern with the value grammar before #1112
// (legacyQuotedTwin) is run over the line, and each value it finds is appended as a fallback
// candidate, except one at the span of a value in found, which is that value. dropContainedFallbacks
// then removes the finding of a fallback only when a finding of another candidate contains it and
// dominates it (at least its confidence, a ceiling no lower). So:
//
//   - a later assignment to the same key that the long value ran into is reported again, with the
//     span, Text and suppression hash it had before #1112;
//   - the value before #1112 stopped at the inner quote, `<10>\` in `"<10>\"<11>"`, is contained in
//     the long value, so it is not a second finding of those bytes when the long value reports them
//     at least as high, and is reported as before #1112, with its Text and Confidence, when the long
//     value scores lower or is not reported at all (its score is below the threshold);
//   - a line on which no match of this pattern read past an inner quote runs no other pattern: the
//     check is a byte scan of the values found, and nothing else runs.
func appendLegacyQuoted(matches []candidate, line string, pattern *regexp.Regexp, found [][]int) []candidate {
	if len(found) == 0 || !readPastInnerQuote(line, found) {
		return matches
	}
	twin := legacyQuotedTwin(pattern)
	if twin == nil {
		return matches
	}
	// found and the twin's matches are both in order of position, so one pass over each finds the
	// value of found at a twin match's span: the whole line costs O(len(found) + matches).
	j := 0
	for _, m := range twin.FindAllStringSubmatchIndex(line, -1) {
		s, e := m[2], m[3]
		if s < 0 || e-s < 8 {
			continue
		}
		for j < len(found) && valueStart(found[j]) < s {
			j++
		}
		if j < len(found) && valueStart(found[j]) == s && valueEnd(found[j]) == e {
			continue // the value found there is this one
		}
		matches = append(matches, candidate{text: line[s:e], start: s, end: e, fallback: true})
	}
	return matches
}

// valueStart and valueEnd are the bounds of the value of m, one row of FindAllStringSubmatchIndex.
func valueStart(m []int) int {
	s, _ := firstGroup(m)
	return s
}

func valueEnd(m []int) int {
	_, e := firstGroup(m)
	return e
}

// readPastInnerQuote reports whether a match in found, the matches of one keyword pattern on line,
// reads past an inner quote (valueReadsPastQuote). That is the only kind of match that ends after
// the quote the grammar before #1112 ended it at.
func readPastInnerQuote(line string, found [][]int) bool {
	for _, m := range found {
		if valueReadsPastQuote(line, m) {
			return true
		}
	}
	return false
}

// valueReadsPastQuote reports whether m, one row of FindAllStringSubmatchIndex of a keyword pattern,
// took alternative 1 or 2 of quotedSecretValue and holds a quote character in its value: a long
// reading, which keywordCandidates marks pastQuote.
func valueReadsPastQuote(line string, m []int) bool {
	if len(m) != 8 { // the whole match and quotedSecretValue's three groups, or another pattern
		return false
	}
	for g := 2; g <= 4; g += 2 { // groups 1 and 2: alternatives 1 and 2
		if m[g] >= 0 && strings.ContainsAny(line[m[g]:m[g+1]], `"'`) {
			return true
		}
	}
	return false
}

// dominates reports whether o, a finding whose span contains f's, reports those bytes at least as
// high as f does wherever the finding goes: its confidence, clamped to its published ceiling, is at
// least f's, and its ceiling is no lower than f's (no ceiling counts as none lower). The second half
// is what keeps the order after the validator returns: the scan's document bridge adds one
// adjustment to every finding of the document and then clamps each to its own ceiling, and an
// embedder calling ValidateContent adds none, so only a containing finding that is at least as high
// and at least as free to rise stays at least as high on every path.
func dominates(o, f spannedMatch) bool {
	co, cf := ceilingOf(o), ceilingOf(f)
	return co >= cf && min(o.match.Confidence, co) >= min(f.match.Confidence, cf)
}

// ceilingOf is r's published confidence ceiling (ConfidenceCeilingKey), or +Inf when it has none.
func ceilingOf(r spannedMatch) float64 {
	if c, ok := r.match.Metadata[ConfidenceCeilingKey].(float64); ok && c > 0 {
		return c
	}
	return math.Inf(1)
}

// dominatingCover answers, for findings taken in order of start, whether one of covers contains the
// finding's span and dominates it. covers need not be sorted. The covers kept active are those that
// start at or before the finding and end after its start: at most one per pattern that can claim a
// span holding a given byte, since each pattern's matches are disjoint, so a query costs that many
// steps whatever the line's length.
type dominatingCover struct {
	covers []spannedMatch // by start
	next   int
	active []spannedMatch
}

func newDominatingCover(covers []spannedMatch) *dominatingCover {
	sorted := append([]spannedMatch(nil), covers...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].start < sorted[j].start })
	return &dominatingCover{covers: sorted}
}

// covered must be called with f in order of start.
func (d *dominatingCover) covered(f spannedMatch) bool {
	for d.next < len(d.covers) && d.covers[d.next].start <= f.start {
		d.active = append(d.active, d.covers[d.next])
		d.next++
	}
	kept := d.active[:0]
	for _, o := range d.active {
		if o.end > f.start { // one that ends at or before f's start contains no later finding either
			kept = append(kept, o)
		}
	}
	d.active = kept
	for _, o := range d.active {
		if o.end >= f.end && dominates(o, f) {
			return true
		}
	}
	return false
}

// dropContainedFallbacks removes from one line's results the finding of each fallback candidate
// (appendLegacyQuoted) that the finding of another candidate contains and dominates: that finding
// already reports those bytes, at least as high, as the long value a truncation of the grammar
// before #1112 is part of. A fallback that every containing finding scores lower than is reported
// too, with the Text and Confidence it had before #1112. So, with the structural sources'
// containment rule (spanInsideAnyReported, spansInsideReported), every finding the grammar before
// #1112 reports on a line is either reported with the same Text and Confidence, or contained in a
// reported finding whose Confidence is at least as high.
//
// A span that a candidate other than a fallback, or the AWS-secret path (aws), claims as well is
// that path's and is kept, so a fallback merged into an AWS_SECRET_ACCESS_KEY finding stays one.
// cands is the line's candidate list before dedupeScopedBySpan. Called after every line source has
// appended, so the findings it compares are the ones the line reports.
//
// A line with no fallback candidate returns results as they are, after one pass over cands. Any
// other line costs O(n log n) for its n findings, plus dominatingCover's per-query steps.
func dropContainedFallbacks(results []spannedMatch, cands []scopedCandidate, aws []spannedMatch) []spannedMatch {
	fallbacks := false
	for i := range cands {
		fallbacks = fallbacks || cands[i].fallback
	}
	if !fallbacks || len(results) < 2 {
		return results
	}
	type span struct{ start, end int }
	claims := make(map[span]uint8, len(cands)+len(aws)) // 1: a fallback claims it; 2: another path does
	for i := range cands {
		bit := uint8(2)
		if cands[i].fallback {
			bit = 1
		}
		claims[span{cands[i].start, cands[i].end}] |= bit
	}
	for _, a := range aws {
		claims[span{a.start, a.end}] |= 2
	}
	var others []spannedMatch
	var falls []int
	for i, r := range results {
		if claims[span{r.start, r.end}] == 1 {
			falls = append(falls, i)
		} else {
			others = append(others, r)
		}
	}
	if len(falls) == 0 || len(others) == 0 {
		return results
	}
	sort.SliceStable(falls, func(a, b int) bool { return results[falls[a]].start < results[falls[b]].start })
	cover := newDominatingCover(others)
	drop := make(map[int]bool, len(falls))
	for _, i := range falls {
		if cover.covered(results[i]) {
			drop[i] = true
		}
	}
	if len(drop) == 0 {
		return results
	}
	out := make([]spannedMatch, 0, len(results)-len(drop))
	for i, r := range results {
		if !drop[i] {
			out = append(out, r)
		}
	}
	return out
}

// legacyQuotedTwins maps the source of every keyword pattern that ends in quotedSecretValue to the
// same pattern with valueBefore1112 in its place, the way the patterns read before #1112. Compiled
// once per process, the first time a line needs one.
var legacyQuotedTwins = sync.OnceValue(func() map[string]*regexp.Regexp {
	twins := make(map[string]*regexp.Regexp, 2*len(quotedSecretKeywords))
	for _, re := range compileKeywordPatterns() {
		if head, ok := strings.CutSuffix(re.String(), quotedSecretValue); ok {
			twins[re.String()] = regexp.MustCompile(head + valueBefore1112)
		}
	}
	return twins
})

// legacyQuotedTwin returns pattern's twin from legacyQuotedTwins, or nil for a pattern that does not
// end in quotedSecretValue.
func legacyQuotedTwin(pattern *regexp.Regexp) *regexp.Regexp {
	return legacyQuotedTwins()[pattern.String()]
}

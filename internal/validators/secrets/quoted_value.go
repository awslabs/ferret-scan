// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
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
// resumes after that quote and does not match the later assignment. appendLegacyQuoted keeps both
// cases additive: every value the grammar before #1112 finds on such a line is still reported,
// unless a value reported on the line contains it. Every other finding keeps its span, Text and hash.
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
// then removes the finding of a fallback that a finding of another candidate contains. So:
//
//   - a later assignment to the same key that the long value ran into is reported again, with the
//     span, Text and suppression hash it had before #1112;
//   - the value before #1112 stopped at the inner quote, `<10>\` in `"<10>\"<11>"`, is contained in
//     the long value, so it is not a second finding of those bytes when the long value is reported,
//     and is reported as before #1112 when the long value is not (its score is below the threshold);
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
// took alternative 1 or 2 of quotedSecretValue and holds a quote character in its value. That is
// the only kind of match that ends after the quote the grammar before #1112 ended it at.
func readPastInnerQuote(line string, found [][]int) bool {
	for _, m := range found {
		if len(m) != 8 { // the whole match and quotedSecretValue's three groups, or another pattern
			return false
		}
		for g := 2; g <= 4; g += 2 { // groups 1 and 2: alternatives 1 and 2
			if m[g] >= 0 && strings.ContainsAny(line[m[g]:m[g+1]], `"'`) {
				return true
			}
		}
	}
	return false
}

// dropContainedFallbacks removes from one line's results the finding of each fallback candidate
// (appendLegacyQuoted) whose span the span of another finding of the line contains: that finding
// already reports those bytes, as the long value a truncation of the grammar before #1112 is part
// of. A span that a candidate other than a fallback claims as well is that candidate's and is kept.
// cands is the line's candidate list before dedupeScopedBySpan, so every result's span is in it.
//
// A line with no fallback candidate returns results as they are, after one pass over cands. Any
// other line costs O((len(cands) + len(results)) log len(results)): the other findings are sorted by
// start, and a fallback's finding is contained when the furthest end among those starting at or
// before it reaches its end.
func dropContainedFallbacks(results []spannedMatch, cands []scopedCandidate) []spannedMatch {
	fallbacks := false
	for i := range cands {
		fallbacks = fallbacks || cands[i].fallback
	}
	if !fallbacks || len(results) < 2 {
		return results
	}
	type span struct{ start, end int }
	claims := make(map[span]uint8, len(cands)) // 1: a fallback claims it; 2: another candidate does
	for i := range cands {
		bit := uint8(2)
		if cands[i].fallback {
			bit = 1
		}
		claims[span{cands[i].start, cands[i].end}] |= bit
	}
	fallbackOnly := func(s span) bool { return claims[s] == 1 }
	var others []span
	for _, r := range results {
		if s := (span{r.start, r.end}); !fallbackOnly(s) {
			others = append(others, s)
		}
	}
	sort.Slice(others, func(i, j int) bool { return others[i].start < others[j].start })
	reach := make([]int, len(others)) // reach[i]: the furthest end among others[:i+1]
	for i, o := range others {
		reach[i] = o.end
		if i > 0 && reach[i-1] > o.end {
			reach[i] = reach[i-1]
		}
	}
	out := make([]spannedMatch, 0, len(results))
	for _, r := range results {
		if fallbackOnly(span{r.start, r.end}) {
			k := sort.Search(len(others), func(i int) bool { return others[i].start > r.start }) - 1
			if k >= 0 && reach[k] >= r.end {
				continue
			}
		}
		out = append(out, r)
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

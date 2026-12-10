// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package phone

import (
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/awslabs/ferret-scan/v2/internal/validators/patterngate"
)

// lineGate returns the byte class every match of every pattern of the validator contains, so
// ValidateContentCtx can skip a line that holds none. It is derived from the compiled patterns
// (patterngate walks their regexp/syntax trees); today it is the ASCII digit. When any pattern can
// match a line without a digit (one added later, say) the second result is false and every line is
// matched again, so the gate cannot go stale. TestLineGateIsDerivedFromThePatterns and
// TestLineGateSwitchesOffForADigitFreePattern hold both ends.
//
// Skipping a line is safe, state by state:
//   - the cancellation poll runs before the gate, for every line;
//   - dedup, ls (lineScoring) and res (lineResolver) are created or reset at the top of each line
//     and read nothing from an earlier one;
//   - doc (docScoring) analyses the whole content on first use and is not fed by the line loop;
//   - matches is only appended to by a finding, and a line with no pattern match has none;
//   - resolve on such a line has no finding and no set-aside match to widen, and its wide readings
//     (scanWideReadings: "+", "(+", "(" and "00", each followed by an ASCII digit) cannot start
//     without a digit either.
//
// The derivation runs once per pattern set (gateCache). It parses every pattern again, about 65 µs
// and 750 allocations for the 16 patterns, and ValidateContentCtx runs for every file and pass: on
// a 1 KB file that was more than the rest of the validator's work when no line held a digit, and
// 15% on top of it when every line did (measured).
func lineGate(patterns []phonePattern) (patterngate.Class, bool) {
	key := gateKey(patterns)
	if cached, ok := gateCache.Load(key); ok {
		g := cached.(derivedGate)
		return g.class, g.ok
	}
	class, ok := patterngate.Derive(patternRegexes(patterns), patterngate.Digits)
	gateCache.Store(key, derivedGate{class: class, ok: ok})
	return class, ok
}

// gateCache holds the derived gate of each pattern set seen, keyed by gateKey. A process has one
// pattern set (NewValidator's); a test that adds or replaces a pattern makes another.
var gateCache sync.Map

type derivedGate struct {
	class patterngate.Class
	ok    bool
}

// gateKey is the source text of the patterns in order, each with its length in front so that two
// pattern sets cannot share a key. The source text is all the derivation reads (patterngate.Needs
// parses re.String()), so the key changes whenever the answer could: a pattern replaced in place
// gets a new gate, not the old one.
func gateKey(patterns []phonePattern) string {
	n := 0
	for i := range patterns {
		n += len(patterns[i].regex.String()) + 8
	}
	var b strings.Builder
	b.Grow(n)
	for i := range patterns {
		src := patterns[i].regex.String()
		b.WriteString(strconv.Itoa(len(src)))
		b.WriteByte(':')
		b.WriteString(src)
	}
	return b.String()
}

func patternRegexes(patterns []phonePattern) []*regexp.Regexp {
	res := make([]*regexp.Regexp, len(patterns))
	for i := range patterns {
		res[i] = patterns[i].regex
	}
	return res
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package phone

import (
	"regexp"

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
func lineGate(patterns []phonePattern) (patterngate.Class, bool) {
	return patterngate.Derive(patternRegexes(patterns), patterngate.Digits)
}

func patternRegexes(patterns []phonePattern) []*regexp.Regexp {
	res := make([]*regexp.Regexp, len(patterns))
	for i := range patterns {
		res[i] = patterns[i].regex
	}
	return res
}

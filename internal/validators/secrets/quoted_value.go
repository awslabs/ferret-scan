// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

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
// quote character. So a finding moves only where its value holds a quote: it is now reported whole,
// with a new Text and suppression hash, or, where fewer than 8 bytes came before the inner quote, it
// is a new finding. A later quoted assignment to the same key on the same line that such a value
// runs into (its opening quote is now the value's closing one) is no longer reported on its own;
// that needs an earlier value with a mixed or escaped quote and no closing quote of its own. Every
// other finding keeps its span, Text and hash.
const quotedSecretValue = `(?:"((?:[^"\\\n]|\\.){8,})"|'([^'\n]{8,})'|["']([^"']{8,})["'])`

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

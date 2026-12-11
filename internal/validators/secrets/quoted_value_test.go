// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Tests for the quoted value grammar of the two keyword assignment patterns, quotedSecretValue
// (#1112). Values come from uriPW (uri_userinfo_test.go), built at run time, so no source line
// holds a key beside a value.

// validatorBefore1112 returns a validator whose keyword assignment patterns are the ones shipped
// before #1112 (valueBefore1112 in place of quotedSecretValue), and nothing else changed: the oracle
// for what the new grammar must keep. Its patterns have no twin in legacyQuotedTwins, so
// appendLegacyQuoted adds nothing to them.
func validatorBefore1112(t *testing.T) *Validator {
	t.Helper()
	v := NewValidator()
	patterns := append([]*regexp.Regexp(nil), v.keywordPatterns...)
	rebuilt := 0
	for i, re := range patterns {
		if head, ok := strings.CutSuffix(re.String(), quotedSecretValue); ok {
			patterns[i] = regexp.MustCompile(head + valueBefore1112)
			rebuilt++
		}
	}
	if rebuilt != 2*len(quotedSecretKeywords) {
		t.Fatalf("rebuilt %d keyword patterns, want two per stem (%d)", rebuilt, 2*len(quotedSecretKeywords))
	}
	v.keywordPatterns = patterns
	return v
}

func describeQuoted(m detector.Match) string {
	return fmt.Sprintf("%s %q %.2f line %d %v", m.Type, m.Text, m.Confidence, m.LineNumber, m.Metadata["detection_method"])
}

func describeAll(ms []detector.Match) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, describeQuoted(m))
	}
	return out
}

// TestQuotedValueHoldingAQuoteIsReportedWhole is the issue's Resolution 4: a quoted value that holds
// an escaped quote, or the other kind of quote, is reported whole, as its raw bytes. Before #1112
// each of these stopped at the inner quote (`<10>\` for the first, the issue's pw_dquote.json, with
// the 11 characters after it left in cleartext by redaction) or, where fewer than 8 bytes came
// before that quote, reported nothing.
func TestQuotedValueHoldingAQuoteIsReportedWhole(t *testing.T) {
	v := NewValidator()
	a, b, c := uriPW(111201, 10), uriPW(111202, 11), uriPW(111203, 16)
	cases := []struct {
		name, path, format, key, value string
	}{
		{"escaped quote, JSON key", "secret.json", `{"%s": "%s"}`, "password", a + `\"` + b},
		{"escaped quote after two bytes", "app.txt", `%s = "%s"`, "password", "ab" + `\"` + c},
		{"escaped quotes around the value", "app.txt", `%s = "%s"`, "api_key", `\"` + a + b + `\"`},
		{"escaped backslash, then escaped quote", "app.txt", `%s = "%s"`, "token", a + `\\\"` + b},
		{"escaped quote, header key", "request.json", `{"headers": {"%s": "%s"}}`, "x-api-key", a + `\"` + b},
		{"single quote inside double quotes", "config.yaml", `%s: "%s"`, "password", a + "'" + b},
		{"double quote inside single quotes", "settings.env", `%s = '%s'`, "secret", a + `"` + b},
	}
	for _, tc := range cases {
		line := fmt.Sprintf(tc.format, tc.key, tc.value)
		ms := secretsOn(t, v, line, tc.path)
		if len(ms) != 1 || ms[0].Text != tc.value || ms[0].Type != genericSecretType {
			var got []string
			for _, m := range ms {
				got = append(got, describeQuoted(m))
			}
			t.Errorf("%s: %q: got [%s], want one %s finding whose Text is the whole value %q",
				tc.name, line, strings.Join(got, "; "), genericSecretType, tc.value)
		}
	}
}

// TestQuotedValueWithoutAQuoteReportsAsBefore compares the validator with the grammar before #1112
// on one-assignment lines in every quote shape. A line whose value holds no quote character, and
// does not end in an odd run of backslashes, reports exactly what it reported before: type, text,
// confidence, line and method, so no suppression hash moves. On the other lines every finding that
// is new or changed holds a quote character, and every finding that went away is the start of one
// that holds a quote: the truncation is replaced by the whole value.
func TestQuotedValueWithoutAQuoteReportsAsBefore(t *testing.T) {
	now, before := NewValidator(), validatorBefore1112(t)
	a, b := uriPW(111211, 12), uriPW(111212, 14)
	values := []string{
		a,
		a + `\\` + b,        // an escaped backslash
		a + `\n` + b,        // an escaped line break
		a + `\u00e9` + b,    // a unicode escape
		a + `\t`,            // an escape at the end
		a + `\\`,            // an even run of backslashes at the end
		`C:\` + a + `\` + b, // single backslashes, as in a Windows path
		a + " " + b,         // a space
		a[:6] + `\x`,        // 8 bytes, 7 characters once the escape counts as one: the fallback takes it
		a + `\`,             // an odd backslash at the end: the fallback takes it when nothing follows
		// Values that hold a quote: these may change, and only these.
		a + `\"` + b,
		a + "'" + b,
		a + `"` + b,
		"ab" + `\"` + b,
	}
	shapes := []string{
		`%s = "%s"`,
		`%s: "%s"`,
		`{"%s": "%s"}`,
		`{"%s": "%s", "note": "x"}`,
		`%s = '%s'`,
		`{'%s': '%s'}`,
		`%s = "%s'`, // mixed quotes: only the fallback takes them
		`%s = '%s"`,
	}
	holdsQuote := func(s string) bool { return strings.ContainsAny(s, `"'`) }
	oddBackslashEnd := func(s string) bool {
		n := len(s) - len(strings.TrimRight(s, `\`))
		return n%2 == 1
	}
	changed, kept := 0, 0
	for _, key := range []string{"password", "api_key", "api-key", "token", "secret"} {
		for _, shape := range shapes {
			for _, value := range values {
				line := fmt.Sprintf(shape, key, value)
				was, is := secretsOn(t, before, line, "config.txt"), secretsOn(t, now, line, "config.txt")
				if !holdsQuote(value) && !oddBackslashEnd(value) {
					if w, g := strings.Join(describeAll(was), "; "), strings.Join(describeAll(is), "; "); w != g {
						t.Errorf("%q: got [%s], want what the grammar before #1112 reports, [%s]", line, g, w)
					}
					if len(was) > 0 {
						kept++
					}
					continue
				}
				isSet := map[string]bool{}
				for _, m := range is {
					isSet[describeQuoted(m)] = true
				}
				wasSet := map[string]bool{}
				for _, m := range was {
					wasSet[describeQuoted(m)] = true
					if isSet[describeQuoted(m)] {
						continue
					}
					longer := false
					for _, n := range is {
						longer = longer || (n.LineNumber == m.LineNumber && len(n.Text) > len(m.Text) && strings.HasPrefix(n.Text, m.Text) && holdsQuote(n.Text))
					}
					if !longer {
						t.Errorf("%q: %s went away and no finding that starts with it and holds a quote replaced it", line, describeQuoted(m))
					}
				}
				for _, m := range is {
					if wasSet[describeQuoted(m)] {
						continue
					}
					changed++
					if !holdsQuote(m.Text) {
						t.Errorf("%q: %s is new or changed and holds no quote", line, describeQuoted(m))
					}
				}
			}
		}
	}
	if changed == 0 {
		t.Error("no finding changed: the values that hold a quote are reported as before #1112")
	}
	if kept < 100 {
		t.Errorf("only %d lines without a quote in the value report a finding to compare; the comparison is close to vacuous", kept)
	}
	t.Logf("%d lines compared equal with findings, %d findings new or changed", kept, changed)
}

// TestQuotedValueFallbackKeepsTodaysSpan pins the three shapes only the fallback takes, at the span
// the pattern before #1112 reported.
func TestQuotedValueFallbackKeepsTodaysSpan(t *testing.T) {
	v := NewValidator()
	a := uriPW(111221, 12)
	for _, tc := range []struct{ name, format, value, want string }{
		{"mixed quotes", `%s = "%s'`, a, a},
		{"odd backslash at the end of the line", `%s = "%s\"`, a, a + `\`},
		{"short once escapes count as one", `%s = "%s\q"`, a[:6], a[:6] + `\q`},
	} {
		line := fmt.Sprintf(tc.format, "password", tc.value)
		ms := secretsOn(t, v, line, "config.txt")
		if len(ms) != 1 || ms[0].Text != tc.want {
			var got []string
			for _, m := range ms {
				got = append(got, describeQuoted(m))
			}
			t.Errorf("%s: %q: got [%s], want one finding %q", tc.name, line, strings.Join(got, "; "), tc.want)
		}
	}
}

// TestQuotedEscapeLeavesTheSourceGateShut is the issue's 3f decoy at the first pass: an escaped quote
// in a Python string literal, then a code-position assignment. #762's lexer reads the literal with
// its escape, so the next line's right-hand side is code and the unquoted candidate is dropped.
func TestQuotedEscapeLeavesTheSourceGateShut(t *testing.T) {
	v := NewValidator()
	content := `msg = "he said \"x"` + "\n" + "token = response.data.accessToken\n"
	ms, err := v.ValidateContent(content, "client.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		t.Errorf("client.py: got %s, want no finding", describeQuoted(m))
	}
}

// TestKeywordPatternGroupLayout pins what keywordCandidates relies on: a keyword pattern has no
// capture group (it reports its whole match) or the three of quotedSecretValue, of which firstGroup
// takes the one that matched.
func TestKeywordPatternGroupLayout(t *testing.T) {
	v := NewValidator()
	quoted := 0
	for _, re := range v.keywordPatterns {
		switch n := re.NumSubexp(); {
		case n == 3 && strings.HasSuffix(re.String(), quotedSecretValue):
			quoted++
		case n != 0:
			t.Errorf("keyword pattern %q has %d capture groups; keywordCandidates expects 0 or quotedSecretValue's 3", re.String(), n)
		}
	}
	if quoted != 2*len(quotedSecretKeywords) {
		t.Errorf("%d keyword patterns end in quotedSecretValue, want two per stem (%d)", quoted, 2*len(quotedSecretKeywords))
	}
	for _, tc := range []struct {
		m          []int
		start, end int
	}{
		{[]int{0, 12}, -1, -1},
		{[]int{0, 12, 2, 11, -1, -1, -1, -1}, 2, 11},
		{[]int{0, 12, -1, -1, 2, 11, -1, -1}, 2, 11},
		{[]int{0, 12, -1, -1, -1, -1, 2, 11}, 2, 11},
		{[]int{0, 12, -1, -1, -1, -1, -1, -1}, -1, -1},
	} {
		if s, e := firstGroup(tc.m); s != tc.start || e != tc.end {
			t.Errorf("firstGroup(%v) = %d, %d, want %d, %d", tc.m, s, e, tc.start, tc.end)
		}
	}
}

// legacyQuotedTwinList returns the twin patterns of legacyQuotedTwins, sorted by source.
func legacyQuotedTwinList() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, re := range legacyQuotedTwins() {
		out = append(out, re)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// TestLegacyQuotedTwinsAreTheOldPatterns pins legacyQuotedTwins: one twin per pattern that ends in
// quotedSecretValue, its source that pattern's with valueBefore1112 in place of the new value
// grammar, one capture group; and no twin for any other keyword pattern.
func TestLegacyQuotedTwinsAreTheOldPatterns(t *testing.T) {
	v := NewValidator()
	twins := 0
	for _, re := range v.keywordPatterns {
		twin := legacyQuotedTwin(re)
		head, quoted := strings.CutSuffix(re.String(), quotedSecretValue)
		switch {
		case !quoted && twin != nil:
			t.Errorf("keyword pattern %q has a twin, %q", re.String(), twin.String())
		case quoted && twin == nil:
			t.Errorf("keyword pattern %q has no twin", re.String())
		case quoted:
			twins++
			if twin.String() != head+valueBefore1112 || twin.NumSubexp() != 1 {
				t.Errorf("twin of %q is %q with %d groups, want %q with one", re.String(), twin.String(), twin.NumSubexp(), head+valueBefore1112)
			}
		}
	}
	if twins != 2*len(quotedSecretKeywords) || len(legacyQuotedTwins()) != twins {
		t.Errorf("%d keyword patterns have a twin and the map holds %d, want two per stem (%d)", twins, len(legacyQuotedTwins()), 2*len(quotedSecretKeywords))
	}
}

func sortedTexts(ms []detector.Match) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Text)
	}
	sort.Strings(out)
	return out
}

// TestQuotedValueKeepsALaterAssignmentToTheSameKey is the regression of the first version of #1112:
// a value read past an inner quote that really closed it (a backslash is a literal in PowerShell; a
// mixed quote closes a value for the grammar before #1112) ran into the opening quote of a later
// assignment to the same key, and the pattern's scan resumed after that quote, so the later value
// was reported by nothing and redaction left it in cleartext. The grammar before #1112 reported it.
// Now each line reports the long value, as the first version did, and the later value, with the
// span the grammar before #1112 gave it.
func TestQuotedValueKeepsALaterAssignmentToTheSameKey(t *testing.T) {
	v := NewValidator()
	a, b := uriPW(111231, 10), uriPW(111232, 14)
	cases := []struct {
		name, path, line string
		want             []string // exactly these texts
	}{
		{"escaped quote, then the same key", "app.txt",
			`token = "` + a + `\", token = "` + b + `"`, []string{a + `\", token = `, b}},
		{"PowerShell, a backslash is a literal", "creds.ps1",
			`$cred1 = @{ password = "` + a + `\" }; $cred2 = @{ password = "` + b + `" }`,
			[]string{a + `\" }; $cred2 = @{ password = `, b}},
		{"mixed quotes, then the same key", "app.txt",
			`password = "` + a + `', password = "` + b + `"`, []string{a + `', password = `, b}},
		{"single quote, mixed quotes, then the same key", "app.txt",
			`secret = '` + a + `", secret = '` + b + `'`, []string{a + `", secret = `, b}},
	}
	for _, tc := range cases {
		got, want := sortedTexts(secretsOn(t, v, tc.line, tc.path)), append([]string(nil), tc.want...)
		sort.Strings(want)
		if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("%s: %q: got texts %q, want exactly %q", tc.name, tc.line, got, want)
		}
	}
}

// TestQuotedValueTruncationDoesNotComeBack pins dropContainedFallbacks. The value before #1112
// stopped at the inner quote is a fallback candidate inside the long value, never a candidate of its
// own; when the long value is reported, it is not a second finding of the same bytes.
func TestQuotedValueTruncationDoesNotComeBack(t *testing.T) {
	v := NewValidator()
	a, b := uriPW(111241, 10), uriPW(111242, 11)
	c := uriPW(111244, 14)
	cases := []struct{ name, line, whole, truncated string }{
		{"escaped quote, JSON", `{"password": "` + a + `\"` + b + `"}`, a + `\"` + b, a + `\`},
		{"apostrophe inside double quotes", `password: "` + a + "'" + b + `"`, a + "'" + b, a},
		{"double quote inside single quotes", `secret = '` + a + `"` + b + `'`, a + `"` + b, a},
		{"escaped quote, header key", `{"headers": {"x-api-key": "` + a + `\"` + b + `"}}`, a + `\"` + b, a + `\`},
		// The value before #1112 here is a second assignment inside the long value, ending where it ends.
		{"assignment inside the value, at its end", `token = "x\"` + b + ` token = '` + c + `"`, `x\"` + b + ` token = '` + c, c},
	}
	for _, tc := range cases {
		for _, k := range v.keywordCandidates(tc.line) {
			if k.text == tc.truncated && !k.fallback {
				t.Errorf("%s: %q: the truncation %q is a keyword candidate of its own", tc.name, tc.line, k.text)
			}
		}
		ms := secretsOn(t, v, tc.line, "config.txt")
		if len(ms) != 1 || ms[0].Text != tc.whole {
			t.Errorf("%s: %q: got [%s], want one finding, the whole value %q", tc.name, tc.line, strings.Join(describeAll(ms), "; "), tc.whole)
		}
	}
	// Containment is judged against the furthest end among the findings starting at or before the
	// fallback, not the last of them: here the AWS key starts after the long value and before the
	// nested assignment, and ends before it.
	key := buildTestToken("AK", "IA", "Q7R2T9X4", "B6N3M8K5")
	line := `token = "x\"` + b + ` ` + key + ` token = '` + c + `' rest"`
	got := map[string]string{}
	for _, m := range secretsOn(t, v, line, "config.txt") {
		got[m.Text] = m.Type
	}
	if whole := `x\"` + b + ` ` + key + ` token = '` + c + `' rest`; len(got) != 2 || got[key] != "AWS_ACCESS_KEY" || got[whole] == "" {
		t.Errorf("%q: got %v, want the whole value %q and the AWS_ACCESS_KEY %q, and not %q", line, got, whole, key, c)
	}
}

// TestQuotedValueFallbackReportsWhenTheLongValueDoesNot is the other half of the rule: the long
// value is a candidate like any other, and when it scores below the threshold, the value before
// #1112 inside it is reported as it was before #1112. On this line the first version of #1112
// reported nothing at all: the long value `<10>\", ` scores under 60, and it swallowed the second.
func TestQuotedValueFallbackReportsWhenTheLongValueDoesNot(t *testing.T) {
	v, before := NewValidator(), validatorBefore1112(t)
	a, b := uriPW(111231, 10), uriPW(111232, 14)
	line := `{"token": "` + a + `\", "token": "` + b + `"}`
	long := a + `\", `
	was, is := secretsOn(t, before, line, "creds.json"), secretsOn(t, v, line, "creds.json")
	for _, m := range is {
		if m.Text == long {
			t.Fatalf("precondition: the long value %q is reported, at %.0f; this line no longer tests the fallback", long, m.Confidence)
		}
	}
	if w, g := strings.Join(describeAll(was), "; "), strings.Join(describeAll(is), "; "); w != g || len(was) != 2 {
		t.Errorf("%q: got [%s], want what the grammar before #1112 reports, two findings [%s]", line, g, w)
	}
}

// TestQuotedValueFallbackYieldsToAnotherPath pins the guard in dropContainedFallbacks: a fallback
// span that another candidate claims too is that candidate's, so its finding stays even inside a
// reported long value. Here the provider literal claims the bytes before the apostrophe as an
// AWS_ACCESS_KEY; the first version of #1112 reported it next to the long value, and so does this one.
func TestQuotedValueFallbackYieldsToAnotherPath(t *testing.T) {
	v := NewValidator()
	key := buildTestToken("AK", "IA", "Q7R2T9X4", "B6N3M8K5")
	rest := uriPW(111261, 12)
	line := `token = "` + key + "'" + rest + `"`
	got := map[string]string{}
	for _, m := range secretsOn(t, v, line, "app.txt") {
		got[m.Text] = m.Type
	}
	if got[key] != "AWS_ACCESS_KEY" || got[key+"'"+rest] == "" || len(got) != 2 {
		t.Errorf("%q: got %v, want the AWS_ACCESS_KEY %q and the whole value %q", line, got, key, key+"'"+rest)
	}
}

// TestQuotedLegacyScanOnlyPastAnInnerQuote shows that a line on which no quoted value holds a quote
// runs no pattern beyond the ones it ran before #1112, and allocates nothing for the fallbacks.
// readPastInnerQuote is the only way to the twin patterns in appendLegacyQuoted; it is false for
// every keyword pattern's matches on such lines, where appendLegacyQuoted appends nothing and
// dropContainedFallbacks returns its input as it is; it is true on the lines that need a twin.
func TestQuotedLegacyScanOnlyPastAnInnerQuote(t *testing.T) {
	v := NewValidator()
	a, b := uriPW(111251, 12), uriPW(111252, 14)
	// No value ends in an odd backslash: before a later quote on its line, that backslash escapes it,
	// and the value holds a quote.
	values := []string{a, a + `\\` + b, a + `\n` + b, a + `\u00e9` + b, `C:\` + a + `\` + b, a + " " + b, a[:6] + `\x`, a + `\\`}
	shapes := []string{`%s = "%s"`, `%s: "%s"`, `{"%s": "%s"}`, `%s = '%s'`, `{'%s': '%s'}`, `%s = "%s'`, `%s = '%s"`,
		`%s = "%s", %[1]s = "` + b + `"`, `{"%s": "%s", "%[1]s": "` + b + `"}`}
	matched := 0
	for _, key := range []string{"password", "api_key", "api-key", "token", "x-api-key"} {
		for _, shape := range shapes {
			for _, value := range values {
				line := fmt.Sprintf(shape, key, value)
				for _, pattern := range v.keywordPatterns {
					found := pattern.FindAllStringSubmatchIndex(line, -1)
					if len(found) > 0 {
						matched++
					}
					if readPastInnerQuote(line, found) {
						t.Errorf("%q: pattern %q reads past an inner quote on a line with none", line, pattern.String())
					}
					if got := appendLegacyQuoted(nil, line, pattern, found); len(got) != 0 {
						t.Errorf("%q: pattern %q appended %d candidates on a line with no inner quote", line, pattern.String(), len(got))
					}
					if !raceEnabled {
						if n := testing.AllocsPerRun(5, func() { appendLegacyQuoted(nil, line, pattern, found) }); n != 0 {
							t.Errorf("%q: appendLegacyQuoted allocates %.0f times for pattern %q", line, n, pattern.String())
						}
					}
				}
				var cands []scopedCandidate
				for _, k := range v.keywordCandidates(line) {
					if k.fallback {
						t.Errorf("%q: fallback candidate %q on a line with no inner quote", line, k.text)
					}
					cands = append(cands, scopedCandidate{candidate: k, method: "keyword_pattern", threshold: 60})
				}
				results := []spannedMatch{{start: 0, end: 1}, {start: 0, end: len(line)}}
				if got := dropContainedFallbacks(results, cands); len(got) != 2 || &got[0] != &results[0] {
					t.Errorf("%q: dropContainedFallbacks changed the results of a line with no fallback", line)
				}
				if !raceEnabled {
					if n := testing.AllocsPerRun(5, func() { dropContainedFallbacks(results, cands) }); n != 0 {
						t.Errorf("%q: dropContainedFallbacks allocates %.0f times on a line with no fallback", line, n)
					}
				}
			}
		}
	}
	if matched < 300 {
		t.Errorf("only %d pattern matches over the lines with no inner quote; the check is close to vacuous", matched)
	}
	for _, line := range []string{`token = "` + a + `\", token = "` + b + `"`, `password: "` + a + "'" + b + `"`, `secret = '` + a + `"` + b + `'`} {
		needs := false
		for _, pattern := range v.keywordPatterns {
			needs = needs || readPastInnerQuote(line, pattern.FindAllStringSubmatchIndex(line, -1))
		}
		if !needs {
			t.Errorf("%q: no keyword pattern reads past an inner quote", line)
		}
	}
}

// TestQuotedFallbackAtANewValueIsNotACandidate: a value the grammar before #1112 finds at the span of
// a value the new grammar found is that value, not a second candidate.
func TestQuotedFallbackAtANewValueIsNotACandidate(t *testing.T) {
	v := NewValidator()
	a, b, c := uriPW(111271, 10), uriPW(111272, 11), uriPW(111273, 14)
	line := `token = "` + a + `\"` + b + `"; token = "` + c + `"`
	spans := map[[2]int]int{}
	for _, k := range v.keywordCandidates(line) {
		spans[[2]int{k.start, k.end}]++
	}
	for span, n := range spans {
		if n != 1 {
			t.Errorf("%q: span %v (%q) is %d keyword candidates, want one", line, span, line[span[0]:span[1]], n)
		}
	}
	if len(spans) != 3 {
		t.Errorf("%q: %d distinct candidate spans, want 3 (the whole first value, its truncation, the second value)", line, len(spans))
	}
}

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
// Now each line reports the long value, as the first version did, the later value, with the span
// the grammar before #1112 gave it, and the first value up to its inner quote, as before #1112,
// because the long value scores lower than it (TestQuotedFallbackKeepsItsBand).
func TestQuotedValueKeepsALaterAssignmentToTheSameKey(t *testing.T) {
	v, before := NewValidator(), validatorBefore1112(t)
	a, b := uriPW(111231, 10), uriPW(111232, 14)
	cases := []struct {
		name, path, line string
		want             []string // exactly these texts
	}{
		{"escaped quote, then the same key", "app.txt",
			`token = "` + a + `\", token = "` + b + `"`, []string{a + `\", token = `, a + `\`, b}},
		{"PowerShell, a backslash is a literal", "creds.ps1",
			`$cred1 = @{ password = "` + a + `\" }; $cred2 = @{ password = "` + b + `" }`,
			[]string{a + `\" }; $cred2 = @{ password = `, a + `\`, b}},
		{"mixed quotes, then the same key", "app.txt",
			`password = "` + a + `', password = "` + b + `"`, []string{a + `', password = `, a, b}},
		{"single quote, mixed quotes, then the same key", "app.txt",
			`secret = '` + a + `", secret = '` + b + `'`, []string{a + `", secret = `, a, b}},
	}
	for _, tc := range cases {
		got, want := sortedTexts(secretsOn(t, v, tc.line, tc.path)), append([]string(nil), tc.want...)
		sort.Strings(want)
		if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("%s: %q: got texts %q, want exactly %q", tc.name, tc.line, got, want)
		}
		checkInvariant1112(t, tc.name, before, v, tc.line, tc.path)
	}
}

// TestQuotedValueTruncationDoesNotComeBack pins dropContainedFallbacks. The value before #1112
// stopped at the inner quote is a fallback candidate inside the long value, never a candidate of its
// own; when the long value is reported at least as high, it is not a second finding of the same
// bytes. These are the lines #1112 is for: on each, the whole value scores what the truncation did.
func TestQuotedValueTruncationDoesNotComeBack(t *testing.T) {
	v, before := NewValidator(), validatorBefore1112(t)
	a, b := uriPW(111241, 10), uriPW(111242, 11)
	cases := []struct{ name, line, whole, truncated string }{
		{"escaped quote, JSON", `{"password": "` + a + `\"` + b + `"}`, a + `\"` + b, a + `\`},
		{"apostrophe inside double quotes", `password: "` + a + "'" + b + `"`, a + "'" + b, a},
		{"double quote inside single quotes", `secret = '` + a + `"` + b + `'`, a + `"` + b, a},
		{"escaped quote, header key", `{"headers": {"x-api-key": "` + a + `\"` + b + `"}}`, a + `\"` + b, a + `\`},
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
		was := secretsOn(t, before, tc.line, "config.txt")
		if len(was) != 1 || was[0].Text != tc.truncated || len(ms) != 1 || ms[0].Confidence != was[0].Confidence {
			t.Errorf("%s: %q: precondition: the grammar before #1112 reports [%s], want the truncation %q at the whole value's confidence",
				tc.name, tc.line, strings.Join(describeAll(was), "; "), tc.truncated)
		}
	}
}

// TestQuotedValueNestedAssignmentKeepsItsBand: where the value before #1112 is a second assignment
// inside the long value, it is reported next to it when the long value scores lower, as it was
// before #1112, and dropped when the long value scores at least as high.
func TestQuotedValueNestedAssignmentKeepsItsBand(t *testing.T) {
	v, before := NewValidator(), validatorBefore1112(t)
	b, c := uriPW(111242, 11), uriPW(111244, 14)
	line := `token = "x\"` + b + ` token = '` + c + `"`
	was, is := secretsOn(t, before, line, "config.txt"), secretsOn(t, v, line, "config.txt")
	got := map[string]float64{}
	for _, m := range is {
		got[m.Text] = m.Confidence
	}
	whole := `x\"` + b + ` token = '` + c
	if len(was) != 1 || was[0].Text != c {
		t.Fatalf("precondition: the grammar before #1112 reports [%s], want one finding %q", strings.Join(describeAll(was), "; "), c)
	}
	wantNested := got[whole] < was[0].Confidence
	if _, ok := got[whole]; !ok || (got[c] == was[0].Confidence) != wantNested || len(is) != map[bool]int{true: 2, false: 1}[wantNested] {
		t.Errorf("%q: got [%s], want the whole value %q, and %q at %.0f exactly when the whole value scores lower",
			line, strings.Join(describeAll(is), "; "), whole, c, was[0].Confidence)
	}
	checkInvariant1112(t, "nested", before, v, line, "config.txt")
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
					if k.fallback || k.pastQuote {
						t.Errorf("%q: fallback or long-reading candidate %q on a line with no inner quote", line, k.text)
					}
					cands = append(cands, scopedCandidate{candidate: k, method: "keyword_pattern", threshold: 60})
				}
				results := []spannedMatch{{start: 0, end: 1}, {start: 0, end: len(line)}}
				if got := dropContainedFallbacks(results, cands, nil); len(got) != 2 || &got[0] != &results[0] {
					t.Errorf("%q: dropContainedFallbacks changed the results of a line with no fallback", line)
				}
				if !raceEnabled {
					if n := testing.AllocsPerRun(5, func() { dropContainedFallbacks(results, cands, nil) }); n != 0 {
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

// spanOn locates text on line: the byte span of its only occurrence, or ok false when it occurs
// more than once or not at all. The tests build every value from a distinct seed, so a finding's
// text occurs once on its line.
func spanOn(line, text string) (start, end int, ok bool) {
	i := strings.Index(line, text)
	if i < 0 || strings.Contains(line[i+1:], text) {
		return 0, 0, false
	}
	return i, i + len(text), true
}

// checkInvariant1112 checks the invariant dropContainedFallbacks and the structural sources'
// containment rule keep, on a one-line input: every finding the grammar before #1112 reports
// (before, validatorBefore1112) is either reported by v with the same Text and Confidence, or
// contained in a finding v reports whose Confidence is at least as high. It returns how many of
// before's findings were reported as they were.
func checkInvariant1112(t *testing.T, name string, before, v *Validator, line, path string) (same int) {
	t.Helper()
	was, is := secretsOn(t, before, line, path), secretsOn(t, v, line, path)
	for _, m := range was {
		found := false
		for _, n := range is {
			if n.Text == m.Text && n.Confidence == m.Confidence && n.LineNumber == m.LineNumber {
				found, same = true, same+1
				break
			}
		}
		if found {
			continue
		}
		ms, me, ok := spanOn(line, m.Text)
		if !ok {
			t.Errorf("%s: %q: the grammar before #1112 reports %s, which this test cannot place", name, line, describeQuoted(m))
			continue
		}
		covered := false
		for _, n := range is {
			if ns, ne, ok := spanOn(line, n.Text); ok && ns <= ms && me <= ne && n.Confidence >= m.Confidence {
				covered = true
				break
			}
		}
		if !covered {
			t.Errorf("%s: %q: the grammar before #1112 reports %s; got [%s], where no finding holds it at %.0f or higher",
				name, line, describeQuoted(m), strings.Join(describeAll(is), "; "), m.Confidence)
		}
	}
	return same
}

// TestQuotedFallbackKeepsItsBand is the band half of the additive rule. A value that ends in a
// backslash, then another quoted word on the line: in PowerShell, batch, INI and a single-quoted
// string the backslash is a literal, and the value ends there, as the grammar before #1112 reads it.
// The long reading runs on to the next quote and scores lower. Before this, the long reading
// contained the short one and replaced it, so the secret dropped from HIGH to MEDIUM and the
// pre-commit hook let it through. Now the short one is reported as before #1112, with its Text and
// Confidence, and the long reading next to it.
func TestQuotedFallbackKeepsItsBand(t *testing.T) {
	v, before := NewValidator(), validatorBefore1112(t)
	// The value review measured with. On a value with no vowel, uriPW's alphabet, the INI line's long
	// reading scores under the threshold and only the finding before #1112 is reported, as on main.
	s := buildTestToken("Hx7kQm", "2rTz9L", "w4")
	for _, tc := range []struct{ name, path, line, long string }{
		{"a note after it", "app.txt", `password = "` + s + `\", note = "see the wiki"`, s + `\", note = `},
		{"PowerShell comment", "deploy.ps1", `$password = "` + s + `\" # "prod" account`, s + `\" # `},
		{"INI comment", "app.ini", `password = "` + s + `\"   ; "old" one`, s + `\"   ; `},
		{"YAML flow mapping", "creds.yaml", `creds: {password: "` + s + `\", user: "bob"}`, s + `\", user: `},
	} {
		was := secretsOn(t, before, tc.line, tc.path)
		if len(was) != 1 || was[0].Text != s+`\` {
			t.Fatalf("%s: precondition: the grammar before #1112 reports [%s], want one finding %q", tc.name, strings.Join(describeAll(was), "; "), s+`\`)
		}
		is := secretsOn(t, v, tc.line, tc.path)
		got := map[string]float64{}
		for _, m := range is {
			got[m.Text] = m.Confidence
		}
		if len(is) != 2 || got[s+`\`] != was[0].Confidence {
			t.Errorf("%s: %q: got [%s], want the finding before #1112 (%s) and the long reading %q", tc.name, tc.line,
				strings.Join(describeAll(is), "; "), describeQuoted(was[0]), tc.long)
		}
		if c, ok := got[tc.long]; !ok || c >= was[0].Confidence {
			t.Errorf("%s: %q: the long reading %q is at %v (reported %v), want it reported below %.0f; the line no longer tests the band",
				tc.name, tc.line, tc.long, c, ok, was[0].Confidence)
		}
		checkInvariant1112(t, tc.name, before, v, tc.line, tc.path)
	}
}

// TestQuotedLongReadingKeepsAStructuralFinding: the long reading also runs over what the structural
// sources find, and their containment rule dropped a URI user info password, a curl -u credential,
// a Bearer token and a Basic credential inside it, reported at 100 before #1112, leaving only the
// long reading's lower score on their bytes. A long reading now holds such a finding only when it
// dominates it.
func TestQuotedLongReadingKeepsAStructuralFinding(t *testing.T) {
	v, before := NewValidator(), validatorBefore1112(t)
	s, u := uriPW(111291, 10), uriPW(111292, 13)
	basic := buildTestToken("c3ZjOl", "BxOHdM", "bTN4Wm", "s3UnQ=")
	for _, tc := range []struct{ name, path, line, structural string }{
		{"URI user info", "app.txt", `password = "` + s + `\" then https://svc:` + u + `@db.invalid/x"`, u},
		{"URI user info, single-quoted", "app.txt", `password = '` + s + `" then https://svc:` + u + `@db.invalid/x'`, u},
		{"curl -u", "run.sh", `token = "` + s + `\" ; curl -u svc:` + u + ` https://x.invalid/"`, u},
		{"Bearer", "app.txt", `secret = "` + s + `\" Authorization: Bearer ` + u + `9Qv"`, u + "9Qv"},
		{"Basic", "app.txt", `token = "` + s + `\" Authorization: Basic ` + basic + `"`, basic},
	} {
		if n := checkInvariant1112(t, tc.name, before, v, tc.line, tc.path); n == 0 {
			t.Errorf("%s: %q: no finding of the grammar before #1112 is reported as it was", tc.name, tc.line)
		}
		precondition := false
		for _, m := range secretsOn(t, before, tc.line, tc.path) {
			precondition = precondition || m.Text == tc.structural
		}
		if !precondition {
			t.Errorf("%s: %q: precondition: the grammar before #1112 does not report %q", tc.name, tc.line, tc.structural)
		}
		reported := false
		for _, m := range secretsOn(t, v, tc.line, tc.path) {
			reported = reported || m.Text == tc.structural
		}
		if !reported {
			t.Errorf("%s: %q: the structural finding %q is not reported", tc.name, tc.line, tc.structural)
		}
	}
}

// TestQuotedInvariantOverTheReviewLines runs checkInvariant1112 over the lines review measured #1216
// on, each with values built from its own seed, and the PR's own shapes.
func TestQuotedInvariantOverTheReviewLines(t *testing.T) {
	v, before := NewValidator(), validatorBefore1112(t)
	p1, p2, t1, t2, t3 := uriPW(111301, 10), uriPW(111302, 11), uriPW(111303, 10), uriPW(111304, 14), uriPW(111305, 14)
	lines := []struct{ path, line string }{
		{"a.json", `{"password": "` + p1 + `\"` + p2 + `"}`},
		{"a.json", `{"password": "` + p1 + `\"` + p2 + `", "token": "` + t2 + `"}`},
		{"a.json", `{"password": "` + p1 + p2 + `\\", "token": "` + t2 + `"}`},
		{"a.txt", `password: "` + p1 + "'" + p2 + `"`},
		{"a.txt", `password = '` + p1 + `"` + p2 + `'`},
		{"a.txt", `password = "` + t1 + `Ab", token = "` + t2 + `"`},
		{"a.txt", `token = "` + t1 + `Ab", token = "` + t2 + `"`},
		{"a.txt", `token = "` + t1 + `\", token = "` + t2 + `"`},
		{"a.txt", `password = "` + t1 + `\"; api_key = "` + t2 + `"`},
		{"a.ps1", `$cred1 = @{ password = "` + t1 + `\" }; $cred2 = @{ password = "` + t2 + `" }`},
		{"a.sh", `curl -H "token: ` + t1 + `AbCd" -H "token: ` + t2 + `" https://x.invalid`},
		{"a.txt", `password = "` + t1 + `\"`},
		{"a.txt", `password = "` + t1 + `Ab"  # don't share`},
		{"a.txt", `password = "` + t1 + `Ab'`},
		{"a.yaml", `  password: "` + p1 + `\"` + p2 + `"`},
		{"a.json", `{"secret": "` + strings.Repeat(`a\"`, 40) + p2 + `"}`},
		{"a.json", `{"token": "` + t1 + `\", "token": "` + t2 + `"}`},
		{"a.txt", `secret = '` + t1 + `", secret = '` + t2 + `'`},
		{"a.txt", `password = "` + t1 + `', password = "` + t2 + `"`},
		{"a.txt", `token = "` + t1 + `\", token = "` + t2 + `", token = "` + t3 + `"`},
		{"a.env", `PASSWORD="` + t1 + `\"`},
		{"a.txt", `secret = "` + buildTestToken(`C:\keys`, `\prod\`) + `", secret = "` + t2 + `"`},
		{"a.txt", `password = 'it''s ` + t1 + `', password = '` + t2 + `'`},
		{"a.bat", `set PASSWORD="` + t1 + `\" & echo "done"`},
		{"a.sql", `INSERT INTO t (password, note) VALUES ("` + t1 + `\", "first login");`},
	}
	same := 0
	for i, l := range lines {
		same += checkInvariant1112(t, fmt.Sprintf("line %d", i+1), before, v, l.line, l.path)
	}
	if same < 20 {
		t.Errorf("only %d findings of the grammar before #1112 are reported as they were over these lines; the check is close to vacuous", same)
	}
}

// TestDominates pins the comparison dropContainedFallbacks and the structural sources use, on the
// validator's own confidence and ceiling.
func TestDominates(t *testing.T) {
	mk := func(conf, ceiling float64) spannedMatch {
		m := spannedMatch{match: detector.Match{Confidence: conf, Metadata: map[string]any{}}}
		if ceiling > 0 {
			m.match.Metadata[ConfidenceCeilingKey] = ceiling
		}
		return m
	}
	for _, tc := range []struct {
		name string
		o, f spannedMatch
		want bool
	}{
		{"higher", mk(100, 0), mk(85, 0), true},
		{"equal", mk(97, 0), mk(97, 0), true},
		{"lower", mk(85, 0), mk(100, 0), false},
		// A lower ceiling: the bridge adds one adjustment to both and clamps each to its own
		// ceiling, so +15 would take f to 100 and leave o at 90.
		{"higher but a lower ceiling", mk(90, 90), mk(85, 0), false},
		{"higher, f has the lower ceiling", mk(95, 0), mk(85, 90), true},
		{"f over its ceiling counts at its ceiling", mk(85, 85), mk(100, 85), true},
		{"o over its ceiling counts at its ceiling", mk(100, 85), mk(90, 90), false},
		{"both at one ceiling", mk(80, 80), mk(80, 80), true},
	} {
		if got := dominates(tc.o, tc.f); got != tc.want {
			t.Errorf("%s: dominates = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestDropContainedFallbacksRules pins the rules dropContainedFallbacks applies to a line's
// findings, apart from the scoring that produces them.
func TestDropContainedFallbacksRules(t *testing.T) {
	res := func(start, end int, conf float64) spannedMatch {
		return spannedMatch{start: start, end: end, match: detector.Match{Text: fmt.Sprint(start, "-", end), Confidence: conf}}
	}
	cand := func(start, end int, fallback bool) scopedCandidate {
		return scopedCandidate{candidate: candidate{start: start, end: end, fallback: fallback}}
	}
	texts := func(rs []spannedMatch) string {
		var out []string
		for _, r := range rs {
			out = append(out, r.match.Text)
		}
		return strings.Join(out, " ")
	}
	long, short := res(10, 40, 85), res(10, 20, 100)
	cands := []scopedCandidate{cand(10, 40, false), cand(10, 20, true)}
	for _, tc := range []struct {
		name    string
		results []spannedMatch
		cands   []scopedCandidate
		aws     []spannedMatch
		want    string
	}{
		{"contained, scored lower: kept", []spannedMatch{long, short}, cands, nil, "10-40 10-20"},
		{"contained, scored at least as high: dropped", []spannedMatch{res(10, 40, 100), short}, cands, nil, "10-40"},
		{"not contained: kept", []spannedMatch{res(10, 19, 100), short}, []scopedCandidate{cand(10, 19, false), cand(10, 20, true)}, nil, "10-19 10-20"},
		{"claimed by another candidate too: kept", []spannedMatch{res(10, 40, 100), short}, append(cands, cand(10, 20, false)), nil, "10-40 10-20"},
		{"claimed by the AWS-secret path: kept", []spannedMatch{res(10, 40, 100), short}, cands, []spannedMatch{res(10, 20, 90)}, "10-40 10-20"},
		{"a wider finding further left, scored higher: dropped", []spannedMatch{res(0, 45, 100), res(12, 30, 70), res(15, 25, 90)},
			[]scopedCandidate{cand(0, 45, false), cand(12, 30, false), cand(15, 25, true)}, nil, "0-45 12-30"},
		{"only the nearer one contains, scored lower: kept", []spannedMatch{res(0, 14, 100), res(12, 30, 70), res(15, 25, 90)},
			[]scopedCandidate{cand(0, 14, false), cand(12, 30, false), cand(15, 25, true)}, nil, "0-14 12-30 15-25"},
		{"only the nearer one contains, scored higher: dropped", []spannedMatch{res(0, 14, 100), res(12, 30, 95), res(15, 25, 90)},
			[]scopedCandidate{cand(0, 14, false), cand(12, 30, false), cand(15, 25, true)}, nil, "0-14 12-30"},
		{"ends where the fallback ends: dropped", []spannedMatch{res(5, 20, 100), short},
			[]scopedCandidate{cand(5, 20, false), cand(10, 20, true)}, nil, "5-20"},
	} {
		if got := texts(dropContainedFallbacks(tc.results, tc.cands, tc.aws)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

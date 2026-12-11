// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Tests for the quoted value grammar of the two keyword assignment patterns, quotedSecretValue
// (#1112). Values come from uriPW (uri_userinfo_test.go), built at run time, so no source line
// holds a key beside a value.

// valueBefore1112 is the value half the two keyword assignment patterns had before #1112.
const valueBefore1112 = `["']([^"']{8,})["']`

// validatorBefore1112 returns a validator whose keyword assignment patterns are the ones shipped
// before #1112, and nothing else changed: the oracle for what the new grammar must keep.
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

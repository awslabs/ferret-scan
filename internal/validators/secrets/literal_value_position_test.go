// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"slices"
	"strings"
	"testing"
)

// Tests for round 3 of #1268: a value whose first `#`, `;` or `,` is its eighth byte was matched by
// neither the unquoted patterns (eight value bytes before the first of the three) nor the literal
// patterns (eight bytes, the eighth a value byte), so `DB_PASSWORD=Hn4vQ8z#Lp2Xk7mRt` reported
// nothing while the same value glued one byte earlier or later was reported whole. And a run of the
// three (`#;`, `,,`) was not glued at all. See compileLiteralUnquotedPatterns and literalValueEnd.
//
// Every value is made up and assembled at run time, as in literal_value_verdict_test.go.

// band1268 is the band a confidence is reported in, as shared.GetConfidenceLevel draws it.
func band1268(confidence float64) string {
	switch {
	case confidence >= 90:
		return "HIGH"
	case confidence >= 60:
		return "MEDIUM"
	}
	return "LOW"
}

// positionFile is a file the position table writes its value into: path, the lines before the
// assignment, the assignment up to its value, and the band a whole value there is reported in (the
// band of the same value with no glued byte: an `export` line in a shell script gets no
// configuration boost).
type positionFile struct {
	path, before, assign, band string
}

var positionFiles = []positionFile{
	{".env", "APP_ENV=staging\n", "DB_PASSWORD=", "HIGH"},
	{"config.yaml", "db:\n  host: db.internal\n", "  password: ", "HIGH"},
	{"deploy.sh", "#!/bin/sh\nset -e\n", "export DB_PASSWORD=", "MEDIUM"},
}

// expectedAtPosition is what the rules of literalValueEnd say a value of verdictPW with glue byte g
// after its first k bytes reports in f: the texts, in byte order.
//
//   - k == 0: the value starts with the glued byte, and a `#`, `;` or `,` straight after the delimiter
//     is no value, as before (in YAML a `#` there starts a comment, in a shell script a `;` there ends
//     the command).
//   - a `;` or `,` after a head of eight bytes or more, when the rest is eight bytes or more as well:
//     a list of two credentials, each reported on its own, as `KEY=<v1>,<v2>` always was (the
//     list-tail walk reads a `;` as a separator in a shell script too).
//   - a `;` in a shell script ends the command: the value is the part before it, reported when it
//     has eight bytes.
//   - anything else: the whole value.
func expectedAtPosition(f positionFile, g byte, k int) []string {
	pw := verdictPW
	switch {
	case k == 0:
		return nil
	case g != '#' && k >= minUnquotedValue && len(pw)-k >= minUnquotedValue:
		return []string{pw[:k], pw[k:]}
	case g == ';' && strings.HasSuffix(f.path, ".sh"):
		if k >= minUnquotedValue {
			return []string{pw[:k]}
		}
		return nil
	}
	return []string{pw[:k] + string(g) + pw[k:]}
}

// TestIssue1268GlueAtEveryPosition writes verdictPW with one `#`, `;` or `,` after each of its first
// twelve bytes into a `.env`, a `config.yaml` and a shell script, and checks the texts and their band.
// Position 8 is the one the literal patterns missed until round 3.
func TestIssue1268GlueAtEveryPosition(t *testing.T) {
	v := NewValidator()
	for _, f := range positionFiles {
		for _, g := range []byte{'#', ';', ','} {
			for p := 1; p <= 12; p++ {
				k := p - 1
				value := verdictPW[:k] + string(g) + verdictPW[k:]
				content := f.before + f.assign + value + "\n"
				got := scan1268(t, v, content, f.path, unquotedValueGrammarFor(f.path))
				want := expectedAtPosition(f, g, k)
				var texts []string
				for _, m := range got {
					texts = append(texts, m.Text)
					if b := band1268(m.Confidence); b != f.band {
						t.Errorf("%s, %q at position %d: %q reports %v, %s; want %s", f.path, g, p, m.Text, m.Confidence, b, f.band)
					}
				}
				if !slices.Equal(texts, want) {
					t.Errorf("%s, %q at position %d: %q gives %q, want %q", f.path, g, p, f.assign+value, texts, want)
				}
			}
		}
	}
}

// A run of glued bytes is glued as one byte is, at the eighth byte as elsewhere: the verifier's q01
// and q02, and the same runs one byte earlier and later. In a shell script a run that holds a `;`
// ends the command.
func TestIssue1268GluedRuns(t *testing.T) {
	v := NewValidator()
	pw := verdictPW
	cases := []struct {
		path, assign string
		k            int
		run          string
		want         []string
	}{
		{".env", "DB_PASSWORD=", 6, "#;", nil},  // q01: the run at bytes 7 and 8
		{".env", "DB_PASSWORD=", 7, "#;", nil},  // q02: at bytes 8 and 9
		{".env", "DB_PASSWORD=", 5, "#;", nil},  // one byte earlier
		{".env", "DB_PASSWORD=", 8, "#;", nil},  // one byte later: a head the unquoted patterns match
		{".env", "DB_PASSWORD=", 10, "#;", nil}, // later still
		{".env", "DB_PASSWORD=", 7, ";;", nil},
		{".env", "DB_PASSWORD=", 7, ",,", nil},
		{".env", "DB_PASSWORD=", 7, "#,", nil},
		{".env", "DB_PASSWORD=", 7, "##", nil},
		{"config.yaml", "password: ", 7, "#;", nil},
		{"deploy.sh", "export DB_PASSWORD=", 7, "#,", nil},
		// A run that holds a `;` ends a shell command: the value is the part before it.
		{"deploy.sh", "export DB_PASSWORD=", 7, "#;", []string{}},
		{"deploy.sh", "export DB_PASSWORD=", 9, ";#", []string{pw[:9]}},
		// A separator run right after a head of eight bytes, before a value of eight: a list.
		{".env", "DB_PASSWORD=", 8, ",,", []string{pw[:8], pw[8:]}},
	}
	for _, c := range cases {
		value := pw[:c.k] + c.run + pw[c.k:]
		want := c.want
		if want == nil {
			want = []string{value}
		}
		got := scan1268(t, v, c.assign+value+"\n", c.path, unquotedValueGrammarFor(c.path))
		texts := make([]string, 0, len(got))
		for _, m := range got {
			texts = append(texts, m.Text)
		}
		if !slices.Equal(texts, want) {
			t.Errorf("%s: %q gives %q, want %q", c.path, c.assign+value, texts, want)
		}
	}
}

// The list rule keeps a value short only where the list-tail walk reports the next member: right
// after a head the unquoted patterns matched, at a run of `;` and `,` only. After a glued `#`, or in a
// value glued in its first eight bytes, nothing reports the next element, so the value runs on over
// it rather than leave it in the copy.
func TestIssue1268ListRuleOnlyWhereTheTailReports(t *testing.T) {
	v := NewValidator()
	a, b := join1268("Abc1", "2345xyz"), join1268("Def6", "7890uvw")
	cases := []struct {
		line string
		want []string
	}{
		{"SECRET=" + a + "," + b, []string{a, b}},
		{"SECRET=" + a + ",," + b, []string{a, b}},
		{"SECRET=" + a + ";;" + b, []string{a, b}},
		{"SECRET=" + a + ",ab," + b, []string{a, b}},
		{"SECRET=" + a + "#x," + b, []string{a + "#x," + b}},
		{"SECRET=" + a + "#," + b, []string{a + "#," + b}},
		{"SECRET=Ab#" + a[2:] + "," + b, []string{"Ab#" + a[2:] + "," + b}},
		{"SECRET=ab,," + b, []string{"ab,," + b}},
	}
	for _, c := range cases {
		got := scan1268(t, v, c.line+"\n", ".env", grammarConfigLiteral)
		texts := make([]string, 0, len(got))
		for _, m := range got {
			texts = append(texts, m.Text)
		}
		slices.Sort(texts)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(texts, want) {
			t.Errorf("%q gives %q, want %q", c.line, texts, want)
		}
	}
}

// TestIssue1268VerifierRows are the rows of the round-3 verification, and the neighbours they are
// compared with. A row reports exactly want (nil: nothing) at band.
func TestIssue1268VerifierRows(t *testing.T) {
	v := NewValidator()
	pw := verdictPW
	cases := []struct {
		id, path, content string
		want              []string
		band              string
	}{
		{"p06", ".env", "DB_PASSWORD=" + pw[:6] + "#" + pw[6:], []string{pw[:6] + "#" + pw[6:]}, "HIGH"},
		{"p07", ".env", "DB_PASSWORD=" + pw[:7] + "#" + pw[7:], []string{pw[:7] + "#" + pw[7:]}, "HIGH"},
		{"p08", ".env", "DB_PASSWORD=" + pw[:8] + "#" + pw[8:], []string{pw[:8] + "#" + pw[8:]}, "HIGH"},
		{"p20", ".env", "DB_PASSWORD=" + pw[:7] + ";" + pw[7:], []string{pw[:7] + ";" + pw[7:]}, "HIGH"},
		{"p21", ".env", "DB_PASSWORD=" + pw[:7] + "," + pw[7:], []string{pw[:7] + "," + pw[7:]}, "HIGH"},
		{"p22", "config.yaml", "db:\n  password: " + pw[:7] + "#" + pw[7:], []string{pw[:7] + "#" + pw[7:]}, "HIGH"},
		{"p23", "deploy.sh", "#!/bin/sh\nexport DB_PASSWORD=" + pw[:7] + "#" + pw[7:], []string{pw[:7] + "#" + pw[7:]}, "MEDIUM"},
		{"q09", ".env", "PASSWORD=" + pw[:7] + "," + pw[7:], []string{pw[:7] + "," + pw[7:]}, "HIGH"},
		// The four rows decided by the rules: nine bytes, a seven-byte word or seven digits before a
		// value, seven bytes and `#old`. Each holds a real value of eight bytes or more, so each is
		// reported whole, as the same line is with the glued byte one position earlier or later.
		{"q04", ".env", "DB_PASSWORD=" + pw[:7] + "#L", []string{pw[:7] + "#L"}, "MEDIUM"},
		{"q05", ".env", "DB_PASSWORD=" + pw[:3] + "#" + pw[3:7], []string{pw[:3] + "#" + pw[3:7]}, "MEDIUM"},
		{"q07", ".env", "DB_PASSWORD=" + join1268("exam", "ple#") + pw, []string{join1268("exam", "ple#") + pw}, "HIGH"},
		{"q07-6", ".env", "DB_PASSWORD=" + join1268("sam", "ple#") + pw, []string{join1268("sam", "ple#") + pw}, "HIGH"},
		{"q07-8", ".env", "DB_PASSWORD=" + join1268("exam", "ples#") + pw, []string{join1268("exam", "ples#") + pw}, "HIGH"},
		{"q08", ".env", "API_KEY=" + join1268("123", "4567,") + pw, []string{join1268("123", "4567,") + pw}, "HIGH"},
		{"q08-6", ".env", "API_KEY=" + join1268("123", "456,") + pw, []string{join1268("123", "456,") + pw}, "HIGH"},
		{"q08-8", ".env", "API_KEY=" + join1268("123", "45678,") + pw, []string{join1268("123", "45678,") + pw}, "HIGH"},
		{"q11", ".env", "DB_PASSWORD=" + pw[:7] + "#old", []string{pw[:7] + "#old"}, "HIGH"},
		{"q11-8", ".env", "DB_PASSWORD=" + pw[:8] + "#old", []string{pw[:8] + "#old"}, "HIGH"},
		// Silent, as before: under eight bytes, plain pieces, a comment after a space.
		{"q03", ".env", "DB_PASSWORD=" + pw[:7] + "#", nil, ""},
		{"q06", "config.yaml", "db:\n  password: " + join1268("user", "123#user456"), nil, ""},
		{"q10", "config.yaml", "db:\n  password: " + join1268("exam", "ple#old"), nil, ""},
		{"q12", ".env", "DB_PASSWORD=" + pw[:7] + " #comment", nil, ""},
	}
	for _, c := range cases {
		got := scan1268(t, v, c.content+"\n", c.path, unquotedValueGrammarFor(c.path))
		texts := make([]string, 0, len(got))
		for _, m := range got {
			texts = append(texts, m.Text)
			if b := band1268(m.Confidence); b != c.band {
				t.Errorf("%s: %q reports %v, %s; want %s", c.id, m.Text, m.Confidence, b, c.band)
			}
		}
		if !slices.Equal(texts, c.want) && !(len(texts) == 0 && c.want == nil) {
			t.Errorf("%s: %q gives %q, want %q", c.id, c.content, texts, c.want)
		}
	}
}

// TestIssue1268NextAssignmentAfterTheWindow pins what the eight-byte windows are for: a match takes
// no more than eight bytes of value, so an assignment glued after a short value is still found,
// whichever pattern set finds its own value -- one with no glued byte (the unquoted patterns), one
// glued early (literalWindow), one glued at its eighth byte (eighthByteWindow), with and without a
// prefix on its key. And a key of the same stem inside the eight bytes of an earlier value whose
// eighth byte is glued is still found by literalWindow, whose scan eighthByteWindow does not share.
func TestIssue1268NextAssignmentAfterTheWindow(t *testing.T) {
	v := NewValidator()
	first := verdictPW[:7]
	second := join1268("Xy8sU3n", "Ma0wLy5qC")
	cases := []struct{ line, want string }{
		{"A_PASSWORD=" + first + ";B_PASSWORD=" + second, second},
		{"A_PASSWORD=" + first + ",B_PASSWORD=" + second, second},
		{"A_PASSWORD=" + first + ";B_PASSWORD=" + second[:3] + "#" + second[3:], second[:3] + "#" + second[3:]},
		{"A_PASSWORD=" + first + ";B_PASSWORD=" + second[:7] + "#" + second[7:], second[:7] + "#" + second[7:]},
		{"A_PASSWORD=" + first + ",B_PASSWORD=" + second[:7] + "#" + second[7:], second[:7] + "#" + second[7:]},
		{"A_PASSWORD=" + first + ";PASSWORD=" + second[:7] + "#" + second[7:], second[:7] + "#" + second[7:]},
		{"pwd=a;pwd=b#" + second[:10], "b#" + second[:10]},
	}
	for _, c := range cases {
		got := scan1268(t, v, c.line+"\n", ".env", grammarConfigLiteral)
		texts := make([]string, 0, len(got))
		for _, m := range got {
			texts = append(texts, m.Text)
		}
		if !slices.Equal(texts, []string{c.want}) {
			t.Errorf("%q gives %q, want only the second key's value %q", c.line, texts, c.want)
		}
	}
}

// eighthByteWindow matches exactly where literalWindow does not on the same eight bytes: the windows
// differ in the eighth byte only, so the two sets never claim one key twice.
func TestLiteralWindowsAreDisjoint(t *testing.T) {
	v := NewValidator()
	n := len(secretAssignmentKeywords)
	if got := len(v.literalUnquotedPatterns); got != 2*n {
		t.Fatalf("%d literal patterns, want %d: one per keyword and window", got, 2*n)
	}
	for _, value := range []string{
		verdictPW[:7] + "#" + verdictPW[7:], verdictPW[:3] + "#" + verdictPW[3:], verdictPW[:6] + "#;" + verdictPW[6:],
		verdictPW[:7] + "," + verdictPW[7:], verdictPW,
	} {
		line := "password=" + value
		for i := 0; i < n; i++ {
			a, b := v.literalUnquotedPatterns[i].MatchString(line), v.literalUnquotedPatterns[n+i].MatchString(line)
			if a && b {
				t.Errorf("%q: both windows of %q match", line, secretAssignmentKeywords[i])
			}
		}
	}
}

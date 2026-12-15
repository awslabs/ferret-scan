// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	stdctx "context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/context"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Tests for the second half of #1268: a value that grows keeps the verdict of the part the patterns
// matched. Its type, filters, ceilings, count and a confidence not lower than the head's are decided
// as under the cut; only its text, columns and redacted span grow. The oracle is the same file read
// with grammarCutAtSeparator, which is how it was read before #1268.
//
// Every value is made up and assembled at run time: no line of this file holds a key and its value
// side by side, a provider token or a JWT, so the repository's own scan finds nothing here.

var (
	verdictPW  = join1268("Wq7rT2m", "Lz9vKx4pB")                         // 16 bytes, the issue's value
	verdictB36 = strings.Repeat(join1268("Wq7rT2m", "Lz9vKx4pB"), 3)[:36] // a GitHub token's body
	verdictB24 = strings.Repeat(join1268("Wq7rT2m", "Lz9vKx4pB"), 2)[:24] // a Stripe or Slack body
	// The AWS documentation pair, in pieces.
	verdictAKIA   = join1268("AKIA", "IOSFODNN7", "EXAMPLE")
	verdictAWSDoc = join1268("wJalrXUtnFEMI", "/K7MDENG/bPxRfiCY", "EXAMPLEKEY")
)

// verdictJWT is a JWT-shaped value: a header that decodes to {"alg":"HS256"}, a payload and a
// signature, assembled from its decoded parts.
func verdictJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"sub":"1"}`)) + "." + join1268("Wq7rT2mLz9", "vKx4pBn5Jd8Hs2Qw")
}

// verdictFinding is a finding a row expects: its type and its text.
type verdictFinding struct{ typ, text string }

// verdictRow is one file of one line (or two). kv is key, separator and value, joined at run time.
type verdictRow struct {
	id, path string
	kv       [][3]string
	// want is every SECRETS finding the file's own grammar reports. nil means exactly the cut's.
	want []verdictFinding
	// raise: the whole value scores higher than the head the cut reports (a band can rise).
	raise bool
	// atMost, when positive, is the highest confidence any finding may carry.
	atMost float64
}

func (r verdictRow) content() string {
	var b strings.Builder
	for _, kv := range r.kv {
		b.WriteString(kv[0] + kv[1] + kv[2] + "\n")
	}
	return b.String()
}

// scan1268 is the validator's findings for content in a file called path, read under grammar g,
// with their columns assigned as the CLI assigns them.
func scan1268(t *testing.T, v *Validator, content, path string, g unquotedValueGrammar) []detector.Match {
	t.Helper()
	ms, err := v.validateContentGrammar(stdctx.Background(), content, path, sourceLanguageFor(path), g)
	if err != nil {
		t.Fatal(err)
	}
	detector.AssignLineColumns(ms)
	return ms
}

func verdictRows() []verdictRow {
	env := func(id, key, value string, want ...verdictFinding) verdictRow {
		return verdictRow{id: id, path: ".env", kv: [][3]string{{key, "=", value}}, want: want}
	}
	yaml := func(id, key, value string, want ...verdictFinding) verdictRow {
		return verdictRow{id: id, path: "config.yaml", kv: [][3]string{{key, ": ", value}}, want: want}
	}
	generic := func(text string) verdictFinding { return verdictFinding{genericSecretType, text} }
	none := []verdictFinding{}
	tail := func(sep, run string, n int) string { return verdictPW + sep + strings.Repeat(run, n) }
	ghp := "gh" + "p_" + verdictB36
	stripe := "sk_" + "test_" + verdictB24
	slack := "xo" + "xb-123456789012-1234567890123-" + verdictB24
	jwt := verdictJWT()

	rows := []verdictRow{
		// 1. A repetitive or long glued tail lowers the whole value's score; the head's stands.
		env("g01", "DB_PASSWORD", tail("#", "-", 20), generic(tail("#", "-", 20))),
		env("g02", "DB_PASSWORD", tail("#", "=", 20), generic(tail("#", "=", 20))),
		env("g03", "DB_PASSWORD", tail("#", "0", 20), generic(tail("#", "0", 20))),
		env("g05", "DB_PASSWORD", tail("#", "-", 90), generic(tail("#", "-", 90))),
		env("g19", "DB_PASSWORD", tail("#", "ab", 45), generic(tail("#", "ab", 45))),
		env("f10", "DB_PASSWORD", tail("#", "a", 40), generic(tail("#", "a", 40))),
		env("f33", "DB_PASSWORD", tail("#", "Zk9", 150), generic(tail("#", "Zk9", 150))),
		// 2. A value another path types keeps that path's span and type, once; the tail stays.
		env("f16", "GITHUB_TOKEN", ghp+"#old", verdictFinding{"GITHUB_TOKEN", ghp}),
		env("g17", "STRIPE_SECRET_KEY", stripe+"#old", verdictFinding{"STRIPE_API_KEY", stripe}),
		env("g18", "SLACK_TOKEN", slack+",old", verdictFinding{"SLACK_TOKEN", slack}),
		env("f21", "JWT", jwt+"#old", verdictFinding{"JWT_TOKEN", jwt}),
		env("f15", "AWS_SECRET_ACCESS_KEY", verdictAWSDoc+"#old", verdictFinding{"AWS_SECRET_ACCESS_KEY", verdictAWSDoc}),
		{id: "g20", path: ".env", kv: [][3]string{{"AWS_ACCESS_KEY_ID", "=", verdictAKIA}, {"AWS_SECRET_ACCESS_KEY", "=", verdictAWSDoc + ",old"}},
			want: []verdictFinding{{"AWS_ACCESS_KEY", verdictAKIA}, {"AWS_SECRET_ACCESS_KEY", verdictAWSDoc}}, atMost: awsDocPlaceholderCeiling},
		// 3. A head the cut drops stays dropped.
		env("g08", "DB_PASSWORD", "your-password-here#old", none...),
		env("g09", "API_KEY", "YOUR_API_KEY_HERE,then", none...),
		yaml("g14", "password", "insert-password-here,then", none...),
		// A published example keeps its ceiling; the AWS documentation key under another name too.
		env("j02", "SECRET", join1268("JBSWY3DP", "EHPK3PXP")+"#old", generic(join1268("JBSWY3DP", "EHPK3PXP")+"#old")),
		env("j03", "SECRET", verdictAWSDoc+"#old", generic(verdictAWSDoc+"#old")),
		// A head scored for what it is keeps its confidence: a listed test value, a dominating word.
		env("j01", "TOKEN", "placeholder_token#prod2024Xk9", generic("placeholder_token#prod2024Xk9")),
		env("j06", "DB_PASSWORD", join1268("secretXY12", "#Wq7rT2mLz9"), generic(join1268("secretXY12", "#Wq7rT2mLz9"))),
		// Not grown over another finding: two keys in one run, and a URI password inside the run.
		env("j04", "pwd", join1268("abc12345#x/pwd=", "Def67890uvw")),
		env("j05", "PASSWORD", join1268("ab#https://u:", "Xk9Lq2Zp7Wm@h.example.com/x")),
		// Bands can rise: the head scored low for its entropy, and the whole value does not.
		{id: "a33", path: ".env", kv: [][3]string{{"MYSQL_ROOT_PASSWORD", "=", join1268("Tr0ub4dor", ";3xyzQ")}},
			want: []verdictFinding{generic(join1268("Tr0ub4dor", ";3xyzQ"))}, raise: true},
		{id: "f31", path: "config.yaml", kv: [][3]string{{"password", ": ", join1268("Summer2024", "#Winter")}},
			want: []verdictFinding{generic(join1268("Summer2024", "#Winter"))}, raise: true},
		{id: "f19", path: "config.yaml", kv: [][3]string{{"password", ": ", join1268("Passw0rd", ",then,words")}},
			want: []verdictFinding{generic(join1268("Passw0rd", ",then,words"))}, raise: true},
		// Lists of short identifiers under a secret key are not new findings.
		yaml("d19", "auth_token", "Bearer,Basic,Digest2", none...),
		yaml("d20", "password", "sha256,pbkdf2,bcrypt", none...),
		yaml("d03", "token", "scope1,scope2,scope3", none...),
		env("d27", "PASSWORD", "user1,user2,user3", none...),
		{id: "d04", path: "settings.ini", kv: [][3]string{{"password", " = ", "md5,sha256"}}, want: none},
		{id: "f30", path: "config.yaml", kv: [][3]string{{"jwt", ": ", "hs256,rs256"}, {"token", ": ", "jwt,oauth2"}}, want: none},
		// A value the cut has no verdict on, and that is no list of identifiers, is new.
		yaml("j11", "password", join1268("Pass1", "#Summer2024"), generic(join1268("Pass1", "#Summer2024"))),
		yaml("a32", "password", join1268("P@ss", ",w0rd#1"), generic(join1268("P@ss", ",w0rd#1"))),
		{id: "a05", path: "app.properties", kv: [][3]string{{"password", "=", join1268("Wq7", ",rT2mLz9vKx4pB")}},
			want: []verdictFinding{generic(join1268("Wq7", ",rT2mLz9vKx4pB"))}},
		env("j13", "PASSWORD", join1268("test", ",test1234"), generic(join1268("test", ",test1234"))),
		// The part before the glued byte is a word, no candidate of its own: the whole value is new.
		env("j14", "PASSWORD", join1268("abcdefgh", "#Xk9Lq2Zp7Wm"), generic(join1268("abcdefgh", "#Xk9Lq2Zp7Wm"))),
	}
	return rows
}

// TestIssue1268KeepsTheCutsVerdict checks every row against the cut's reading of the same file:
// each finding the cut reports is still reported, on the same line and column, with the same type, a
// text that starts with the cut's and a confidence that is not lower; no two findings overlap; and
// the findings are exactly the row's.
func TestIssue1268KeepsTheCutsVerdict(t *testing.T) {
	v := NewValidator()
	for _, r := range verdictRows() {
		content := r.content()
		g := unquotedValueGrammarFor(r.path)
		if g == grammarCutAtSeparator {
			t.Fatalf("%s: %s is read with the cut; the row tests nothing", r.id, r.path)
		}
		cut := scan1268(t, v, content, r.path, grammarCutAtSeparator)
		got := scan1268(t, v, content, r.path, g)
		for _, c := range cut {
			i := slices.IndexFunc(got, func(m detector.Match) bool {
				return m.LineNumber == c.LineNumber && m.StartColumn == c.StartColumn && m.Type == c.Type && strings.HasPrefix(m.Text, c.Text)
			})
			if i < 0 {
				t.Errorf("%s: the cut's %s %q at %d:%d is gone (got %v)", r.id, c.Type, c.Text, c.LineNumber, c.StartColumn, verdictTexts(got))
				continue
			}
			switch m := got[i]; {
			case m.Confidence < c.Confidence:
				t.Errorf("%s: %q reports %v, below the cut's %v on %q", r.id, m.Text, m.Confidence, c.Confidence, c.Text)
			case r.raise && m.Confidence <= c.Confidence:
				t.Errorf("%s: %q reports %v, want above the cut's %v on %q", r.id, m.Text, m.Confidence, c.Confidence, c.Text)
			case !r.raise && m.Text != c.Text && m.Confidence != c.Confidence:
				t.Errorf("%s: %q reports %v, want the cut's %v on %q", r.id, m.Text, m.Confidence, c.Confidence, c.Text)
			}
		}
		for i := range got {
			for j := i + 1; j < len(got); j++ {
				a, b := got[i], got[j]
				if a.LineNumber == b.LineNumber && a.StartColumn < b.EndColumn && b.StartColumn < a.EndColumn {
					t.Errorf("%s: %q and %q overlap", r.id, a.Text, b.Text)
				}
			}
		}
		want := r.want
		if want == nil {
			want = make([]verdictFinding, 0, len(cut))
			for _, c := range cut {
				want = append(want, verdictFinding{c.Type, c.Text})
			}
		}
		if g, w := verdictTexts(got), verdictSorted(want); !slices.Equal(g, w) {
			t.Errorf("%s: %q gives %q, want %q", r.id, content, g, w)
		}
		for _, m := range got {
			if r.atMost > 0 && m.Confidence > r.atMost {
				t.Errorf("%s: %s %q reports %v, above %v", r.id, m.Type, m.Text, m.Confidence, r.atMost)
			}
		}
	}
}

func verdictTexts(ms []detector.Match) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Type+" "+m.Text)
	}
	slices.Sort(out)
	return out
}

func verdictSorted(fs []verdictFinding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.typ+" "+f.text)
	}
	slices.Sort(out)
	return out
}

// The ceilings and the published example hold on a generic value that grows. The AWS documentation
// key and a published TOTP seed under a generic key stay at the ceiling the cut gives them.
func TestIssue1268CeilingsHoldOnAGrownValue(t *testing.T) {
	v := NewValidator()
	for _, r := range verdictRows() {
		if r.id != "j02" && r.id != "j03" && r.id != "f15" && r.id != "g20" {
			continue
		}
		for _, m := range scan1268(t, v, r.content(), r.path, unquotedValueGrammarFor(r.path)) {
			if m.Confidence > publishedExampleCeiling {
				t.Errorf("%s: %s %q reports %v, above the ceiling %v", r.id, m.Type, m.Text, m.Confidence, publishedExampleCeiling)
			}
		}
	}
}

// growLiteralValues grows only a generic finding, and never over another one.
func TestGrowLiteralValuesKeepsTypesAndOthers(t *testing.T) {
	line := "abcdefgh#ijkl efghijkl#mnop"
	typed := []spannedMatch{{start: 0, end: 8, grownEnd: 13, grownConf: 90, match: detector.Match{Type: "AWS_SECRET_ACCESS_KEY", Text: "abcdefgh", Confidence: 15}}}
	if got := growLiteralValues(typed, line)[0]; got.end != 8 || got.match.Text != "abcdefgh" || got.match.Confidence != 15 {
		t.Errorf("a typed finding grew: %+v", got)
	}
	generic := []spannedMatch{{start: 0, end: 8, grownEnd: 13, grownConf: 90, match: detector.Match{Type: genericSecretType, Text: "abcdefgh", Confidence: 80}}}
	if got := growLiteralValues(generic, line)[0]; got.end != 13 || got.match.Text != "abcdefgh#ijkl" || got.match.Confidence != 90 {
		t.Errorf("a generic finding did not grow to its grownEnd at grownConf: %+v", got)
	}
	lower := []spannedMatch{{start: 0, end: 8, grownEnd: 13, grownConf: 70, match: detector.Match{Type: genericSecretType, Text: "abcdefgh", Confidence: 80}}}
	if got := growLiteralValues(lower, line)[0]; got.match.Confidence != 80 {
		t.Errorf("a grown finding's confidence fell to %v", got.match.Confidence)
	}
	other := detector.Match{Type: genericSecretType, Text: "ijkl", Confidence: 100}
	overlapping := []spannedMatch{generic[0], {start: 9, end: 13, match: other}}
	overlapping[0].end, overlapping[0].match.Text, overlapping[0].match.Confidence = 8, "abcdefgh", 80
	if got := growLiteralValues(overlapping, line)[0]; got.end != 8 {
		t.Errorf("a finding grew over another one: %+v", got)
	}
}

// Of two extra values that overlap, the first in byte order is added; none is added over a finding
// the line already reports.
func TestAppendLiteralValuesNeverOverlaps(t *testing.T) {
	v := NewValidator()
	value := join1268("Wq7#", "rT2mLz9vKx4pB")
	line := "DB_PASSWORD" + "=" + value
	start := len(line) - len(value)
	extras := []candidate{
		{text: value[4:], start: start + 4, end: len(line), gateable: true, extra: true},
		{text: value, start: start, end: len(line), gateable: true, extra: true},
	}
	insights := v.contextAnalyzer.AnalyzeContext(line, ".env")
	add := func(results []spannedMatch, extras []candidate) []spannedMatch {
		return v.appendLiteralValues(results, extras, line, 0, ".env", line, insights, false, v.detectEnvironmentType(line), false, "")
	}
	got := add(nil, extras)
	if len(got) != 1 || got[0].start != start || got[0].match.Text != value {
		t.Errorf("two overlapping extras gave %d findings %v, want the first in byte order, %q", len(got), got, value)
	}
	reported := []spannedMatch{{start: start + 4, end: start + 8, match: detector.Match{Type: genericSecretType, Text: value[4:8]}}}
	if got := add(reported, extras[1:]); len(got) != 1 {
		t.Errorf("an extra was added over a reported finding: %v", got)
	}
}

// spanIndex.covers answers as a scan of every span would, on spans that overlap, nest and repeat.
func TestSpanIndexCoversAsAScanDoes(t *testing.T) {
	r := &gateRand{x: 1268}
	for round := 0; round < 200; round++ {
		results := make([]spannedMatch, r.intn(12))
		for i := range results {
			start := r.intn(40)
			results[i] = spannedMatch{start: start, end: start + 1 + r.intn(10)}
		}
		x := newSpanIndex(results)
		for start := 0; start < 52; start++ {
			for end := start + 1; end <= 52; end++ {
				want := false
				for _, s := range results {
					want = want || s.start < end && s.end > start
				}
				if got := x.covers(start, end); got != want {
					t.Fatalf("spans %v: covers(%d, %d) = %v, want %v", results, start, end, got, want)
				}
			}
		}
	}
}

// grownConfidence raises the head's confidence to the whole value's only within both values'
// ceilings and only when the head was not scored for what it is, and never lowers it.
func TestGrownConfidence(t *testing.T) {
	v := NewValidator()
	line := "DB_PASSWORD=" + join1268("Tr0ub4dor", ";3xyzQ")
	whole := join1268("Tr0ub4dor", ";3xyzQ")
	clean := map[string]bool{"not_common_word": true, "not_test_data": true}
	grown := func(whole string, head, ceiling float64, checks map[string]bool) float64 {
		return v.grownConfidence(whole, head, ceiling, checks, line, line, lineKeywordPresent, context.ContextInsights{}, false, "unknown", scopedCandidate{}, 0, 0)
	}
	free := grown(whole, 50, 0, clean)
	if free <= 55 {
		t.Fatalf("precondition: the whole value scores %v, want above 55", free)
	}
	if got := grown(whole, 50, 55, clean); got != 55 {
		t.Errorf("under the head's ceiling 55 the grown value reports %v, want 55", got)
	}
	if got := grown(join1268("JBSWY3DP", "EHPK3PXP"), 10, 0, clean); got != publishedExampleCeiling {
		t.Errorf("a whole value that is a published example reports %v, want its ceiling %v", got, publishedExampleCeiling)
	}
	for _, judged := range []map[string]bool{
		{"not_common_word": false, "not_test_data": true},
		{"not_common_word": true, "not_test_data": false},
		{"not_common_word": true, "not_test_data": true, "global_test_pattern": true},
		{"not_common_word": true, "not_test_data": true, "shell_variable_penalty": true},
		{"not_common_word": true, "not_test_data": true, "not_published_example": false},
	} {
		if got := grown(whole, 50, 0, judged); got != 50 {
			t.Errorf("a head judged %v was raised to %v, want its own 50", judged, got)
		}
	}
	if got := grown(verdictPW+"#"+strings.Repeat("-", 20), 100, 0, clean); got != 100 {
		t.Errorf("a repetitive tail lowered the head's 100 to %v", got)
	}
}

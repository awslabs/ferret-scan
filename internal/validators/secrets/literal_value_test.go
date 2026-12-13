// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"slices"
	"strings"
	"testing"
)

// Tests for #1268: an unquoted value that holds `#`, `;` or `,` was cut there, so it was not
// reported when the byte came in its first eight bytes, and reported and redacted only up to the
// byte when it came later. See literal_value.go.
//
// Every value here is made up, and each is assembled with join1268 so that no line of this file
// holds an assignment the scanner reports.

// join1268 concatenates parts.
func join1268(parts ...string) string { return strings.Join(parts, "") }

// candidatesUnderEveryGrammar is keywordCandidatesFor under each value grammar, concatenated. The
// line gate's contract holds for all of them: a line it rejects has no candidate under any grammar.
func candidatesUnderEveryGrammar(v *Validator, line string) []candidate {
	var out []candidate
	for _, g := range []unquotedValueGrammar{grammarCutAtSeparator, grammarConfigLiteral, grammarShellWord} {
		out = append(out, v.keywordCandidatesFor(line, g)...)
	}
	return out
}

// findings1268 returns the text and confidence of each SECRETS finding in content scanned as path.
func findings1268(t *testing.T, v *Validator, content, path string) map[string]float64 {
	t.Helper()
	ms, err := v.ValidateContent(content, path)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]float64, len(ms))
	for _, m := range ms {
		out[m.Text] = m.Confidence
	}
	return out
}

// grownTo returns where c's value ends as it is reported: its grownEnd when the value runs on,
// else its end.
func grownTo(c candidate) int {
	if c.grownEnd > c.end {
		return c.grownEnd
	}
	return c.end
}

// candidateTexts returns the text each candidate on line is reported with (grown to grownEnd),
// sorted.
func candidateTexts(line string, cs []candidate) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, line[c.start:grownTo(c)])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestUnquotedValueGrammarFor(t *testing.T) {
	cases := map[string]unquotedValueGrammar{
		".env": grammarConfigLiteral, "prod.env": grammarConfigLiteral, ".env.local": grammarConfigLiteral,
		".env.example": grammarConfigLiteral, ".envrc": grammarConfigLiteral, "app/.ENV": grammarConfigLiteral,
		`C:\app\.env.production`: grammarConfigLiteral, "db.properties": grammarConfigLiteral,
		"php.ini": grammarConfigLiteral, "setup.cfg": grammarConfigLiteral, "app.conf": grammarConfigLiteral,
		"my.cnf": grammarConfigLiteral, "values.yaml": grammarConfigLiteral, "ci.YML": grammarConfigLiteral,
		"run.sh": grammarShellWord, "x.bash": grammarShellWord, "x.zsh": grammarShellWord, "x.ksh": grammarShellWord,
		"Dockerfile": grammarShellWord, "docker/Dockerfile.dev": grammarShellWord, "app.dockerfile": grammarShellWord,
		"Containerfile": grammarShellWord,
		// Program text, JSON, markup, prose and untyped input keep the cut.
		".env.js": grammarCutAtSeparator, "Dockerfile.json": grammarCutAtSeparator, "x.json": grammarCutAtSeparator,
		"x.js": grammarCutAtSeparator, "x.ts": grammarCutAtSeparator, "x.go": grammarCutAtSeparator,
		"x.py": grammarCutAtSeparator, "X.java": grammarCutAtSeparator, "x.html": grammarCutAtSeparator,
		"x.rb": grammarCutAtSeparator, "x.toml": grammarCutAtSeparator, "x.tf": grammarCutAtSeparator,
		"notes.txt": grammarCutAtSeparator, "README.md": grammarCutAtSeparator, "": grammarCutAtSeparator,
		"<stdin>": grammarCutAtSeparator, "Makefile": grammarCutAtSeparator, "conf.d/x.txt": grammarCutAtSeparator,
	}
	for name, want := range cases {
		if got := unquotedValueGrammarFor(name); got != want {
			t.Errorf("unquotedValueGrammarFor(%q) = %s, want %s", name, got, want)
		}
	}
}

// The issue's table: every row whose value holds a glued `#`, `;` or `,` reports the whole value,
// at the confidence the same value gets with that byte removed, and the controls are unchanged.
func TestIssue1268ValueIsReportedWhole(t *testing.T) {
	v := NewValidator()
	pw := join1268("Wq7", "rT2mLz9", "vKx4pB")
	rows := []struct {
		path, key string
		value     string // the value as written, with its glued byte
	}{
		{"hash-early.env", "DB_PASSWORD=", join1268("Wq7#", "rT2mLz9vKx4pB")},
		{"hash-late.env", "DB_PASSWORD=", join1268("Wq7rT2mLz9", "#vKx4pB")},
		{"semi-early.env", "DB_PASSWORD=", join1268("Wq7;", "rT2mLz9vKx4pB")},
		{"semi-late.env", "DB_PASSWORD=", join1268("Wq7rT2mLz9", ";vKx4pB")},
		{"comma-early.env", "DB_PASSWORD=", join1268("Wq7,", "rT2mLz9vKx4pB")},
		{"comma-late.env", "DB_PASSWORD=", join1268("Wq7rT2mLz9", ",vKx4pB")},
		{"hash-early.properties", "db.password=", join1268("Wq7#", "rT2mLz9vKx4pB")},
		{"hash-early.ini", "password = ", join1268("Wq7#", "rT2mLz9vKx4pB")},
		{"hash-early.yaml", "password: ", join1268("Wq7#", "rT2mLz9vKx4pB")},
		{"hash-late.yaml", "password: ", join1268("Wq7rT2mLz9", "#vKx4pB")},
		{"hash-early.sh", "export DB_PASSWORD=", join1268("Wq7#", "rT2mLz9vKx4pB")},
		{"Dockerfile", "ENV DB_PASSWORD=", join1268("Wq7#", "rT2mLz9vKx4pB")},
		{"token-early.env", "API_TOKEN=", join1268("tk7#", "rT2mLz9vKx4pBn5Jd8Hs2Qw")},
		{"secret-late.env", "CLIENT_SECRET=", join1268("cs7rT2mLz9vKx4pBn5", "#Jd8Hs2Qw")},
		{"comma.sh", "export DB_PASSWORD=", join1268("Wq7rT2mLz9", ",vKx4pB")},
	}
	for _, r := range rows {
		got := findings1268(t, v, r.key+r.value+"\n", r.path)
		conf, ok := got[r.value]
		if !ok || len(got) != 1 {
			t.Errorf("%s: %q reports %v, want exactly the whole value %q", r.path, r.key+r.value, got, r.value)
			continue
		}
		control := strings.NewReplacer("#", "", ";", "", ",", "").Replace(r.value)
		if want := findings1268(t, v, r.key+control+"\n", r.path)[control]; conf != want {
			t.Errorf("%s: the whole value reports at %v, the same value without its glued byte at %v", r.path, conf, want)
		}
	}

	// Controls: unchanged, the comment after a space is not part of the value, and the quoted
	// value is the quoted patterns' own.
	controls := []struct{ path, line, want string }{
		{"plain.env", "DB_PASSWORD=" + pw, pw},
		{"hash-comment.env", "DB_PASSWORD=" + pw + " # rotated in May", pw},
		{"hash-quoted.env", `DB_PASSWORD="` + join1268("Wq7#", "rT2mLz9vKx4pB") + `"`, join1268("Wq7#", "rT2mLz9vKx4pB")},
	}
	for _, c := range controls {
		if got := findings1268(t, v, c.line+"\n", c.path); len(got) != 1 || got[c.want] == 0 {
			t.Errorf("%s: %q reports %v, want exactly %q", c.path, c.line, got, c.want)
		}
	}
	// `$` first: a reference in shell, a .env and a Dockerfile, and left as it was (silent).
	if got := findings1268(t, v, join1268("DB_PASSWORD=$", "q7rT2mLz9vKx4pB\n"), "dollar-first.env"); len(got) != 0 {
		t.Errorf("dollar-first.env reports %v, want nothing (a $NAME value is a reference, as before)", got)
	}
}

// What must not move: in program text, JSON, markup and untyped input every candidate is what the
// patterns capture, and in a configuration file the shapes below keep the candidates they had.
func TestIssue1268DecoysKeepTheirCandidates(t *testing.T) {
	v := NewValidator()
	a, b := join1268("Abc1", "2345xyz"), join1268("Def6", "7890uvw")
	lines := []string{
		// a comment after white space
		"KEY=value # comment",
		"PASSWORD=" + a + " # rotated",
		"PASSWORD=" + a + " ;old",
		"password: " + a + "  #x",
		// lists of credentials, and members of their own kind
		"SECRET=" + a + "," + b,
		"TOKEN=" + a + ";" + b,
		"token: " + a + "," + b + ",Ghi13579rst",
		"password: " + a + ",PLACEHOLDER," + b,
		"secret: " + a + ",ab," + b,
		"SECRET=" + a + ",${VAULT_REF}",
		"SECRET=" + a + ",$OTHER," + b,
		"SECRET=" + a + ",<placeholder>",
		"SECRET=" + a + ",[" + b + "]",
		"X=${OLD_SECRET:-x}," + b,
		"SECRET=" + a + ",," + b,
		// the next pair: a connection string, a list of pairs, a flag
		"DB_CONN=Server=db;Password=abc12345;Database=x",
		"DB=Server=db;User Id=sa;Password=" + a + ";Initial Catalog=x",
		"conn: Server=db;Password=" + a + ";Persist Security Info=True",
		"DB=user=x,password=" + a + ",host=y",
		"ARGS=--token=" + a + ",--password=" + b,
		// URL query and fragment parameters: a `#` there opens the fragment
		"CALLBACK=https://example.com/cb#access_token=" + a + "&token_type=bearer",
		"REDIRECT=https://example.com/cb?token=" + a + "#frag",
		"next: https://example.com/a?state=1#id_token=" + a,
		// references, placeholders, masks
		"DB_PASSWORD=$DB_PASSWORD_PROD",
		"DB_PASSWORD=${VAULT_DB_PASSWORD}",
		"token: <your-token-here>",
		"TOKEN=********#****",
		// glued words, numbers and versions are a list, a comment or prose
		"password: admin,user,guest",
		"token: read,write",
		"session: Mon,Tue,Wed",
		"password: 1234,5678",
		"token: v1.2.3,v2.0.0",
		"password: changeme#todo",
		"secret: Required,Optional",
		"pwd=ADMIN#USER",
		// too short with its glued byte
		"PASSWORD=" + join1268("Wq7#", "rT2"),
		// a `#`, `;` or `,` straight after the delimiter is no value
		"PASSWORD=#" + a,
		"PASSWORD=;" + a,
	}
	for _, line := range lines {
		cut := candidateTexts(line, v.keywordCandidatesFor(line, grammarCutAtSeparator))
		for _, g := range []unquotedValueGrammar{grammarConfigLiteral, grammarShellWord} {
			if got := candidateTexts(line, v.keywordCandidatesFor(line, g)); !slices.Equal(got, cut) {
				t.Errorf("%s: %q gives %q, want %q as under the cut", g, line, got, cut)
			}
		}
	}

	// Program text and JSON: the file's grammar is the cut, so ValidateContent reports what it did.
	code := []struct{ path, content string }{
		{"obj.js", "const d = {token: abc12345,user: 'x'};\nlet e = {password: " + a + ",token: abc,user: 1};\n"},
		{"obj.json", `{"note": "token: abc12345,user: x", "password": "` + a + `"}` + "\n"},
		{"stmt.go", "package x\n\nfunc f() {\n\tpassword = abc12345;\n\tpassword = abc12345;user := 1\n}\n"},
		{"Stmt.java", "class S {\n  void f() {\n    password = " + a + ";int x = 1;\n  }\n}\n"},
		{"page.html", "<script>var p = {pwd:a1,secret:" + join1268("Wq7#", "rT2mLz9vKx4pB") + ",x: 1};</script>\n"},
		{"code.rb", "password = " + a + "#comment\ntoken = Wq7rT2mLz9;x = 1\n"},
		{"notes.txt", "DB_PASSWORD=" + join1268("Wq7rT2mLz9", "#vKx4pB") + "\n"},
	}
	for _, c := range code {
		if g := unquotedValueGrammarFor(c.path); g != grammarCutAtSeparator {
			t.Fatalf("%s reads with %s, want the cut", c.path, g)
		}
		for _, line := range strings.Split(c.content, "\n") {
			if got, want := candidateTexts(line, v.findKeywordSecretsFor(line, unquotedValueGrammarFor(c.path))), candidateTexts(line, v.findKeywordSecrets(line)); !slices.Equal(got, want) {
				t.Errorf("%s: %q gives %q, want %q", c.path, line, got, want)
			}
		}
	}
}

// The rules of literalValueEnd, each on the smallest line that needs it.
func TestIssue1268LiteralValueRules(t *testing.T) {
	v := NewValidator()
	a, b := join1268("Abc1", "2345xyz"), join1268("Def6", "7890uvw")
	early := join1268("Wq7#", "rT2mLz9vKx4pB")
	cases := []struct {
		name, line string
		g          unquotedValueGrammar
		want       []string
	}{
		{"the cut keeps the head", "PASSWORD=" + join1268("Wq7rT2mLz9", "#vKx4pB"), grammarCutAtSeparator, []string{"Wq7rT2mLz9"}},
		{"the cut keeps the head, ;", "TOKEN=" + join1268("Wq7rT2mLz9", ";vKx4pB"), grammarCutAtSeparator, []string{"Wq7rT2mLz9"}},
		{"the cut finds no early value", "PASSWORD=" + early, grammarCutAtSeparator, nil},
		{"a glued # joins", "PASSWORD=" + join1268("Wq7rT2mLz9", "#vKx4pB"), grammarConfigLiteral, []string{join1268("Wq7rT2mLz9", "#vKx4pB")}},
		{"a glued # joins in shell", "PASSWORD=" + early, grammarShellWord, []string{early}},
		{"a glued ; joins in a config file", "TOKEN=" + join1268("Wq7rT2mLz9", ";vKx4pB"), grammarConfigLiteral, []string{join1268("Wq7rT2mLz9", ";vKx4pB")}},
		{"a ; ends a shell command", "TOKEN=" + join1268("Wq7rT2mLz9", ";vKx4pB"), grammarShellWord, []string{"Wq7rT2mLz9"}},
		{"a ; ends a shell command, early", "TOKEN=" + join1268("Wq7;", "rT2mLz9vKx4pB"), grammarShellWord, nil},
		{"a glued , joins in shell", "TOKEN=" + join1268("Wq7rT2mLz9", ",vKx4pB"), grammarShellWord, []string{join1268("Wq7rT2mLz9", ",vKx4pB")}},
		{"a short tail joins", "SECRET=" + a + ",ab", grammarConfigLiteral, []string{a + ",ab"}},
		{"a short head joins", "SECRET=ab," + a, grammarConfigLiteral, []string{"ab," + a}},
		{"several glued bytes", "PASSWORD=" + join1268("Wq7#r;T2,mLz9#vKx4pB"), grammarConfigLiteral, []string{join1268("Wq7#r;T2,mLz9#vKx4pB")}},
		{"a list of credentials", "SECRET=" + a + "," + b, grammarConfigLiteral, []string{a, b}},
		{"a list past a sentinel", "SECRET=" + a + ",PLACEHOLDER," + b, grammarConfigLiteral, []string{a, b}},
		{"the next pair", "DB=Server=db;Password=" + a + ";Database=x", grammarConfigLiteral, []string{a}},
		{"the next pair, a key with a space", "DB=Server=db;Password=" + a + ";Initial Catalog=x", grammarConfigLiteral, []string{a}},
		{"a reference after the separator", "SECRET=" + a + ",${VAULT_REF}", grammarConfigLiteral, []string{a}},
		{"a fragment parameter", "CB=https://example.com/cb#access_token=" + a + "#x", grammarConfigLiteral, []string{a}},
		{"a query parameter, early", "CB=https://example.com/cb?token=" + early, grammarConfigLiteral, nil},
		{"an expansion's default", "X=${OLD_SECRET:-x}," + b, grammarConfigLiteral, []string{}},
		{"glued words", "password: admin,user,guest", grammarConfigLiteral, nil},
		{"a head that reported keeps reporting", "pwd=ADMINUSER,GUEST", grammarConfigLiteral, []string{"ADMINUSER,GUEST"}},
		{"an escaped line break ends the run", "PASSWORD=" + early + `\nuser=x`, grammarConfigLiteral, []string{early}},
		{"a value never ends on its glued byte", "PASSWORD=" + a + `;\n`, grammarConfigLiteral, []string{a}},
		{"eight bytes with a glued #", "PASSWORD=" + join1268("Wq7#", "rT2m"), grammarConfigLiteral, []string{join1268("Wq7#", "rT2m")}},
	}
	for _, c := range cases {
		got := candidateTexts(c.line, v.keywordCandidatesFor(c.line, c.g))
		want := slices.Clone(c.want)
		slices.Sort(want)
		if len(got) == 0 && len(want) == 0 {
			continue
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s (%s): %q gives %q, want %q", c.name, c.g, c.line, got, want)
		}
	}
}

// Every candidate the cut finds is still found under a configuration grammar, whole or lengthened
// from the same start: the change can lengthen a value or add one, and never drops one.
func TestIssue1268NeverDropsAHead(t *testing.T) {
	v := NewValidator()
	a := join1268("Abc1", "2345xyz")
	lines := []string{
		"token: Dict[str,Secret]",
		"pwd=ADMINUSER,GUEST",
		"PASSWORD=" + a + "#c",
		"PASSWORD=" + a + ",abcdefgh",
		"PASSWORD=" + a + ";Database=x",
		"secret: " + a + ",ab,cd#ef;gh",
		"API_KEY=" + a + "#" + strings.Repeat("x", 600),
	}
	for _, line := range lines {
		cfg := v.keywordCandidatesFor(line, grammarConfigLiteral)
		for _, c := range v.keywordCandidatesFor(line, grammarCutAtSeparator) {
			kept := slices.ContainsFunc(cfg, func(d candidate) bool { return d.start == c.start && d.end >= c.end })
			if !kept {
				t.Errorf("%q: the cut's candidate %q is lost under the config grammar (got %q)", line, c.text, candidateTexts(line, cfg))
			}
		}
	}
}

// A value is never lengthened past literalValueMax, so a run of value bytes that holds many heads
// costs each head at most that much: the work is linear in the line, whatever the line.
func TestIssue1268LengtheningIsBounded(t *testing.T) {
	v := NewValidator()
	a := join1268("Abc1", "2345xyz")
	long := "API_KEY=" + a + "#" + strings.Repeat("Z9", literalValueMax)
	if got := candidateTexts(long, v.keywordCandidatesFor(long, grammarConfigLiteral)); !slices.Equal(got, []string{a}) {
		t.Errorf("a glued run longer than literalValueMax gives %q, want the head %q as before", got, a)
	}
	// A run of glued bytes that reaches the bound keeps the head too (#1268, round 3).
	runToBound := "API_KEY=" + a + strings.Repeat("#", literalValueMax-len(a)) + "Z9Z9"
	if got := candidateTexts(runToBound, v.keywordCandidatesFor(runToBound, grammarConfigLiteral)); !slices.Equal(got, []string{a}) {
		t.Errorf("a glued run that reaches literalValueMax gives %q, want the head %q", got, a)
	}
	const heads = 2000
	line := strings.Repeat("pwd="+a+"#x/", heads)
	total := 0
	cands := v.keywordCandidatesFor(line, grammarConfigLiteral)
	for _, c := range cands {
		if n := grownTo(c) - c.start; n > literalValueMax {
			t.Fatalf("a candidate of %d bytes, over literalValueMax", n)
		}
		total += grownTo(c) - c.start
	}
	if len(cands) < heads/2 || total > heads*literalValueMax {
		t.Errorf("%d heads gave %d candidates holding %d bytes; want at least %d candidates and at most %d bytes", heads, len(cands), total, heads/2, heads*literalValueMax)
	}
}

func TestGluedPiecesArePlain(t *testing.T) {
	plain := []string{"admin,user,guest", "read,write", "Mon,Tue,Wed", "1234,5678", "v1.2.3,v2.0.0", "changeme#todo", "ADMIN#USER", "********#****", "Required;Optional",
		// A short word with a number is an identifier (#1268, round 2): algorithm, scheme and scope
		// names under a secret key, and the stated cost, a password made only of such pieces.
		"sha256,pbkdf2,bcrypt", "Bearer,Basic,Digest2", "scope1,scope2,scope3", "user1,user2,user3", "md5,sha256", "hs256,rs256", "jwt,oauth2", "Pass1#Word2"}
	for _, s := range plain {
		if !gluedPiecesArePlain(s) {
			t.Errorf("gluedPiecesArePlain(%q) = false, want true", s)
		}
	}
	notPlain := []string{join1268("Wq7#", "rT2mLz9vKx4pB"), join1268("tk7#", "rT2mLz9"), "abc,Def6x", "camelCase#x", join1268("**********", "#vKx4pB"),
		// A word with a number of eight bytes or more is the shape of a password the cut reports.
		join1268("Pass1", "#Summer2024"), join1268("test", ",test1234"), join1268("P@ss", ",w0rd#1"), join1268("Wq7", ",rT2mLz9vKx4pB")}
	for _, s := range notPlain {
		if gluedPiecesArePlain(s) {
			t.Errorf("gluedPiecesArePlain(%q) = true, want false", s)
		}
	}
}

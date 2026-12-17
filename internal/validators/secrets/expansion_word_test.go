// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/perfguard"
)

// Tests for #1282: in `${NAME:-word}` the name and its `:` were read as a key and a delimiter, and
// the operator with the rest of the line as the value. See expansion_word.go.
//
// Every value here is made up, and each is assembled with join1282 so that no line of this file
// holds an assignment the scanner reports.

// join1282 concatenates parts.
func join1282(parts ...string) string { return strings.Join(parts, "") }

// pw1282 is the issue's made-up password.
var pw1282 = join1282("Wq7r", "T2mL", "z9vK", "x4pB")

// finding1282 is a finding as the tests below pin it: the reported text and the band.
type finding1282 struct{ text, band string }

func (f finding1282) String() string { return fmt.Sprintf("%s %q", f.band, f.text) }

// band1282 is the band a confidence is shown in (internal/formatters/shared): HIGH from 90, MEDIUM
// from 60, LOW below.
func band1282(conf float64) string {
	switch {
	case conf >= 90:
		return "HIGH"
	case conf >= 60:
		return "MEDIUM"
	}
	return "LOW"
}

// findings1282 returns the SECRETS findings of content scanned as path, sorted.
func findings1282(t *testing.T, v *Validator, content, path string) []finding1282 {
	t.Helper()
	ms, err := v.ValidateContent(content, path)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]finding1282, 0, len(ms))
	for _, m := range ms {
		out = append(out, finding1282{m.Text, band1282(m.Confidence)})
	}
	slices.SortFunc(out, func(a, b finding1282) int { return strings.Compare(a.text+a.band, b.text+b.band) })
	return out
}

// The issue's four tables, its table "More lines, one per file", the forms it lists as reporting
// nothing, and acceptance point 5: each row with its finding, band and text. A row of tables 1 and 2
// that reports nothing also writes no redacted copy and lets ferret-scan run with the published hook's
// arguments exit 0, since SECRETS is its only finding.
func TestIssue1282Tables(t *testing.T) {
	v := NewValidator()
	// x assembles the keys of rows that keep the patterns' reading, so that no line of this file holds
	// what those rows report.
	x := strings.NewReplacer("@DBPW", join1282("DB_", "PASSWORD"), "@PGPW", join1282("POSTGRES_", "PASSWORD"),
		"@FBPW", join1282("FALLBACK_", "PASSWORD"), "@APW", join1282("A_", "PASSWORD"), "@BPW", join1282("B_", "PASSWORD"),
		"@ST", join1282("SESSION_", "TOKEN")).Replace
	pw := pw1282
	env := "APP_ENV=staging\n"
	compose := "services:\n  app:\n    image: app:3\n    environment:\n"
	settings := "#!/bin/sh\n" + `DB_HOST="${DB_HOST:-localhost}"` + "\n" + `DB_USER="${DB_USER:-app}"` + "\n"
	sh := "#!/bin/sh\n"
	high := func(text string) []finding1282 { return []finding1282{{text, "HIGH"}} }
	medium := func(text string) []finding1282 { return []finding1282{{text, "MEDIUM"}} }
	rows := []struct {
		table, path, content string
		want                 []finding1282
	}{
		// 1. The word is another variable, a command or a message: no credential in the file.
		{"1", "plain/.env", env + "DB_PASSWORD=$POSTGRES_PASSWORD\n", nil},
		{"1", "default/.env", env + "DB_PASSWORD=${DB_PASSWORD:-$POSTGRES_PASSWORD}\n", nil},
		{"1", "assign/.env", env + "DB_PASSWORD=${DB_PASSWORD:=$POSTGRES_PASSWORD}\n", nil},
		{"1", "braces/.env", env + "DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD}}\n", nil},
		{"1", "settings/entrypoint.sh", settings + `DB_PASSWORD="${DB_PASSWORD:-$MYSQL_ROOT_PASSWORD}"` + "\nexec app\n", nil},
		{"1", "command/entrypoint.sh", settings + `ACCOUNT_TOKEN="${ACCOUNT_TOKEN:-$(read_account_conf ACCOUNT_TOKEN)}"` + "\nexec app\n", nil},
		{"1", "postgres/docker-ensure-initdb.sh", sh + "set -e\n" + `export PGPASSWORD="${PGPASSWORD:-$POSTGRES_PASSWORD}"` + "\ninitdb\nexec postgres\n", nil},
		{"1", "compose/docker-compose.yml", compose + "      - API_KEY=${API_KEY:-$DEFAULT_API_KEY}\n", nil},
		{"1", "required/docker-compose.yml", compose + "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set}\n", nil},
		// The word of `:+` is judged like the same word after `PGPASSWORD=` on the same line, which reports 85
		// MEDIUM in a script of commands (#1280) (TestIssue1282WordIsJudgedAsItsPlainForm).
		{"1", "flag/entrypoint.sh", sh + "pg_dump ${PGPASSWORD:+--pass" + "word=$PGPASSWORD} app\n", medium(join1282("--pass", "word=$PGPASSWORD"))},
		{"1", "make/Makefile", "run:\n\tDB_PASSWORD=$${DB_PASSWORD:-$$POSTGRES_PASSWORD} ./run\n", nil},
		// 2. The word is a placeholder or a path, as in the plain form.
		{"2", "placeholder/.env", env + "API_KEY=${API_KEY:-your-api-key-here}\n", nil},
		{"2", "placeholder-plain/.env", env + "API_KEY=your-api-key-here\n", nil},
		{"2", "path/.env", env + "TLS_PRIVATE_KEY=${TLS_PRIVATE_KEY:-/etc/ssl/private/server.key}\n", nil},
		{"2", "path-plain/.env", env + "TLS_PRIVATE_KEY=/etc/ssl/private/server.key\n", nil},
		// 3. The word is a password: reported in its band, with the word as the text.
		{"3", "literal/.env", env + "DB_PASSWORD=${DB_PASSWORD:-" + pw + "}\n", high(pw)},
		{"3", "nested/.env", env + "DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD:-" + pw + "}}\n", high(pw)},
		{"3", "dollar/docker-compose.yml", compose + "      - DB_PASSWORD=${DB_PASSWORD:-$$" + pw + "}\n", high("$$" + pw)},
		{"3", "spring/application.properties", "server.port=8080\nspring.datasource.password=${DB_PASSWORD:" + pw + "}\n", high(pw)},
		// More lines, one per file.
		{"more", "m01/.env", env + "DB_PASSWORD=${DB_PASSWORD:+$POSTGRES_PASSWORD}\n", nil},
		{"more", "m02/docker-compose.yml", compose + `      DB_PASSWORD: "${DB_PASSWORD:-$POSTGRES_PASSWORD}"` + "\n", nil},
		{"more", "m03/values.yaml", "db:\n  host: db.internal\n  password: ${DB_PASSWORD:-$POSTGRES_PASSWORD}\n", nil},
		{"more", "m04/task.json", `{"command": "export PGPASSWORD=${PGPASSWORD:-$POSTGRES_PASSWORD}; pg_dump app"}` + "\n", nil},
		// A literal before a reference is judged like the same value after `DB_PASSWORD=`: 100 HIGH when
		// the literal has the eight bytes of a value on its own. Seven bytes before a reference to an
		// upper-case name of two words was 100 HIGH too until the second round of #1303
		// (ruleLiteralBeforeReference): the file holds less of it than the shortest value reported.
		{"more", "m05/.env", env + "DB_PASSWORD=${DB_PASSWORD:-pre" + "fix-$SUFFIX_VALUE}\n", nil},
		{"more", "m05b/.env", env + "DB_PASSWORD=${DB_PASSWORD:-pre" + "fixes-$SUFFIX_VALUE}\n", high(join1282("pre", "fixes-$SUFFIX_VALUE"))},
		{"more", "m06/Dockerfile", "FROM alpine:3.20\nARG DEFAULT_DB_PASSWORD\nENV DB_PASSWORD=${DB_PASSWORD:-$DEFAULT_DB_PASSWORD}\n", nil},
		{"more", "m07/.gitlab-ci.yml", "deploy:\n  script:\n    - export CI_REGISTRY_PASSWORD=${CI_REGISTRY_PASSWORD:-${CI_JOB_TOKEN}}\n    - make push\n", nil},
		{"more", "m08/README.md", "# Setup\n\nSet the password with `DB_PASSWORD=${DB_PASSWORD:-$POSTGRES_PASSWORD}` in your shell.\n", nil},
		{"more", "m09/entrypoint.sh", sh + `DB_PASSWORD="${DB_PASSWORD:-$(openssl rand -hex 16)}"` + "\nexec app\n", nil},
		{"more", "m10/docker-compose.yml", compose + "      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?database password required}\n", nil},
		{"more", "m11/docker-compose.yml", compose + "      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?required}\n", nil},
		{"more", "m12/docker-compose.yml", compose + "      - API_KEY=${API_KEY:?Missing API_KEY}\n", nil},
		{"more", "m13/.env", env + "DB_PASSWORD=${DB_PASSWORD:-changeme}\n", nil},
		{"more", "m14/docker-compose.yml", compose + "      - API_KEY=${API_KEY:-invalid}\n", nil},
		// Out of scope (the issue): a bash substring reads like Spring's `${NAME:default}`, so its
		// offset and length are judged as a word. Still reported, now without the closing brace.
		{"more", "m15/entrypoint.sh", sh + "SHORT=${API_TOKEN:off" + "set_start:token_length}\necho $SHORT\n", high(join1282("off", "set_start:token_length"))},
		// The forms the issue lists as reporting nothing on main.
		{"nothing", "n01/.env", env + "DB_PASSWORD=${DB_PASSWORD:-}\n", nil},
		{"nothing", "n02/.env", env + "DB_PASSWORD=${DB_PASSWORD:-$1}\n", nil},
		{"nothing", "n03/.env", env + "POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?err}\n", nil},
		{"nothing", "n04/.env", env + `DB_PASSWORD=${DB_PASSWORD:-"$POSTGRES_PASSWORD"}` + "\n", nil},
		{"nothing", "n05/.env", env + "DB_PASSWORD=${DB_PASSWORD:-$(cat /run/secrets/db_password)}\n", nil},
		{"nothing", "n06/.env", env + `DB_PASSWORD=${DB_PASSWORD:+-p"$DB_PASSWORD"}` + "\n", nil},
		{"nothing", "n07/.env", env + "SHORT=${API_TOKEN:0:8}\n", nil},
		{"nothing", "n08/.env", env + "DB_PASSWORD=${DB_PASSWORD:-password}\n", nil},
		{"nothing", "n09/application.properties", "server.port=8080\nspring.datasource.password=${DB_PASSWORD:${FALLBACK_PASSWORD}}\n", nil},
		// More words that start with a reference or a command, or are a message.
		{"nothing", "n10/.env", env + "DB_PASSWORD=${DB_PASSWORD:-`read_secret_db_password`}\n", nil},
		{"nothing", "n11/.env", env + "DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD:?missing}}\n", nil},
		{"nothing", "n13/.env", env + "DB_PASSWORD=${DB_PASSWORD:-<your-password>}\n", nil},
		// 4. The word starts with a reference and goes on: the patterns' reading, as before #1282, with
		// the operator and the brace in the text (rule 3). The first three hold the password; the last
		// is a script's process id and holds none, and stays MEDIUM.
		{"4", "suffix/.env", x(env + "@DBPW=${@DBPW:-${@PGPW:-" + pw + "}_dev}\n"), high(x("-${@PGPW:-" + pw + "}_dev}"))},
		{"4", "prefixed/.env", env + "DB_PASSWORD=${DB_PASSWORD:-${ENV_NAME}" + pw + "}\n", high("-${ENV_NAME}" + pw + "}")},
		{"4", "command-then/.env", env + "DB_PASSWORD=${DB_PASSWORD:-$(hostname)" + pw + "}\n", high("-$(hostname)" + pw + "}")},
		{"4", "pid/entrypoint.sh", x(sh + `@ST="${@ST:-$$-$RANDOM-session}"` + "\nexec app\n"), medium(x("-$$-$RANDOM-session}"))},
		{"4", "n12/.env", x(env + "@DBPW=${@DBPW:-${@PGPW}" + pw + "}\n"), high(x("-${@PGPW}" + pw + "}"))},
		// Acceptance 5: outside an expansion nothing changes.
		{"plain", "p01/.env", env + "DB_PASSWORD=-" + pw + "\n", high("-" + pw)},
		{"plain", "p02/.env", env + "DB_PASSWORD=?" + pw + "\n", high("?" + pw)},
		{"plain", "p03/.env", env + "DB_PASSWORD=+" + pw + "\n", high("+" + pw)},
		{"plain", "p04/.env", env + "DB_PASSWORD=-$" + pw + "}\n", high("-$" + pw + "}")},
		// Keys that are not the parameter of an expansion keep the patterns' reading: a name not right
		// after `${`, a blank before the `:`, the `=` delimiter, an expansion that does not close.
		{"plain", "p05/.env", env + "X=${OTHER:-DB_PASSWORD:-" + pw + "}\n", high("-" + pw + "}")},
		{"plain", "p06/.env", env + "DB_PASSWORD=pr" + "e${DB_PASSWORD:-" + pw + "}\n", high(join1282("pr", "e${DB_PASSWORD:-", pw, "}"))},
		{"plain", "p07/.env", env + "DB_PASSWORD=${DB_PASSWORD :-" + pw + "}\n", high("-" + pw + "}")},
		{"plain", "p08/.env", env + "DB_PASSWORD=${DB_PASSWORD=" + pw + "}\n", high(pw + "}")},
		{"plain", "p09/.env", env + "DB_PASSWORD=${DB_PASSWORD:-" + pw + "\n", high("-" + pw)},
	}
	for _, r := range rows {
		got := findings1282(t, v, r.content, r.path)
		if !slices.Equal(got, r.want) {
			t.Errorf("table %s, %s: reports %v, want %v", r.table, r.path, got, r.want)
		}
	}
}

// A word is judged by the value rules of a plain assignment: each pair reports the same finding.
func TestIssue1282WordIsJudgedAsItsPlainForm(t *testing.T) {
	v := NewValidator()
	pw := pw1282
	env := "APP_ENV=staging\n"
	pairs := []struct{ path, expansion, plain string }{
		{".env", env + "DB_PASSWORD=${DB_PASSWORD:-" + pw + "}\n", env + "DB_PASSWORD=" + pw + "\n"},
		{".env", env + "DB_PASSWORD=${DB_PASSWORD:=" + pw + "}\n", env + "DB_PASSWORD=" + pw + "\n"},
		{".env", env + "DB_PASSWORD=${DB_PASSWORD:+" + pw + "}\n", env + "DB_PASSWORD=" + pw + "\n"},
		{".env", env + "API_KEY=${API_KEY:-your-api-key-here}\n", env + "API_KEY=your-api-key-here\n"},
		{".env", env + "TLS_PRIVATE_KEY=${TLS_PRIVATE_KEY:-/etc/ssl/private/server.key}\n", env + "TLS_PRIVATE_KEY=/etc/ssl/private/server.key\n"},
		{".env", env + "DB_PASSWORD=${DB_PASSWORD:-changeme}\n", env + "DB_PASSWORD=changeme\n"},
		{".env", env + "DB_PASSWORD=${DB_PASSWORD:-pre" + "fix-$SUFFIX_VALUE}\n", env + "DB_PASSWORD=pre" + "fix-$SUFFIX_VALUE\n"},
		{".env", env + "DB_PASSWORD=${DB_PASSWORD:-pre" + "fixes-$SUFFIX_VALUE}\n", env + "DB_PASSWORD=pre" + "fixes-$SUFFIX_VALUE\n"},
		{"docker-compose.yml", "services:\n  app:\n    environment:\n      - API_KEY=${API_KEY:-invalid}\n", "services:\n  app:\n    environment:\n      - API_KEY=invalid\n"},
		{"entrypoint.sh", "#!/bin/sh\npg_dump ${PGPASSWORD:+--pass" + "word=$PGPASSWORD} app\n", "#!/bin/sh\npg_dump PGPASSWORD=--pass" + "word=$PGPASSWORD app\n"},
		{"application.properties", "spring.datasource.password=${DB_PASSWORD:" + pw + "}\n", "spring.datasource.password=" + pw + "\n"},
		{"entrypoint.sh", "#!/bin/sh\n" + `DB_PASSWORD="${DB_PASSWORD:-` + pw + `}"` + "\nexec app\n", "#!/bin/sh\nDB_PASSWORD=" + pw + "\nexec app\n"},
	}
	for _, p := range pairs {
		got, want := findings1282(t, v, p.expansion, p.path), findings1282(t, v, p.plain, p.path)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q reports %v, its plain form %q reports %v", p.path, p.expansion, got, p.plain, want)
		}
	}

	// #1268's position table, so the two readings cannot drift apart again: the first glued `#`, `;`
	// or `,` after each of the first twelve bytes, glued runs at the same positions, and the list values
	// of TestIssue1268ListRuleOnlyWhereTheTailReports, each in a `.env`, a `config.yaml` and a shell
	// script (positionFiles). `${DB_PASSWORD:-<value>}` reports what `<value>` after the same key
	// reports: the same texts, at the same confidence, at the same offset from the value's first byte.
	var values []string
	for k := 0; k < 12; k++ {
		for _, glue := range []string{"#", ";", ",", "#;", ";;", ",,", "#,", "##", ";#", ",#", ",;"} {
			values = append(values, verdictPW[:k]+glue+verdictPW[k:])
		}
	}
	a, b := join1268("Abc1", "2345xyz"), join1268("Def6", "7890uvw")
	values = append(values, a+","+b, a+",,"+b, a+";;"+b, a+",ab,"+b, a+"#x,"+b, a+"#,"+b, "Ab#"+a[2:]+","+b, "ab,,"+b)
	// The values of TestIssue1268VerifierRows: eight and nine bytes with a glued byte, a word or digits
	// before a value, a glued `#old`, under eight bytes, plain pieces.
	vp := verdictPW
	values = append(values, vp[:7]+"#L", vp[:3]+"#"+vp[3:7], join1268("exam", "ple#")+vp, join1268("sam", "ple#")+vp,
		join1268("exam", "ples#")+vp, join1268("123", "4567,")+vp, join1268("123", "456,")+vp, vp[:7]+"#old",
		vp[:8]+"#old", vp[:7]+"#", join1268("user", "123#user456"), join1268("exam", "ple#old"))
	for _, f := range positionFiles {
		for _, value := range values {
			plainLine := f.assign + value
			wordPrefix := f.assign + "${DB_PASSWORD:-"
			got := wordFindings1282(t, v, f.path, f.before, wordPrefix+value+"}", len(wordPrefix))
			want := wordFindings1282(t, v, f.path, f.before, plainLine, len(f.assign))
			if !slices.Equal(got, want) {
				t.Errorf("%s: %q reports %v, its plain form %q reports %v", f.path, wordPrefix+value+"}", got, plainLine, want)
			}
		}
	}
}

// valueFinding1282 is a finding as the position comparison pins it: its text, its confidence and its
// offset from the first byte of the value it was found in.
type valueFinding1282 struct {
	text string
	conf float64
	at   int
}

// wordFindings1282 scans before+line as path and returns its findings on line's own line, each with
// its offset from line[valueAt], sorted by offset.
func wordFindings1282(t *testing.T, v *Validator, path, before, line string, valueAt int) []valueFinding1282 {
	t.Helper()
	ms := scan1268(t, v, before+line+"\n", path, unquotedValueGrammarFor(path))
	out := make([]valueFinding1282, 0, len(ms))
	for _, m := range ms {
		out = append(out, valueFinding1282{m.Text, m.Confidence, m.StartColumn - 1 - valueAt})
	}
	slices.SortFunc(out, func(x, y valueFinding1282) int { return x.at - y.at })
	return out
}

// The finding covers the word alone: the operator and every closing brace stay outside its span,
// so a redacted copy keeps them, and the copy of a script whose default is a literal still parses.
func TestIssue1282WordSpanKeepsOperatorAndBraces(t *testing.T) {
	v := NewValidator()
	pw := pw1282
	rows := []struct{ path, line, before, text, after string }{
		{".env", "DB_PASSWORD=${DB_PASSWORD:-" + pw + "}", "DB_PASSWORD=${DB_PASSWORD:-", pw, "}"},
		{".env", "DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD:-" + pw + "}}", "DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD:-", pw, "}}"},
		{"docker-compose.yml", "      - DB_PASSWORD=${DB_PASSWORD:-$$" + pw + "}", "      - DB_PASSWORD=${DB_PASSWORD:-", "$$" + pw, "}"},
		{"application.properties", "spring.datasource.password=${DB_PASSWORD:" + pw + "}", "spring.datasource.password=${DB_PASSWORD:", pw, "}"},
		{"entrypoint.sh", `DB_PASSWORD="${DB_PASSWORD:-` + pw + `}"`, `DB_PASSWORD="${DB_PASSWORD:-`, pw, `}"`},
		{"Makefile", "\tDB_PASSWORD=$${DB_PASSWORD:-$${POSTGRES_PASSWORD:-" + pw + "}} ./run", "\tDB_PASSWORD=$${DB_PASSWORD:-$${POSTGRES_PASSWORD:-", pw, "}} ./run"},
		// A glued `#` inside the word is part of it in an environment file (#1268); the value never runs
		// past the closing brace, and bytes glued after the brace are not the word's.
		{".env", "DB_PASSWORD=${DB_PASSWORD:-" + join1282("Wq7rT2mLz9", "#vKx4pB") + "}#tail", "DB_PASSWORD=${DB_PASSWORD:-", join1282("Wq7rT2mLz9", "#vKx4pB"), "}#tail"},
		{".env", "DB_PASSWORD=${DB_PASSWORD:-" + pw + "},more", "DB_PASSWORD=${DB_PASSWORD:-", pw, "},more"},
	}
	for _, r := range rows {
		ms, err := v.ValidateContent(r.line+"\n", r.path)
		if err != nil {
			t.Fatal(err)
		}
		if len(ms) != 1 || ms[0].Text != r.text {
			t.Errorf("%s: %q reports %d findings (%v), want exactly %q", r.path, r.line, len(ms), ms, r.text)
			continue
		}
		start := strings.Index(r.line, r.before+r.text) + len(r.before)
		if got := r.line[:start] + "[MASK]" + r.line[start+len(r.text):]; got != r.before+"[MASK]"+r.after {
			t.Errorf("%s: masking the finding gives %q, want %q", r.path, got, r.before+"[MASK]"+r.after)
		}
		if c := ms[0].Context; !strings.HasSuffix(c.BeforeText, strings.TrimLeft(r.before, " \t")) || c.AfterText != r.after {
			t.Errorf("%s: context %q | %q, want the operator before and %q after", r.path, c.BeforeText, c.AfterText, r.after)
		}
	}
}

// A word that holds a glued `#`, `;` or `,` (#1268) reports what the same value after `KEY=` reports,
// wherever the byte stands (TestIssue1282WordIsJudgedAsItsPlainForm compares the two at every position
// of #1268's position table), and no finding runs past the closing brace: a word holding a list
// reports its members, the last one without the brace. In a script a `;` ends the word, and in a file
// whose unquoted values are cut at the three bytes (JSON here) the part before the byte is the word.
func TestIssue1282GluedWord(t *testing.T) {
	v := NewValidator()
	pw := pw1282
	for i := 1; i < len(pw); i++ {
		for _, glue := range []string{"#", ";", ","} {
			word := pw[:i] + glue + pw[i:]
			line := "DB_PASSWORD=${DB_PASSWORD:-" + word + "}\n"
			got := findings1282(t, v, line, ".env")
			for _, f := range got {
				if strings.Contains(f.text, "}") {
					t.Errorf(".env %q reports %v, past the closing brace", line, f)
				}
			}
			if want := findings1282(t, v, "DB_PASSWORD="+word+"\n", ".env"); !slices.Equal(got, want) || len(got) == 0 {
				t.Errorf(".env %q reports %v, want %v", line, got, want)
			}
		}
	}
	rows := []struct {
		path, line string
		want       []finding1282
	}{
		{"entrypoint.sh", `DB_PASSWORD="${DB_PASSWORD:-` + join1282("Wq7rT2mLz9", "#vKx4pB") + `}"`, []finding1282{{join1282("Wq7rT2mLz9", "#vKx4pB"), "HIGH"}}},
		{"entrypoint.sh", `DB_PASSWORD="${DB_PASSWORD:-` + join1282("Wq7rT2mLz9", ";vKx4pB") + `}"`, []finding1282{{"Wq7rT2mLz9", "HIGH"}}},
		{"config.json", `{"env": "DB_PASSWORD=${DB_PASSWORD:-` + join1282("Wq7rT2mLz9", "#vKx4pB") + `}"}`, []finding1282{{"Wq7rT2mLz9", "HIGH"}}},
		{".env", "DB_PASSWORD=${DB_PASSWORD:-" + join1282("Wq7rT2mLz9", "#") + "}", []finding1282{{"Wq7rT2mLz9", "HIGH"}}},
		// Too short with its glued byte, and a glued word of plain pieces, as after `KEY=`.
		{".env", "DB_PASSWORD=${DB_PASSWORD:-" + join1282("Wq7#", "rT2") + "}", nil},
		{".env", "DB_PASSWORD=${DB_PASSWORD:-admin,user,guest}", nil},
	}
	for _, r := range rows {
		if got := findings1282(t, v, r.line+"\n", r.path); !slices.Equal(got, r.want) {
			t.Errorf("%s: %q reports %v, want %v", r.path, r.line, got, r.want)
		}
	}
}

// The two traps of the issue's prototype, at the candidate level: the inner password of a nested
// default and Compose's `$$` literal each become the line's one candidate, under every grammar.
// Outside a configuration file `$$` is the process id, a reference, so a word that starts with it and
// goes on keeps the patterns' reading there, with the operator and the brace (rule 3), and is still a
// candidate.
func TestIssue1282NestedAndDollarWordsAreTheCandidate(t *testing.T) {
	v := NewValidator()
	pw := pw1282
	dollar := "- DB_PASSWORD=${DB_PASSWORD:-$$" + pw + "}"
	rows := []struct{ line, want string }{
		{"DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD:-" + pw + "}}", pw},
		{"DB_PASSWORD=${DB_PASSWORD:-${FALLBACK:-" + pw + "}}", pw},
		{"DB_PASSWORD=${DB_PASSWORD:-${FALLBACK-" + pw + "}}", pw},
		{"DB_PASSWORD=${DB_PASSWORD:-${A:-${B:-${C:-" + pw + "}}}}", pw},
		{"spring.datasource.password=${DB_PASSWORD:${FALLBACK_PASSWORD:" + pw + "}}", pw},
		{dollar, "$$" + pw},
		{"\tDB_PASSWORD=$${DB_PASSWORD:-$${POSTGRES_PASSWORD:-" + pw + "}} ./run", pw},
	}
	for _, g := range []unquotedValueGrammar{grammarCutAtSeparator, grammarConfigLiteral, grammarShellWord} {
		for _, r := range rows {
			want := r.want
			if g != grammarConfigLiteral && r.line == dollar {
				want = "-$$" + pw + "}"
			}
			if got := candidateTexts(r.line, v.keywordCandidatesFor(r.line, g)); !slices.Equal(got, []string{want}) {
				t.Errorf("grammar %s: %q has candidates %q, want exactly %q", g, r.line, got, want)
			}
		}
	}
}

// Rules 2 and 3 of the issue: a word is dropped only when it is a reference and nothing else, up to
// the closing brace. A word that starts with a reference and goes on, a command the step cannot read
// to its end, and a reference with a value glued after the brace keep the patterns' reading, as
// before #1282 (the text with the operator and the brace). Each row was measured against the base
// build (`c41b0745`); "as before" rows report what it reports. The verifier's rows of round 2 are
// marked j.
func TestIssue1282ReferenceIsDroppedOnlyWhole(t *testing.T) {
	v := NewValidator()
	// x assembles the keys of rows that keep the patterns' reading, so that no line of this file holds
	// what those rows report.
	x := strings.NewReplacer("@DBPW", join1282("DB_", "PASSWORD"), "@PGPW", join1282("POSTGRES_", "PASSWORD"),
		"@FBPW", join1282("FALLBACK_", "PASSWORD"), "@APW", join1282("A_", "PASSWORD"), "@BPW", join1282("B_", "PASSWORD"),
		"@ST", join1282("SESSION_", "TOKEN")).Replace
	pw, k1 := join1282("Hn4v", "Q8zL", "p2Xk", "7mRt"), join1282("Jd5t", "W9cG", "m3Vr", "8nPy")
	env := "APP_ENV=staging\n"
	sh := "#!/bin/sh\n"
	compose := "services:\n  app:\n    image: app:3\n    environment:\n"
	high := func(texts ...string) []finding1282 {
		out := make([]finding1282, 0, len(texts))
		for _, x := range texts {
			out = append(out, finding1282{x, "HIGH"})
		}
		slices.SortFunc(out, func(a, b finding1282) int { return strings.Compare(a.text, b.text) })
		return out
	}
	medium := func(text string) []finding1282 { return []finding1282{{text, "MEDIUM"}} }
	nest := func(n int) string {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&sb, "${P%d_PASSWORD:-", i)
		}
		return sb.String() + pw + strings.Repeat("}", n)
	}
	rows := []struct {
		id, path, content string
		want              []finding1282
	}{
		// The verifier's rows.
		{"j01", ".env", x(env + "@DBPW=${@DBPW:-${@PGPW:-" + pw + "}x}\n"), high(x("-${@PGPW:-" + pw + "}x}"))},
		{"j02", ".env", x(env + "@DBPW=${@DBPW:-${@PGPW:-" + pw + "}_dev}\n"), high(x("-${@PGPW:-" + pw + "}_dev}"))},
		{"j03", ".env", x(env + "@DBPW=${@DBPW:-$PREFIX${@PGPW:-" + pw + "}}\n"), high(x("-$PREFIX${@PGPW:-" + pw + "}}"))},
		{"j04", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-${ENV_NAME}" + pw + "}\n", high("-${ENV_NAME}" + pw + "}")},
		{"j05", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$(hostname)" + pw + "}\n", high("-$(hostname)" + pw + "}")},
		// Ten levels: deeper than expansionDepthMax, the patterns' reading of the outer match (90 HIGH).
		{"j06", ".env", env + "DB_PASSWORD=" + nest(10) + "\n", high(nest(10)[len("${P0_PASSWORD:"):])},
		{"j07", ".env", env + "DB_PASSWORD=" + nest(8) + "\n", high(pw)},
		{"j08", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-" + pw + "\n", high("-" + pw)},
		{"j12", ".env", env + "DATABASE_URL=${DATABASE_URL:-postgres://app:${DB_PASSWORD:-" + pw + "}@db:5432/app}\n", high(pw)},
		{"j13", ".env", env + "A=${DB_PASSWORD:-" + pw + "} B=${API_TOKEN:-" + k1 + "}\n", high(pw, k1)},
		// A stated cost: the word of `:?` is a message.
		{"j16", ".env", env + "DB_PASSWORD=${DB_PASSWORD:?" + pw + "}\n", nil},
		// In a shell script `$$` is the process id: the patterns' reading, MEDIUM as before.
		{"j19", "entrypoint.sh", x(sh + `@ST="${@ST:-$$-$RANDOM-session}"` + "\nexec app\n"), medium(x("-$$-$RANDOM-session}"))},
		// A stated cost: the tail glued after the brace of a judged word stays in the copy.
		{"j20", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-" + pw[:8] + "}" + pw[8:] + "\n", high(pw[:8])},
		{"j26", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-" + pw[:6] + "#" + pw[6:] + "}\n", high(pw[:6] + "#" + pw[6:])},
		// Whole references: dropped. A command substitution's end is found over its blanks, quotes
		// and nested levels (commandSubstitutionEnd).
		{"cmd-blank", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$(_readaccountconf_mutable DB_PASSWORD)}\n", nil},
		{"cmd-quoted", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$(printf '%s' \")\")}\n", nil},
		{"cmd-arith", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$((RANDOM_PASSWORD_SEED * 7))}\n", nil},
		{"backtick", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-`read_secret_value db`}\n", nil},
		{"indirect", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-${!FALLBACK_PASSWORD}}\n", nil},
		{"inner-ref", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-${FALLBACK_PASSWORD:-$POSTGRES_PASSWORD}}\n", nil},
		{"make-cmd", "Makefile", "run:\n\tDB_PASSWORD=$${DB_PASSWORD:-$$(read_secret_value db)} ./run\n", nil},
		{"url-tail", ".env", env + "URL=postgres://app:${DB_PASSWORD:-$POSTGRES_PASSWORD}@db:5432/app\n", nil},
		// A reference that goes on, or a command not read to its end: as before.
		{"cmd-then", ".env", x(env + "@DBPW=${@DBPW:-$(read_secret_value)" + pw + "}\n"), high(x("-$(read_secret_value)" + pw + "}"))},
		{"cmd-open-quote", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$(read_secret_value \"x)}\n", high("-$(read_secret_value")},
		{"backtick-then", ".env", x(env + "@DBPW=${@DBPW:-`read_secret_value`" + pw + "}\n"), high(x("-`read_secret_value`" + pw + "}"))},
		{"pattern-op", ".env", x(env + "@DBPW=${@DBPW:-${@FBPW#prefix}}\n"), high(x("-${@FBPW#prefix}}"))},
		{"ref-path", ".env", x(env + "@DBPW=${@DBPW:-$@PGPW/" + pw + "}\n"), high(x("-$@PGPW/" + pw + "}"))},
		{"positional", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$1" + pw + "}\n", high("-$1" + pw + "}")},
		// Glued after the closing brace: a value or another expansion keeps the patterns' reading; a
		// list after the brace is walked as before.
		{"tail-value", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$POSTGRES_PASSWORD}" + pw + "\n", high("-$POSTGRES_PASSWORD}" + pw)},
		{"tail-expansion", ".env", x(env + "X=${@APW:-$@PGPW}${@BPW:-" + pw + "}\n"), high(x("-$@PGPW}${@BPW:-" + pw + "}"))},
		{"tail-word-expansion", ".env", env + "X=${A_PASSWORD:-" + k1 + "}${B_PASSWORD:-" + pw + "}\n", high("-" + k1 + "}${B_PASSWORD:-" + pw + "}")},
		{"tail-list", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$POSTGRES_PASSWORD}," + pw + "\n", high(pw)},
		{"tail-list-word", ".env", env + "API_KEYS=${API_KEY:-" + k1 + "}," + pw + "\n", high(k1, pw)},
		// `$$` by file: Compose's literal in a configuration file, the process id everywhere else.
		{"pid-alone", "entrypoint.sh", sh + `SESSION_TOKEN="${SESSION_TOKEN:-$$}"` + "\nexec app\n", nil},
		{"pid-then", "entrypoint.sh", sh + `DB_PASSWORD="${DB_PASSWORD:-$$` + pw + `}"` + "\nexec app\n", high("-$$" + pw + "}")},
		{"pid-dockerfile", "Dockerfile", "FROM alpine:3.20\nENV DB_PASSWORD=${DB_PASSWORD:-$$" + pw + "}\n", high("-$$" + pw + "}")},
		{"pid-bash", "start.bash", x("#!/bin/bash\n" + `@ST="${@ST:-$$-$RANDOM-session}"` + "\nexec app\n"), medium(x("-$$-$RANDOM-session}"))},
		{"literal-env", ".env", env + "DB_PASSWORD=${DB_PASSWORD:-$$" + pw + "}\n", high("$$" + pw)},
		{"literal-compose", "docker-compose.yml", compose + "      - DB_PASSWORD=${DB_PASSWORD:-$$" + pw + "}\n", high("$$" + pw)},
		// A file whose name does not say: `$$` is the process id, as in a script named `entrypoint`.
		{"pid-txt", "notes.txt", x("@DBPW=${@DBPW:-$$" + pw + "}\n"), high(x("-$$" + pw + "}"))},
		{"pid-no-extension", "docker-entrypoint", x(sh + `@ST="${@ST:-$$-$RANDOM-session}"` + "\nexec app\n"), medium(x("-$$-$RANDOM-session}"))},
		{"pid-json", "task.json", x(`{"command": "export @ST=${@ST:-$$-$RANDOM-session}; run"}` + "\n"), medium(x("-$$-$RANDOM-session}"))},
	}
	for _, r := range rows {
		got := findings1282(t, v, r.content, r.path)
		want := slices.Clone(r.want)
		slices.SortFunc(want, func(a, b finding1282) int { return strings.Compare(a.text+a.band, b.text+b.band) })
		if !slices.Equal(got, want) {
			t.Errorf("%s (%s): reports %v, want %v", r.id, r.path, got, want)
		}
	}
}

// commandSubstitutionEnd finds the `)` of `$(...)` over blanks, quotes, escapes and nested levels,
// within the word and the bound, and gives -1 where a string or a level does not close there.
func TestIssue1282CommandSubstitutionEnd(t *testing.T) {
	cases := []struct {
		word string
		want int // the index of the closing `)` in word, or -1
	}{
		{"$(_readaccountconf_mutable NAME)", 31},
		{`$(< "$PGPASSWORD_FILE")`, 22},
		{`$(printf '%s' ")")`, 17},
		{`$(echo "$(inner)")`, 17},
		{`$(a $(b) c)`, 10},
		{`$(echo \))`, 9},
		{"$(echo `date`)", 13},
		{"$((1 + 2))", 9},
		{`$(echo "x)`, -1},
		{`$(echo 'x)`, -1},
		{`$(echo (x)`, -1},
		{"$(" + strings.Repeat("x", expansionScanMax) + ")", -1},
	}
	for _, c := range cases {
		if got := commandSubstitutionEnd(c.word, 1, len(c.word)); got != c.want {
			t.Errorf("commandSubstitutionEnd(%q) = %d, want %d", c.word, got, c.want)
		}
	}
}

// nestedDefault1282 is `DB_PASSWORD=${DB_PASSWORD:-${A:-...${A:-<pw>}...}}` with depth expansions
// inside the outer one.
func nestedDefault1282(depth int) string {
	return "DB_PASSWORD=${DB_PASSWORD:-" + strings.Repeat("${A:-", depth) + pw1282 + strings.Repeat("}", depth+1)
}

// expansionDepthMax nested expansions inside the outer one are followed to the word; one more keeps
// the patterns' reading of the outer match, with its operator and braces, as before #1282, so a
// deeper nesting cannot hide the value.
func TestIssue1282DepthBound(t *testing.T) {
	v := NewValidator()
	for depth := 0; depth <= expansionDepthMax+2; depth++ {
		line := nestedDefault1282(depth)
		want := pw1282
		if depth > expansionDepthMax {
			want = line[len("DB_PASSWORD=${DB_PASSWORD:"):]
		}
		got := candidateTexts(line, v.keywordCandidatesFor(line, grammarConfigLiteral))
		if !slices.Equal(got, []string{want}) {
			t.Errorf("depth %d: candidates %q, want exactly %q", depth, got, want)
		}
	}
}

// expansionGuardValues returns k distinct made-up values of 16 bytes, generated at run time.
func expansionGuardValues(k int) []string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	rng := rand.New(rand.NewSource(1282))
	out := make([]string, k)
	for i := range out {
		b := []byte("Q7a" + fmt.Sprintf("%05d", i))
		for len(b) < 16 {
			b = append(b, alphabet[rng.Intn(len(alphabet))])
		}
		out[i] = string(b)
	}
	return out
}

// The step costs O(line length) however the expansions of a line are shaped (#1282). Timed at
// keywordCandidatesFor on hostile lines whose 4x size is the issue's: 10,000 nested
// `${A_PASSWORD:-` on one line, and a 1 MiB line of `${PASSWORD:-` repeated; and shapes with one
// match per expansion, closed, never closed and holding a list, where a closing brace found by
// scanning forward from each word would cost the rest of the line per match. Bound and assertion
// rules are the list guard's (listGuardMaxGrowthRatio, not asserted under -race); the exact
// candidates are asserted always, and under -race on lines a sixteenth of the base size, which keeps
// the race build's suite within its timeout.
//
// Measured on linux/amd64 (this host, 2026-12-13): 3.95x to 4.01x for every shape.
func TestIssue1282ExpansionStepIsLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("expansion complexity guard skipped in -short mode")
	}
	targets := []struct {
		name  string
		base  int
		pairs int // 0: perfguard.DefaultPairs
		build func(k int) string
		// want checks the candidates of the line built for k.
		want func(k int, line string, cs []candidate) error
	}{
		{
			name: "nested defaults", base: 2500,
			build: func(k int) string {
				return "DB_PASSWORD=" + strings.Repeat("${A_PASSWORD:-", k) + pw1282 + strings.Repeat("}", k)
			},
			// Deeper than expansionDepthMax: the patterns' reading, one candidate holding the value.
			want: func(k int, line string, cs []candidate) error {
				if len(cs) != 1 || !strings.HasSuffix(cs[0].text, pw1282+strings.Repeat("}", k)) {
					return fmt.Errorf("%d candidates, want one that holds the value", len(cs))
				}
				return nil
			},
		},
		{
			name: "openers repeated", base: 256 << 10, pairs: 2,
			build: func(n int) string {
				return strings.Repeat("${PASSWORD:-", n/len("${PASSWORD:-"))
			},
			// No brace closes: the patterns' reading, one candidate.
			want: func(k int, line string, cs []candidate) error {
				if len(cs) != 1 {
					return fmt.Errorf("%d candidates, want 1", len(cs))
				}
				return nil
			},
		},
		{
			name: "closed words", base: 1000,
			build: func(k int) string {
				var sb strings.Builder
				for _, w := range expansionGuardValues(k) {
					sb.WriteString("${A_PASSWORD:-" + w + "} ")
				}
				return sb.String()
			},
			want: func(k int, line string, cs []candidate) error {
				if got := candidateTexts(line, cs); !slices.Equal(got, sortedCopy(expansionGuardValues(k))) {
					return fmt.Errorf("%d candidates, want the %d words", len(got), k)
				}
				return nil
			},
		},
		{
			name: "words never closed", base: 1000,
			build: func(k int) string {
				var sb strings.Builder
				for _, w := range expansionGuardValues(k) {
					sb.WriteString("${A_PASSWORD:-" + w + " ")
				}
				return sb.String()
			},
			// Not a complete expansion: the patterns' reading, the operator and the word.
			want: func(k int, line string, cs []candidate) error {
				want := expansionGuardValues(k)
				for i := range want {
					want[i] = "-" + want[i]
				}
				if got := candidateTexts(line, cs); !slices.Equal(got, sortedCopy(want)) {
					return fmt.Errorf("%d candidates, want the %d operators and words", len(got), k)
				}
				return nil
			},
		},
		{
			// Every key's word is a command substitution that holds all the keys after it, so a scan for
			// the end of each command that did not stop at expansionScanMax would cost the rest of the
			// line per key. The innermost commands end within the bound and are dropped; every outer
			// one keeps the patterns' reading.
			name: "commands sharing a line", base: 1000,
			build: func(k int) string {
				return strings.Repeat("${A_PASSWORD:-$(read_account_conf ", k) + strings.Repeat(")}", k)
			},
			want: func(k int, line string, cs []candidate) error {
				resolved := 0 // the words of length 21+37d whose `)` is within the bound of their `(`
				for d := 0; 19+37*d < expansionScanMax; d++ {
					resolved++
				}
				if len(cs) != k-resolved {
					return fmt.Errorf("%d candidates, want %d", len(cs), k-resolved)
				}
				for _, c := range cs {
					if c.text != "-$(read_account_conf" {
						return fmt.Errorf("candidate %q, want the patterns' reading", c.text)
					}
				}
				return nil
			},
		},
		{
			name: "words holding a list", base: 500,
			build: func(k int) string {
				var sb strings.Builder
				vs := expansionGuardValues(2 * k)
				for i := 0; i < k; i++ {
					sb.WriteString("${A_PASSWORD:-" + vs[2*i] + "," + vs[2*i+1] + "} ")
				}
				return sb.String()
			},
			// Each list's two members, each without the brace: the head from the unquoted loop, the
			// second from the list-tail walk of the word.
			want: func(k int, line string, cs []candidate) error {
				if got := candidateTexts(line, cs); !slices.Equal(got, sortedCopy(expansionGuardValues(2*k))) {
					return fmt.Errorf("%d candidates, want the %d members", len(got), 2*k)
				}
				return nil
			},
		},
	}
	for _, tgt := range targets {
		t.Run(tgt.name, func(t *testing.T) {
			v := NewValidator()
			if raceEnabled {
				// The race build runs the package's whole suite under one ten-minute timeout, and the
				// detector multiplies this guard's cost by 10 to 20 (the 256 KiB line alone took 20 s).
				// It checks the exact candidates of each shape on a line a sixteenth of the base size,
				// which keeps the step under the detector, and measures nothing.
				k := tgt.base / 16
				line := tgt.build(k)
				if err := tgt.want(k, line, v.keywordCandidatesFor(line, grammarConfigLiteral)); err != nil {
					t.Errorf("%s at %d: %v", tgt.name, k, err)
				}
				t.Logf("%s: growth ratio NOT measured — %s", tgt.name, listGuardRatioNotAssertableUnderRace())
				return
			}
			base := tgt.build(tgt.base)
			if len(base) < listGuardMinBaseLineBytes {
				t.Fatalf("base line is %d bytes, under %d", len(base), listGuardMinBaseLineBytes)
			}
			big := tgt.build(4 * tgt.base)
			pairs := perfguard.DefaultPairs
			if tgt.pairs > 0 {
				pairs = tgt.pairs
			}
			var baseOut, bigOut []candidate
			g, err := perfguard.Measure(pairs,
				func() { baseOut = v.keywordCandidatesFor(base, grammarConfigLiteral) },
				func() { bigOut = v.keywordCandidatesFor(big, grammarConfigLiteral) })
			if err != nil {
				t.Fatalf("measuring: %v", err)
			}
			t.Logf("%s: 4x the line costs %s; %s", tgt.name, g, g.ResolutionNote())
			if _, resolvable := g.Ticks(); !resolvable {
				t.Logf("%s: growth ratio NOT asserted — %s", tgt.name, g.ResolutionNote())
			} else {
				perfguard.ReportMargin(t, "secrets expansion "+tgt.name, g, listGuardMaxGrowthRatio, perfguard.StayBelow)
				if g.Ratio > listGuardMaxGrowthRatio {
					t.Errorf("%s: 4x the line costs %s — linear is ~4x and quadratic ~16x", tgt.name, g)
				}
			}
			for _, c := range []struct {
				k    int
				line string
				got  []candidate
			}{{tgt.base, base, baseOut}, {4 * tgt.base, big, bigOut}} {
				if err := tgt.want(c.k, c.line, c.got); err != nil {
					t.Errorf("%s at %d: %v", tgt.name, c.k, err)
				}
			}
		})
	}
}

// sortedCopy returns a sorted copy of s.
func sortedCopy(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return out
}

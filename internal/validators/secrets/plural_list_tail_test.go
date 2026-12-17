// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Tests for #1281: under a plural key (`API_KEYS=<k1>,<k2>`) only the first credential of a list was
// reported, and the redacted copy kept the rest, while the same list under `API_KEY=` reported every
// member. A plural head now starts the list-tail walk a singular head starts; see findListTailSecrets.
//
// Every value here is made up, and each is assembled with join1281 so that no line of this file holds
// an assignment the scanner reports.

// join1281 concatenates parts.
func join1281(parts ...string) string { return strings.Join(parts, "") }

// The issue's three made-up keys, <k1>, <k2> and <k3>.
var (
	k1281a = join1281("Wq7r", "T2mL", "z9vK", "x4pB")
	k1281b = join1281("Xy8s", "U3nM", "a0wL", "y5qC")
	k1281c = join1281("Zk9q", "V4oN", "b1xM", "z6rD")
)

// finding1281 is a finding as the tests below pin it: the reported text and the band.
type finding1281 struct{ text, band string }

func (f finding1281) String() string { return fmt.Sprintf("%s %q", f.band, f.text) }

// band1281 is the band a confidence is shown in (internal/formatters/shared): HIGH from 90, MEDIUM
// from 60, LOW below.
func band1281(conf float64) string {
	switch {
	case conf >= 90:
		return "HIGH"
	case conf >= 60:
		return "MEDIUM"
	}
	return "LOW"
}

// findings1281 returns the SECRETS findings of content scanned as path, sorted.
func findings1281(t *testing.T, v *Validator, content, path string) []finding1281 {
	t.Helper()
	ms, err := v.ValidateContent(content, path)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]finding1281, 0, len(ms))
	for _, m := range ms {
		out = append(out, finding1281{m.Text, band1281(m.Confidence)})
	}
	slices.SortFunc(out, func(a, b finding1281) int { return strings.Compare(a.text+a.band, b.text+b.band) })
	return out
}

// singular1281 turns the plural key of a row into the singular one: `API_KEYS` into `API_KEY`,
// `api_keys` into `api_key`, `tokens` into `token`.
var singular1281 = strings.NewReplacer("API_KEYS", "API_KEY", "api_keys", "api_key", "TOKENS", "TOKEN", "tokens", "token",
	"PASSWORDS", "PASSWORD", "JWT_SECRETS", "JWT_SECRET").Replace

// The issue's first table, the plural rows of its table "Every form", the rows of the brief for this
// change (a list in the word of an expansion, the decoys after a plural head), each with its findings and
// their band. Each row is checked twice: under its plural key as written, and with the key made singular,
// which must report the same findings, except in the rows marked runOn: there the singular head's value
// runs on through a glued `,` (#1268, literal_value.go), which a plural head's value does not, as before
// this change.
//
// The band is the validator's own. A line of three members or with a hole holds two commas, which types
// a one-line file CSV, and a CSV document adds nothing here (the CLI adds its points afterwards). Such a
// line read 85 MEDIUM here and 100 HIGH in the CLI until the line's own points (#1280, step 3): a plain
// `KEY=value` line now reads 100 HIGH in both. The golden case file_env_plural_key_lists_1281 records
// the CLI's reading, which did not move.
func TestIssue1281Tables(t *testing.T) {
	v := NewValidator()
	a, b, c := k1281a, k1281b, k1281c
	high := func(texts ...string) []finding1281 {
		out := make([]finding1281, 0, len(texts))
		for _, s := range texts {
			out = append(out, finding1281{s, "HIGH"})
		}
		return out
	}
	medium := func(texts ...string) []finding1281 {
		out := make([]finding1281, 0, len(texts))
		for _, s := range texts {
			out = append(out, finding1281{s, "MEDIUM"})
		}
		return out
	}
	// line assembles a key, a delimiter and a list, so that no line of this file holds the assignment.
	line := func(key, delim, sep string, vals ...string) string {
		return key + delim + strings.Join(vals, sep) + "\n"
	}
	rows := []struct {
		group, path, content string
		want                 []finding1281
		runOn                bool
	}{
		// The issue's first table: every member is reported, at the band of the first.
		{"first", "plural/.env", line("API_KEYS", "=", ",", a, b), high(a, b), false},
		{"first", "three/.env", line("API_KEYS", "=", ",", a, b, c), high(a, b, c), false},
		{"first", "tokens/.env", line("TOKENS", "=", ",", a, b), high(a, b), false},
		{"first", "passwords/.env", line("PASSWORDS", "=", ";", a, b), high(a, b), false},
		{"first", "jwt/.env", line("JWT_SECRETS", "=", ",", a, b), high(a, b), false},
		{"first", "yaml/config.yaml", line("api_keys", ": ", ", ", a, b), high(a, b), false},
		{"first", "ini/settings.ini", "[api]\n" + line("api_keys", " = ", ",", a, b), high(a, b), false},
		{"first", "text/notes.txt", line("API_KEYS", "=", ",", a, b), high(a, b), false},
		{"first", "bracket/config.yaml", "tokens: [" + a + ", " + b + "]\n", high(a, b), false},
		{"first", "sequence/config.yaml", "api_keys:\n  - " + a + "\n  - " + b + "\n", high(a, b), false},
		// Every form: the other separators, and the forms that are not a list of two members.
		{"forms", "space/.env", line("API_KEYS", "=", " ", a, b), high(a), false},
		{"forms", "colon/.env", line("API_KEYS", "=", ":", a, b), high(a + ":" + b), false},
		{"forms", "one-string/.env", "API_KEYS=\"" + a + "," + b + "\"\n", high(a + "," + b), false},
		{"forms", "one-string/config.yaml", "api_keys: \"" + a + "," + b + "\"\n", high(a + "," + b), false},
		{"forms", "one-string/config.toml", "api_keys = \"" + a + "," + b + "\"\n", high(a + "," + b), false},
		{"forms", "one-string/config.json", "{\"api_keys\": \"" + a + "," + b + "\"}\n", high(a + "," + b), false},
		{"forms", "two-strings/.env", "API_KEYS=\"" + a + "\",\"" + b + "\"\n", high(a), false},
		{"forms", "json-bracket/config.json", "{\"api_keys\": [\"" + a + "\", \"" + b + "\"]}\n", high(a, b), false},
		{"forms", "properties/app.properties", "app." + line("api_keys", "=", ",", a, b), high(a, b), false},
		{"forms", "export/run.sh", "#!/bin/sh\nexport " + line("API_KEYS", "=", ",", a, b), high(a, b), false},
		{"forms", "env/Dockerfile", "FROM alpine:3.20\nENV " + line("API_KEYS", "=", ",", a, b), high(a, b), false},
		{"forms", "nospace/config.yaml", line("api_keys", ": ", ",", a, b), high(a, b), false},
		{"forms", "nested/config.yaml", "auth:\n  " + line("api_keys", ": ", ",", a, b), high(a, b), false},
		{"forms", "between/.env", "A=1\n" + line("API_KEYS", "=", ",", a, b) + "B=2\n", high(a, b), false},
		{"forms", "source/main.py", "config = '" + strings.TrimSuffix(line("API_KEYS", "=", ",", a, b), "\n") + "'\n", high(a, b), false},
		// A list in the word of an expansion is the word's list (#1282): the members are reported as
		// words, and the copy keeps the operator and the brace.
		{"expansion", "word/.env", "API_KEYS=${API_KEYS:-" + a + "," + b + "}\n", high(a, b), false},
		{"expansion", "after/.env", "API_KEYS=${API_KEYS:-" + a + "}," + b + "\n", high(a, b), false},
		{"expansion", "reference/.env", "API_KEYS=${API_KEYS:-$OTHER_KEYS}," + b + "\n", high(b), false},
		{"expansion", "member-reference/.env", "API_KEYS=${API_KEYS:-" + a + ",$OTHER}\n", high(a), false},
		{"expansion", "word/deploy.sh", "#!/bin/sh\nexport API_KEYS=${API_KEYS:-" + a + "," + b + "}\n", high(a, b), false},
		{"expansion", "word/docker-compose.yml", "services:\n  app:\n    environment:\n      - API_KEYS=${API_KEYS:-" + a + "," + b + "}\n", high(a, b), false},
		// Decoys after a plural head: the walk ends where it ends after a singular head.
		{"decoys", "next-pair/.env", line("API_KEYS", "=", ",", a, "NEXT_KEY=on"), high(a), false},
		{"decoys", "reference/.env", line("API_KEYS", "=", ",", a, "$OTHER_KEYS"), high(a), false},
		{"decoys", "word/.env", line("API_KEYS", "=", ",", a, "primary"), high(a), true},
		{"decoys", "hole/.env", line("API_KEYS", "=", ",", a, "", b), high(a, b), false},
		{"decoys", "brace-reference/.env", line("API_KEYS", "=", ",", a, "${OLD_KEY}", b), high(a, b), false},
		{"decoys", "comment/.env", line("API_KEYS", "=", ",", a, b+" # rotated"), high(a, b), false},
		{"decoys", "placeholder/.env", line("API_KEYS", "=", ",", a, "PLACEHOLDER", b), high(a, b), false},
		{"decoys", "flag/run.sh", "#!/bin/sh\nstart --" + line("tokens", "=", ",", a, "--verbose"), medium(a), false},
		{"decoys", "zeros/.env", line("API_KEYS", "=", ",", a, strings.Repeat("0", 16)), high(a), true},
		{"decoys", "zeros/notes.txt", line("API_KEYS", "=", ",", a, strings.Repeat("0", 16)), high(a), false},
		// Stated, not changed here: a URL member is reported as it is after a singular head; a head the
		// value rules reject opens no walk (the singular head's value runs on over it instead); a value
		// glued after a `#` is the singular head's value only (#1268).
		{"stated", "url/.env", line("API_KEYS", "=", ",", a, "https://keys.example.com/v1"), high(a, "https://keys.example.com/v1"), false},
		{"stated", "rejected-head/.env", line("API_KEYS", "=", ",", "changeme", b), nil, true},
		{"stated", "glued/.env", line("API_KEYS", "=", ",", a+"#x", b), high(a), true},
	}
	for _, r := range rows {
		t.Run(r.group+"/"+r.path, func(t *testing.T) {
			got := findings1281(t, v, r.content, r.path)
			want := slices.Clone(r.want)
			slices.SortFunc(want, func(x, y finding1281) int { return strings.Compare(x.text+x.band, y.text+y.band) })
			if !slices.Equal(got, want) {
				t.Errorf("%q reports %v, want %v", r.content, got, want)
			}
			sing := singular1281(r.content)
			if sing == r.content || r.runOn {
				return
			}
			if gotSing := findings1281(t, v, sing, r.path); !slices.Equal(gotSing, got) {
				t.Errorf("the plural key reports %v, the singular key %v (%q)", got, gotSing, sing)
			}
		})
	}
}

// The issue's acceptance 2: keys whose stem the patterns do not know stay unreported, and the forms that
// are not a list of separated members behave alike under the plural and the singular key.
func TestIssue1281UnknownStemsAndOtherFormsAreUnchanged(t *testing.T) {
	v := NewValidator()
	a, b := k1281a, k1281b
	for _, key := range []string{"KEYS", "SECRET_KEY_FALLBACKS"} {
		if got := findings1281(t, v, key+"="+a+","+b+"\n", ".env"); len(got) != 0 {
			t.Errorf("%s=<k1>,<k2> reports %v, want nothing: no stem the patterns know", key, got)
		}
	}
	for _, form := range []struct{ name, value string }{
		{"a space", a + " " + b},
		{"a colon", a + ":" + b},
		{"two quoted members", "\"" + a + "\",\"" + b + "\""},
	} {
		for _, path := range []string{".env", "notes.txt", "config.yaml"} {
			pl := findings1281(t, v, "API_KEYS="+form.value+"\n", path)
			sg := findings1281(t, v, "API_KEY="+form.value+"\n", path)
			if !slices.Equal(pl, sg) || len(pl) != 1 {
				t.Errorf("%s in %s: the plural key reports %v, the singular key %v; want the same one finding", form.name, path, pl, sg)
			}
		}
	}
}

// Every stem: a list under the stem with an `s` reports what the same list under the stem reports. Under
// -race in one file type only (#1284).
func TestIssue1281EveryStemsPluralWalksItsList(t *testing.T) {
	v := NewValidator()
	a, b := k1281a, k1281b
	paths := []string{".env", "notes.txt", "config.yaml", "deploy.sh"}
	if raceEnabled {
		paths = paths[:1]
	}
	for _, kw := range secretAssignmentKeywords {
		key := strings.ReplaceAll(kw, "[_-]?", "_")
		for _, path := range paths {
			sg := findings1281(t, v, key+"="+a+","+b+"\n", path)
			pl := findings1281(t, v, key+"s="+a+","+b+"\n", path)
			if !slices.Equal(pl, sg) {
				t.Errorf("%s in %s: %ss= reports %v, %s= reports %v", kw, path, key, pl, key, sg)
			}
			if !slices.ContainsFunc(pl, func(f finding1281) bool { return f.text == b }) {
				t.Errorf("%s in %s: %ss=<k1>,<k2> does not report <k2>: %v", kw, path, key, pl)
			}
		}
	}
}

// listTail1281Inputs are the inputs of the TestListTail* tables of list_and_sequence_test.go, members
// and decoys, each with a singular head: the next pair, flags, references, quotes, prose, base64
// padding. And heads the value rules reject, which open no walk.
func listTail1281Inputs() []string {
	padded := base64.StdEncoding.EncodeToString([]byte("a padded member!"))
	return []string{
		"S = \"secret: " + secretA + "," + secretB + "\"\n",
		"S = 'password=" + secretA + ";" + secretB + "'\n",
		"secret: " + secretA + "," + secretB + "#rotate\n",
		"secret: " + secretA + "," + secretB + " see runbook\n",
		"secret: " + secretA + ",next_key=" + secretB + "," + secretC + "\n",
		"password=" + secretA + ";mode:" + secretB + ";" + secretC + "\n",
		"secret: " + secretA + ",description: " + secretB + "\n",
		"secret: " + secretA + ",state==" + secretB + "\n",
		"secret: " + secretA + ",mode_name=\"cors\"," + secretB + "\n",
		"token=" + secretA + ";token=" + secretB + "\n",
		"password=admin:" + secretA + ",root:" + secretB + "\n",
		"ARGS=--token=" + secretA + ",--password=" + secretB + "\n",
		"token=" + secretA + ";-token=" + secretB + "\n",
		"secret: " + secretA + ",statements1= x\n",
		"secret: " + secretA + ",credentials=\"include\"\n",
		"secret: " + secretA + ",mySecretKey=\"cors\"\n",
		"secret: " + secretA + ",Key2Name= cors\n",
		"secret: " + secretA + ",Ke1=" + secretB + "\n",
		"secret: " + secretA + ",Abcdef123 == ok\n",
		"secret: " + secretA + ",Abcdefg12=== ok\n",
		"secret: " + secretA + ",nextKey=`" + secretB + "`\n",
		"secret: " + secretA + ",onClick=>onClick.run(" + secretB + ")\n",
		"secret: " + secretA + ",backupKey2 = " + secretB + "\n",
		"secret: " + secretA + ",isValid=!0," + secretB + "\n",
		"secret: " + secretA + ",isReady=!!x," + secretB + "\n",
		"secret: " + secretA + ",scaleBy=.5," + secretB + "\n",
		"secret: " + secretA + ",offsetY=-1," + secretB + "\n",
		"secret: " + secretA + ",onClick=> run(" + secretB + ")\n",
		"secret: " + secretA + ",itemArr=[]," + secretB + "\n",
		"secret: " + secretA + ",$OTHER_SECRET_VALUE," + secretB + "\n",
		"secret: " + secretA + ",${VAULT_SECRET_REF}\n",
		"secret: " + secretA + ",<placeholder-api-key>\n",
		"secret: " + secretA + ",[" + secretB + "]\n",
		"secret: " + secretA + ",(" + secretB + ")\n",
		"secret: " + secretA + ",{" + secretB + "}\n",
		"secret: " + secretA + ",${OLD_SECRET:-x}," + secretB + "\n",
		"secret: " + secretA + ",${OLD_SECRET}x," + secretB + "\n",
		"secret: " + secretA + ",${OLD_SECRET ," + secretB + "\n",
		"secret: " + secretA + ",\"" + secretB + "\":x\n",
		"secret: " + secretA + ",\"two words\"," + secretB + "\n",
		"secret: " + secretA + ",\"" + secretB + "\"\"\n",
		"secret: " + secretA + ",\"" + secretB + "\"/2\n",
		"secret: " + secretA + ",\"next_key=" + secretB + "\"," + secretC + "\n",
		"secret: " + secretA + ",\"" + secretB + "\"+x," + secretC + "\n",
		"secret: " + secretA + ",PLACEHOLDER," + secretB + "\n",
		"secret: " + secretA + ",ab," + secretB + "\n",
		"SECRET=" + secretA + ",," + secretB + "\n",
		"SECRET=" + secretA + ", ," + secretB + "\n",
		"PASSWORD=" + secretA + ";;" + secretB + "\n",
		"password: " + secretA + "," + secretB + " ," + secretC + "\n",
		"password: " + secretA + "," + secretB + "\t;" + secretC + "\n",
		"API_KEY=" + secretA + ",\"" + secretB + "\"\n",
		"secret: " + secretA + ", '" + secretB + "', '" + secretC + "'\n",
		"secret: " + secretA + ",\"" + secretB + "\" rotate\n",
		"ARGS=(--token=" + secretA + ",\"" + secretB + "\")\n",
		"args: [--token=" + secretA + ",\"" + secretB + "\"]\n",
		"env: {password: " + secretA + ", '" + secretB + "'}\n",
		"x = 'token=" + secretA + ",\"" + secretB + "\"'\n",
		"<p token=" + secretA + ",\"" + secretB + "\">x</p>\n",
		"echo token=" + secretA + ",\"" + secretB + "\"|sh\n",
		"u?token=" + secretA + ",\"" + secretB + "\"&x=1\n",
		"TOKEN=" + secretA + ",${OLD_TOKEN}," + secretB + "\n",
		"TOKEN=" + secretA + ", ${OLD_TOKEN} , " + secretB + "\n",
		"password=" + secretA + ",-" + secretB + "\n",
		"password=" + secretA + ";" + secretB + ";" + secretC + "\n",
		"password: " + secretA + ", " + secretB + ",\t" + secretC + "\n",
		"secret: " + secretA + "," + padded + "\n",
		"secret: " + secretA + "," + padded + "," + secretB + "\n",
		"S = \"secret: " + secretA + "," + padded + "\"\n",
		"secret: " + secretA + ", rotate quarterly\n",
		"password=" + secretA + ",\tprod\n",
		"ENV API_KEY=" + secretA + ", REGION=us-east-1\n",
		"TOKEN=" + secretA + ", node app.js\n",
		"  --set auth.password=" + secretA + ", \\\n",
		"| prod | API_KEY=" + secretA + ", |\n",
		"Set `API_KEY=" + secretA + ",` in the environment.\n",
		"{\"env\": \"TOKEN=" + secretA + ",\\nMODE=prod\"}\n",
		"export TOKEN=" + secretA + ",|./run.sh\n",
		"x = \"token=" + secretA + ",\"+suffix;\n",
		"Rotate to API_KEY=" + secretA + ",. Then restart.\n",
		"secret: " + secretA + ",: rotate quarterly\n",
		"**API_KEY=" + secretA + ",**\n",
		"secret: " + secretA + ",-- rotate quarterly\n",
		"1,\"x=\"\"TOKEN=" + secretA + ",\"\" && run\"\n",
		// Heads the value rules reject open no walk.
		"secret: changeme," + secretB + "\n",
		"token=example1," + secretB + "\n",
		"password: Password," + secretB + "\n",
		"API_KEY=xxxxxxxxxxxx," + secretB + "\n",
	}
}

// pluralize1281 makes the first head of s plural, and returns where the `s` was inserted.
func pluralize1281(s string) (string, int, bool) {
	heads := []string{"secret: ", "password=", "password: ", "token=", "API_KEY=", "TOKEN=", "SECRET=", "PASSWORD="}
	best, bi := -1, -1
	for i, h := range heads {
		if k := strings.Index(s, h); k >= 0 && (best < 0 || k < best) {
			best, bi = k, i
		}
	}
	if bi < 0 {
		return s, 0, false
	}
	key := strings.TrimRight(heads[bi], "=: ")
	plural := "s"
	if strings.ToUpper(key) == key {
		plural = "S"
	}
	at := best + len(key)
	return s[:at] + plural + s[at:], at, true
}

// The issue's resolution, point 4: each input of the TestListTail* tables, with its head made plural,
// reports exactly what the singular input reports. On #1283's head 30 of them differed in a file that
// keeps the cut (`notes.txt`), 31 in JSON and 14 in Python.
//
// In a YAML file and a shell script the singular head's value can run on through a glued `,` (#1268),
// which a plural head's value does not, and five inputs differ there for that reason alone. So in every
// grammar the walk itself is compared as well: the members findListTailSecretsFor returns after the plural
// head are the members it returns after the singular head, at the same offset from the head.
//
// Under -race (#1284: the package is close to the race step's ten minutes) the sweep takes every eighth
// input in two grammars, the cut and the configuration one: 0.2 s there instead of 5 s.
func TestIssue1281PluralHeadWalksAsTheSingularHead(t *testing.T) {
	v := NewValidator()
	inputs := listTail1281Inputs()
	paths := []string{"fixture.txt", "fixture.json", "fixture.py", "fixture.yaml", "fixture.sh"}
	if raceEnabled {
		var some []string
		for i := 0; i < len(inputs); i += 8 {
			some = append(some, inputs[i])
		}
		inputs, paths = some, []string{"fixture.txt", "fixture.yaml"}
	}
	for _, path := range paths {
		g := unquotedValueGrammarFor(path)
		for _, in := range inputs {
			pl, at, ok := pluralize1281(in)
			if !ok {
				t.Fatalf("no head to make plural in %q", in)
			}
			if g == grammarCutAtSeparator {
				if sg, got := findings1281(t, v, in, path), findings1281(t, v, pl, path); !slices.Equal(sg, got) {
					t.Errorf("%s: %q reports %v, its plural %q %v", path, strings.TrimSpace(in), sg, strings.TrimSpace(pl), got)
				}
			}
			sgTail := tailMembers1281(v.findListTailSecretsFor(in, g, v.pluralUnquotedMatches(in)), at, 0)
			plTail := tailMembers1281(v.findListTailSecretsFor(pl, g, v.pluralUnquotedMatches(pl)), at, 1)
			if !slices.Equal(sgTail, plTail) {
				t.Errorf("%s: the walk after the singular head of %q gives %v, after the plural head %v", path, strings.TrimSpace(in), sgTail, plTail)
			}
		}
	}
}

// tailMembers1281 returns each member's text and its offset, less shift when it lies past at.
func tailMembers1281(cs []collectionSecretCandidate, at, shift int) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		start := c.start
		if start > at {
			start -= shift
		}
		out = append(out, fmt.Sprintf("%d:%s", start, c.text))
	}
	slices.Sort(out)
	return out
}

// buildNestedPluralHeads is buildNestedHeads under a plural key, `tokens=<v1>,/tokens=<v2>,...`: the
// singular patterns find no head on it, so every walk starts from a plural head.
func buildNestedPluralHeads(k int) string {
	return strings.ReplaceAll(buildNestedHeads(k), "token=", "tokens=")
}

// TestListTailFromPluralHeadsIsLinear is TestListTailIsLinearInLineLength's nested target under a plural
// key (#1281). Every member after the first holds a plural head whose list runs to the end of the line,
// so only the walked set the plural heads share keeps the line linear; a walk per plural head with its
// own set costs O(K^2) and emits each member once per earlier head.
//
// Under -race the ratio is not asserted (listGuardRatioNotAssertableUnderRace) and the package is close
// to the race step's ten minutes (#1284), so there it checks the exact count on one line of 50 heads and
// measures nothing: the regression above emits 1,225 members there instead of 49.
func TestListTailFromPluralHeadsIsLinear(t *testing.T) {
	target := listGuardTarget{
		name:        "plural heads nested in members",
		build:       buildNestedPluralHeads,
		find:        findListTail,
		wantMatches: func(k int) int { return k - 1 },
		regressed: "a walk from a plural head no longer stops at a separator another walk has already " +
			"passed, so every plural head re-walks the list",
	}
	if raceEnabled {
		const heads = 50
		if got, want := len(target.find(NewValidator(), target.build(heads))), target.wantMatches(heads); got != want {
			t.Errorf("%s: %d heads produced %d candidates, want %d — %s", target.name, heads, got, want, target.regressed)
		}
		return
	}
	runListGuard(t, []listGuardTarget{target})
}

// The plural heads are walked after the singular ones, so a plural walk never shortens a singular walk:
// here the singular head's walk passes through the word of an expansion whose key is plural, and goes on
// to <k3> after it. Walked first, the plural head's walk, which ends at the brace, would have marked the
// separator in the word as walked, and the singular walk would have stopped there.
func TestIssue1281PluralWalkComesAfterTheSingularWalk(t *testing.T) {
	v := NewValidator()
	a, b, c := k1281a, k1281b, k1281c
	line := "token=" + secretA + ",x${API_KEYS:-" + a + "," + b + "}z," + c + "\n"
	got := v.findListTailSecretsFor(line, grammarCutAtSeparator, v.pluralUnquotedMatches(line))
	var texts []string
	for _, m := range got {
		texts = append(texts, m.text)
	}
	if !slices.Contains(texts, c) {
		t.Errorf("%q: the walk after the singular head gives %q, which lacks <k3>", line, texts)
	}
}

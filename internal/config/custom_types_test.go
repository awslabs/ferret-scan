// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// #1150 step 2: the custom_types loader. These tests load a config file given by path, so
// they never consult the user's own config directory or home directory.

// ctBase is a declaration that loads. Each test mutates one field of it.
var ctBaseFields = []struct{ key, value string }{
	{"name", "ACME_EMPLOYEE_ID"},
	{"description", "Acme employee number"},
	{"patterns", `['\bEMP-[0-9]{6}\b']`},
	{"keywords", "[employee id, employee number]"},
	{"keyword_mode", "boost"},
	{"confidence", "95"},
	{"confidence_unlabelled", "70"},
	{"precommit", "block"},
	{"examples", `{match: ['Employee ID: EMP-000001'], no_match: ['Order number ORD-000001']}`},
}

// ctDecl renders one declaration. A key in set replaces the base value; the value "-" drops
// the key; a key not in the base is appended.
func ctDecl(set map[string]string) string {
	var b strings.Builder
	used := map[string]bool{}
	first := true
	emit := func(k, v string) {
		prefix := "    "
		if first {
			prefix = "  - "
			first = false
		}
		b.WriteString(prefix + k + ": " + v + "\n")
	}
	for _, f := range ctBaseFields {
		v := f.value
		if o, ok := set[f.key]; ok {
			used[f.key] = true
			if o == "-" {
				continue
			}
			v = o
		}
		emit(f.key, v)
	}
	for k, v := range set {
		if !used[k] && !isBaseKey(k) {
			emit(k, v)
		}
	}
	return b.String()
}

func isBaseKey(k string) bool {
	for _, f := range ctBaseFields {
		if f.key == k {
			return true
		}
	}
	return false
}

// loadCT writes "custom_types:\n" + body to a file under t.TempDir and loads it.
func loadCT(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("custom_types:\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(path)
}

func TestCustomTypes_BaseDeclarationLoads(t *testing.T) {
	cfg, err := loadCT(t, ctDecl(nil))
	if err != nil {
		t.Fatalf("the base declaration must load: %v", err)
	}
	if len(cfg.CustomTypes) != 1 {
		t.Fatalf("got %d types, want 1", len(cfg.CustomTypes))
	}
	got := cfg.CustomTypes[0]
	want := CustomType{
		Name: "ACME_EMPLOYEE_ID", Description: "Acme employee number",
		Patterns: []string{`\bEMP-[0-9]{6}\b`}, Keywords: []string{"employee id", "employee number"},
		KeywordMode: "boost", Confidence: 95, ConfidenceUnlabelled: 70, Precommit: "block",
		ExamplesMatch: []string{"Employee ID: EMP-000001"}, ExamplesNoMatch: []string{"Order number ORD-000001"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded declaration\n got  %+v\n want %+v", got, want)
	}
	if len(cfg.UnknownKeys) != 0 {
		t.Errorf("a valid section must add no unknown-key warning, got %v", cfg.UnknownKeys)
	}
}

// Every row of the section 3 load-error table, plus the shadowing names. Each case mutates
// the base declaration and expects the error to name the type and the field.
func TestCustomTypes_EveryLoadErrorRow(t *testing.T) {
	long := strings.Repeat("a", 1025)
	var sixteen, seventeen []string
	for i := 0; i < 17; i++ {
		p := `'X` + strings.Repeat("Q", i+1) + `[0-9]'`
		if i < 16 {
			sixteen = append(sixteen, p)
		}
		seventeen = append(seventeen, p)
	}
	var kw65 []string
	for i := 0; i < 65; i++ {
		kw65 = append(kw65, "k"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	ex33 := make([]string, 33)
	for i := range ex33 {
		ex33[i] = "'Employee ID: EMP-00000" + string(rune('0'+i%10)) + "'"
	}

	cases := []struct {
		name  string
		set   map[string]string
		field string
		text  string
	}{
		// name
		{"name missing", map[string]string{"name": "-"}, "name", "required"},
		{"name not a string", map[string]string{"name": "123"}, "name", "string"},
		{"name lower case", map[string]string{"name": "acme_id"}, "name", "does not match"},
		{"name too short", map[string]string{"name": "AB"}, "name", "does not match"},
		{"name too long", map[string]string{"name": strings.Repeat("A", 65)}, "name", "does not match"},
		{"name starts with digit", map[string]string{"name": "1ACME"}, "name", "does not match"},
		{"name shadows a type", map[string]string{"name": "SSN"}, "name", "built-in detection type"},
		{"name shadows EMAIL", map[string]string{"name": "EMAIL"}, "name", "built-in"},
		{"name shadows a sub type", map[string]string{"name": "AWS_ACCESS_KEY"}, "name", "built-in detection type"},
		{"name shadows a check", map[string]string{"name": "SOCIAL_MEDIA"}, "name", "built-in"},
		{"name shadows the check", map[string]string{"name": "CUSTOM_TYPES"}, "name", "check that runs custom types"},
		{"name is all", map[string]string{"name": "all"}, "name", "reserved"},
		{"name is ALL", map[string]string{"name": "ALL"}, "name", ""},
		{"name is a social display name", map[string]string{"name": "LINKEDIN"}, "name", "social media platform"},
		// description
		{"description missing", map[string]string{"description": "-"}, "description", "required"},
		{"description empty", map[string]string{"description": `""`}, "description", "empty"},
		{"description blank", map[string]string{"description": `"   "`}, "description", "empty"},
		// patterns
		{"patterns missing", map[string]string{"patterns": "-"}, "patterns", "required"},
		{"patterns empty list", map[string]string{"patterns": "[]"}, "patterns", "at least one"},
		{"patterns not a list", map[string]string{"patterns": "'EMP-[0-9]{6}'"}, "patterns", "list"},
		{"pattern not a string", map[string]string{"patterns": "[42]"}, "patterns", "not a string"},
		{"pattern empty", map[string]string{"patterns": `['']`}, "patterns", "empty"},
		{"pattern does not compile", map[string]string{"patterns": `['EMP-[0-9{6}']`}, "patterns", "does not compile"},
		{"pattern uses a lookahead", map[string]string{"patterns": `['EMP(?=x)']`}, "patterns", "does not compile"},
		{"pattern over 1 KiB", map[string]string{"patterns": "['" + long + "']"}, "patterns", "limit is 1024"},
		{"17 patterns", map[string]string{"patterns": "[" + strings.Join(seventeen, ",") + "]"}, "patterns", "limit is 16"},
		// keywords
		{"65 keywords", map[string]string{"keywords": "[" + strings.Join(kw65, ",") + "]"}, "keywords", "limit is 64"},
		{"keywords not a list", map[string]string{"keywords": "employee id"}, "keywords", "list"},
		{"keyword blank", map[string]string{"keywords": `[" "]`}, "keywords", "empty"},
		{"keyword_mode set, keywords empty", map[string]string{"keywords": "[]"}, "keywords", "at least one"},
		{"keyword_mode set, keywords missing", map[string]string{"keywords": "-"}, "keywords", "at least one"},
		// keyword_mode
		{"keyword_mode unknown", map[string]string{"keyword_mode": "always"}, "keyword_mode", "want"},
		{"keyword_mode not a string", map[string]string{"keyword_mode": "true"}, "keyword_mode", "string"},
		// checksum
		{"checksum unknown", map[string]string{"checksum": "mod11"}, "checksum", "luhn"},
		{"checksum wrong case", map[string]string{"checksum": "Luhn"}, "checksum", "want one of"},
		{"checksum not a string", map[string]string{"checksum": "7"}, "checksum", "string"},
		// confidence
		{"confidence missing", map[string]string{"confidence": "-"}, "confidence", "required"},
		{"confidence 0", map[string]string{"confidence": "0"}, "confidence", "1 to 100"},
		{"confidence 101", map[string]string{"confidence": "101"}, "confidence", "1 to 100"},
		{"confidence negative", map[string]string{"confidence": "-5"}, "confidence", "1 to 100"},
		{"confidence a float", map[string]string{"confidence": "95.5"}, "confidence", "integer"},
		{"confidence a string", map[string]string{"confidence": `"95"`}, "confidence", "integer"},
		{"unlabelled equal to confidence", map[string]string{"confidence_unlabelled": "95"}, "confidence_unlabelled", "below confidence"},
		{"unlabelled above confidence", map[string]string{"confidence_unlabelled": "99"}, "confidence_unlabelled", "below confidence"},
		{"unlabelled 0", map[string]string{"confidence_unlabelled": "0"}, "confidence_unlabelled", "1 to 100"},
		{"boost without unlabelled", map[string]string{"confidence_unlabelled": "-"}, "confidence_unlabelled", "required"},
		{"unlabelled with require", map[string]string{"keyword_mode": "require"}, "confidence_unlabelled", "only allowed with keyword_mode boost"},
		{"unlabelled with no mode", map[string]string{"keyword_mode": "-"}, "confidence_unlabelled", "only allowed with keyword_mode boost"},
		// precommit
		{"precommit unknown", map[string]string{"precommit": "warn"}, "precommit", "want"},
		{"precommit not a string", map[string]string{"precommit": "false"}, "precommit", "string"},
		// examples
		{"examples missing", map[string]string{"examples": "-"}, "examples", "required"},
		{"examples not a mapping", map[string]string{"examples": "[a]"}, "examples", "mapping"},
		{"examples without match", map[string]string{"examples": `{no_match: ['x']}`}, "examples", "match is required"},
		{"examples without no_match", map[string]string{"examples": `{match: ['x']}`}, "examples", "no_match is required"},
		{"examples empty match", map[string]string{"examples": `{match: [], no_match: ['x']}`}, "examples", "at least 1"},
		{"examples empty no_match", map[string]string{"examples": `{match: ['x'], no_match: []}`}, "examples", "at least 1"},
		{"33 match examples", map[string]string{"examples": "{match: [" + strings.Join(ex33, ",") + "], no_match: ['x']}"}, "examples", "limit is 32"},
		{"example not a string", map[string]string{"examples": `{match: [1], no_match: ['x']}`}, "examples", "not a string"},
		{"examples unknown key", map[string]string{"examples": `{match: ['x'], no_match: ['y'], maybe: ['z']}`}, "examples", "unknown key"},
		// other keys, always
		{"unknown key", map[string]string{"weight": "3"}, "weight", "unknown key"},
		{"typo of a key", map[string]string{"keyword": "x"}, "keyword", "unknown key"},
		// the anchor rule
		{"boost on an unanchored pattern", map[string]string{"patterns": `['\b[0-9]{10}\b']`}, "keyword_mode", "fewer than 2 literal letters"},
		{"no keywords on an unanchored pattern", map[string]string{"patterns": `['\b[0-9]{10}\b']`, "keywords": "-", "keyword_mode": "-", "confidence_unlabelled": "-"}, "keywords", "fewer than 2 literal letters"},
		{"one unanchored pattern among anchored ones", map[string]string{"patterns": `['\bEMP-[0-9]{6}\b', '[0-9]{8}']`}, "keyword_mode", "fewer than 2 literal letters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadCT(t, ctDecl(tc.set))
			if err == nil {
				t.Fatalf("the declaration loaded (%d types), want a load error on field %q", len(cfg.CustomTypes), tc.field)
			}
			cte, ok := AsCustomTypesError(err)
			if !ok {
				t.Fatalf("error is %T, want *CustomTypesError: %v", err, err)
			}
			found := false
			for _, p := range cte.Problems {
				if p.Field == tc.field && strings.Contains(p.Message, tc.text) {
					found = true
					if p.Index != 0 {
						t.Errorf("index = %d, want 0", p.Index)
					}
				}
			}
			if !found {
				t.Errorf("no problem on field %q containing %q in:\n%v", tc.field, tc.text, err)
			}
			// The message names the type (unless the name itself is what was broken) and the field.
			msg := err.Error()
			if tc.field != "name" && !strings.Contains(msg, "ACME_EMPLOYEE_ID") {
				t.Errorf("message does not name the type:\n%s", msg)
			}
			if !strings.Contains(msg, `"`+tc.field+`"`) {
				t.Errorf("message does not name the field %q:\n%s", tc.field, msg)
			}
		})
	}
}

func TestCustomTypes_DuplicateNameAndTooMany(t *testing.T) {
	_, err := loadCT(t, ctDecl(nil)+ctDecl(map[string]string{"description": "second"}))
	cte, ok := AsCustomTypesError(err)
	if !ok {
		t.Fatalf("duplicate names must be a load error, got %v", err)
	}
	if len(cte.Problems) != 1 || cte.Problems[0].Index != 1 || cte.Problems[0].Field != "name" ||
		!strings.Contains(cte.Problems[0].Message, "duplicates custom_types[0]") {
		t.Errorf("problems = %+v", cte.Problems)
	}

	// 64 types load, 65 do not (names differ only by a letter suffix).
	build := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			name := "TYPE_" + string(rune('A'+i/26)) + string(rune('A'+i%26))
			b.WriteString(ctDecl(map[string]string{"name": name}))
		}
		return b.String()
	}
	if cfg, err := loadCT(t, build(64)); err != nil || len(cfg.CustomTypes) != 64 {
		t.Fatalf("64 types must load, got err=%v", err)
	}
	_, err = loadCT(t, build(65))
	if cte, ok := AsCustomTypesError(err); !ok || !strings.Contains(cte.Error(), "limit is 64") {
		t.Fatalf("65 types must be rejected with the limit, got %v", err)
	}
}

func TestCustomTypes_SectionShape(t *testing.T) {
	for name, body := range map[string]string{
		"a mapping":            "  name: ACME_ID\n",
		"a string":             "  just text\n",
		"an entry is a string": "  - just text\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadCT(t, body); err == nil {
				t.Fatal("must be a load error")
			} else if _, ok := AsCustomTypesError(err); !ok {
				t.Fatalf("error is %T: %v", err, err)
			}
		})
	}
}

// Several problems are reported together, in declaration order.
func TestCustomTypes_AllProblemsAreReported(t *testing.T) {
	body := ctDecl(map[string]string{"confidence": "0"}) +
		ctDecl(map[string]string{"name": "ACME_OTHER_ID", "checksum": "mod11", "precommit": "warn"})
	_, err := loadCT(t, body)
	cte, ok := AsCustomTypesError(err)
	if !ok {
		t.Fatal(err)
	}
	var got []string
	for _, p := range cte.Problems {
		got = append(got, p.Type+"/"+p.Field)
	}
	want := []string{"ACME_EMPLOYEE_ID/confidence", "ACME_OTHER_ID/checksum", "ACME_OTHER_ID/precommit"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("problems = %v, want %v", got, want)
	}
}

func TestCustomTypes_DefaultsAndModes(t *testing.T) {
	t.Run("keywords without a mode default to require", func(t *testing.T) {
		cfg, err := loadCT(t, ctDecl(map[string]string{"keyword_mode": "-", "confidence_unlabelled": "-", "precommit": "-"}))
		if err != nil {
			t.Fatal(err)
		}
		ct := cfg.CustomTypes[0]
		if ct.KeywordMode != KeywordModeRequire || ct.Precommit != PrecommitBlock || ct.ConfidenceUnlabelled != 0 {
			t.Errorf("mode=%q precommit=%q unlabelled=%d", ct.KeywordMode, ct.Precommit, ct.ConfidenceUnlabelled)
		}
	})
	t.Run("no keywords on an anchored pattern means no gate", func(t *testing.T) {
		cfg, err := loadCT(t, ctDecl(map[string]string{"keywords": "-", "keyword_mode": "-", "confidence_unlabelled": "-"}))
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.CustomTypes[0].KeywordMode; got != KeywordModeNone {
			t.Errorf("mode = %q, want none", got)
		}
	})
	t.Run("an unanchored pattern with require and a checksum loads", func(t *testing.T) {
		cfg, err := loadCT(t, ctDecl(map[string]string{
			"name": "ACME_CUSTOMER_NUMBER", "patterns": `['\b[0-9]{3}-?[0-9]{3}-?[0-9]{4}\b']`,
			"keywords": "[customer number]", "keyword_mode": "require", "checksum": "luhn",
			"confidence": "90", "confidence_unlabelled": "-", "precommit": "report"}))
		if err != nil {
			t.Fatal(err)
		}
		ct := cfg.CustomTypes[0]
		if ct.Checksum != "luhn" || ct.KeywordMode != "require" || ct.Precommit != "report" {
			t.Errorf("%+v", ct)
		}
	})
	t.Run("every checksum name loads", func(t *testing.T) {
		for _, n := range []string{"luhn", "verhoeff", "iso7064_mod97_10", "iso11649"} {
			if _, err := loadCT(t, ctDecl(map[string]string{"checksum": n})); err != nil {
				t.Errorf("%s: %v", n, err)
			}
		}
	})
	t.Run("a YAML alias is read through", func(t *testing.T) {
		body := "  - &t\n    name: ACME_ONE_ID\n    description: d\n    patterns: ['EMP-[0-9]{6}']\n    confidence: 90\n" +
			"    examples: {match: ['EMP-000001'], no_match: ['x']}\n"
		if _, err := loadCT(t, body); err != nil {
			t.Fatal(err)
		}
	})
}

// The anchor rule: the seven probes of #1120 section 7a, the two shapes the task names, and the
// decisions on repeats and (?i).
func TestCustomPatternAnchorLetters(t *testing.T) {
	cases := []struct {
		pattern string
		want    int
	}{
		// the seven probes of #1120 section 7a
		{`\bEMP-[0-9]{6}\b`, 3},
		{`(?i)emp-[0-9]{6}`, 3},
		{`(?:EMP|STF)-[0-9]{6}`, 3},
		{`\bRF[0-9]{2}[0-9A-Z]{1,21}\b`, 2},
		{`(?:EMP-)?[0-9]{6}`, 0},
		{`[A-Z]{2}[0-9]{6}`, 0},
		{`\b[0-9]{10}\b`, 0},
		// the two shapes the task names
		{`(?:EMP)+[0-9]{6}`, 3},
		{`(EMP)-[0-9]{6}`, 3},
		// operators
		{`EMP*`, 2},
		{`EMP?[0-9]`, 2},
		{`E+M+P+`, 3},
		{`(?:EMP|S)-[0-9]`, 1},
		{`(?:EMP|STAFF)-[0-9]`, 3},
		{`EMP|[0-9]{6}`, 0},
		{`.{4}`, 0},
		{`[Ee][Mm][Pp]-[0-9]`, 3}, // parses to the same folded literal as (?i)emp
		// bounded repeats count n times the operand (decision: the minimum number of copies)
		{`(?:EM){2}[0-9]`, 4},
		{`E{3}[0-9]`, 3},
		{`E{0,3}[0-9]`, 0},
		{`(?:EM){2,}[0-9]`, 4},
		// (?i) does not change how many letters the pattern spells out
		{`(?i)EMP[0-9]`, 3},
		{`(?i)[0-9]{6}`, 0},
		// only letters count: digits, dashes and underscores do not
		{`12-34_56`, 0},
		{`A1B2`, 2},
		{`é[0-9]`, 1},
	}
	for _, tc := range cases {
		got, err := CustomPatternAnchorLetters(tc.pattern)
		if err != nil {
			t.Errorf("%s: %v", tc.pattern, err)
			continue
		}
		if got != tc.want {
			t.Errorf("CustomPatternAnchorLetters(%s) = %d, want %d", tc.pattern, got, tc.want)
		}
	}
	if _, err := CustomPatternAnchorLetters(`EMP(`); err == nil {
		t.Error("a pattern that does not compile must be an error")
	}
	if _, err := CustomPatternAnchorLetters(`(?=x)`); err == nil {
		t.Error("RE2 has no lookahead: must be an error")
	}
}

// The seven probes also decide the anchor-rule outcome at load: with a keyword gate every one
// loads under require, and with boost exactly the ones with fewer than 2 letters are refused.
func TestCustomTypes_AnchorRuleAtLoad(t *testing.T) {
	probes := []struct {
		pattern    string
		unanchored bool
	}{
		{`\bEMP-[0-9]{6}\b`, false}, {`(?i)emp-[0-9]{6}`, false}, {`(?:EMP|STF)-[0-9]{6}`, false},
		{`\bRF[0-9]{2}[0-9A-Z]{1,21}\b`, false}, {`(?:EMP-)?[0-9]{6}`, true},
		{`[A-Z]{2}[0-9]{6}`, true}, {`\b[0-9]{10}\b`, true},
		{`(?:EMP)+[0-9]{6}`, false}, {`(EMP)-[0-9]{6}`, false},
	}
	for _, p := range probes {
		set := func(extra map[string]string) map[string]string {
			m := map[string]string{"patterns": "['" + p.pattern + "']"}
			for k, v := range extra {
				m[k] = v
			}
			return m
		}
		// boost is refused exactly when the pattern is unanchored
		_, err := loadCT(t, ctDecl(set(nil)))
		if (err != nil) != p.unanchored {
			t.Errorf("boost with %s: unanchored=%v but err=%v", p.pattern, p.unanchored, err)
		}
		// require always loads
		if _, err := loadCT(t, ctDecl(set(map[string]string{"keyword_mode": "require", "confidence_unlabelled": "-"}))); err != nil {
			t.Errorf("require with %s: %v", p.pattern, err)
		}
		// no keywords loads exactly when the pattern is anchored
		_, err = loadCT(t, ctDecl(set(map[string]string{"keywords": "-", "keyword_mode": "-", "confidence_unlabelled": "-"})))
		if (err != nil) != p.unanchored {
			t.Errorf("no keywords with %s: unanchored=%v but err=%v", p.pattern, p.unanchored, err)
		}
	}
}

// Typed error reaches the caller through the strict loader and the fail-loud one.
func TestCustomTypes_TypedErrorThroughTheLoaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("custom_types:\n"+ctDecl(map[string]string{"confidence": "0"})), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigStrict(path); err == nil {
		t.Fatal("LoadConfigStrict must fail")
	} else if _, ok := AsCustomTypesError(err); !ok {
		t.Fatalf("strict error is %T: %v", err, err)
	}
	cfg, err := LoadConfigFailLoud(path)
	if err == nil || cfg != nil {
		t.Fatalf("LoadConfigFailLoud must return the error, got cfg=%v err=%v", cfg, err)
	}
	if _, ok := AsCustomTypesError(err); !ok || !strings.Contains(err.Error(), fmt.Sprintf("%q", path)) {
		t.Errorf("fail-loud error must be typed and name the file: %v", err)
	}
	// LoadConfigOrDefault is unchanged: it still swallows into the defaults.
	if got := LoadConfigOrDefault(path); got == nil || len(got.CustomTypes) != 0 {
		t.Errorf("LoadConfigOrDefault must still fall back to defaults, got %+v", got)
	}
}

// Any other broken config keeps the old behaviour of LoadConfigFailLoud: a warning and defaults.
func TestLoadConfigFailLoud_OtherErrorsFallBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("defaults: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFailLoud(path)
	if err != nil || cfg == nil {
		t.Fatalf("a broken YAML file must fall back to the defaults, got cfg=%v err=%v", cfg, err)
	}
	if cfg.SourcePath != "" {
		t.Errorf("fallback config must have no source path, got %q", cfg.SourcePath)
	}
}

// A config without custom_types loads to the same Config value as before, whether the key is
// absent, null or an empty list.
func TestCustomTypes_AbsentNullAndEmptyAreTheSame(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := "defaults:\n  format: json\n  checks: EMAIL,SSN\nvalidators:\n  email:\n    x: 1\n"
	absent, err := LoadConfig(write("a.yaml", base))
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]string{"null": "custom_types:\n", "empty": "custom_types: []\n", "tilde": "custom_types: ~\n"} {
		got, err := LoadConfig(write(name+".yaml", base+extra))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.CustomTypes != nil {
			t.Errorf("%s: CustomTypes = %#v, want nil", name, got.CustomTypes)
		}
		got.SourcePath, absent.SourcePath = "", ""
		if !reflect.DeepEqual(got, absent) {
			t.Errorf("%s: Config differs from the one without the key", name)
		}
	}
	if absent.CustomTypes != nil {
		t.Errorf("no key: CustomTypes = %#v, want nil", absent.CustomTypes)
	}
}

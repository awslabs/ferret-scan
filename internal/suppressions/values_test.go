// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package suppressions

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Value-wide rules (#1117): one rule, `value_type` + `value_text`, suppresses every finding of that type
// whose trimmed text equals that value, in any file at any line.

const (
	valueTestIBAN    = "GB29 ZZZZ 0000 0000 0000 01"
	valueTestControl = "GB02 ZZZZ 0000 0000 0000 02"
)

func valueFinding(typ, text, file string, line int) detector.Match {
	full := "example " + text + " here"
	start := strings.Index(full, text)
	return detector.Match{Type: typ, Text: text, Filename: file, LineNumber: line, Confidence: 80, Validator: "iban",
		Context: detector.LineContext(full, start, start+len(text))}
}

// valueRuleFile is a file holding one value rule for the test IBAN, plus extra YAML lines for the rule.
func valueRuleFile(extra string) string {
	return `version: "1.0"
rules:
    - id: VAL-0001
      value_type: IBAN
      value_text: ` + valueTestIBAN + `
      reason: synthetic sandbox IBAN used in our docs
      enabled: true
      created_at: 2026-12-03T00:00:00Z
` + extra
}

func TestOneValueRuleSuppressesEveryOccurrenceAndNothingElse(t *testing.T) {
	sm, warnings := loadText(t, valueRuleFile(""))
	if warnings != "" {
		t.Fatalf("a whole value rule loaded with warnings:\n%s", warnings)
	}
	covered := []detector.Match{
		valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 5),
		valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 40),
		valueFinding("IBAN", valueTestIBAN, "src/config.txt", 2),
		valueFinding("IBAN", valueTestIBAN+"  ", "vendor/other.txt", 9),
	}
	for _, m := range covered {
		ok, rule := sm.IsSuppressed(m)
		if !ok || rule == nil || rule.ID != "VAL-0001" {
			t.Errorf("%s:%d not suppressed by VAL-0001 (ok=%v rule=%v)", m.Filename, m.LineNumber, ok, rule)
		}
	}
	notCovered := map[string]detector.Match{
		"another value of the same type": valueFinding("IBAN", valueTestControl, "docs/billing.md", 6),
		"the value under another type":   valueFinding("BANK_ACCOUNT", valueTestIBAN, "docs/billing.md", 7),
		"the compact display form":       valueFinding("IBAN", "GB29ZZZZ00000000000001", "docs/billing.md", 8),
		"a different case":               valueFinding("IBAN", strings.ToLower(valueTestIBAN), "docs/billing.md", 9),
	}
	for name, m := range notCovered {
		if ok, _ := sm.IsSuppressed(m); ok {
			t.Errorf("%s was suppressed", name)
		}
	}
}

func TestAValueRuleHonoursEnabledAndExpiry(t *testing.T) {
	m := valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 5)
	past := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)

	sm, _ := loadText(t, valueRuleFile("      expires_at: "+future+"\n"))
	if ok, _ := sm.IsSuppressed(m); !ok {
		t.Error("an unexpired value rule did not suppress")
	}

	sm, _ = loadText(t, valueRuleFile("      expires_at: "+past+"\n"))
	if ok, _ := sm.IsSuppressed(m); ok {
		t.Error("an expired value rule suppressed")
	}
	if n, oldest := sm.ExpiredSkips(); n != 1 || oldest == nil {
		t.Errorf("ExpiredSkips = %d, %v, want 1 and a date: a lapsed value rule must be counted like a lapsed hash rule", n, oldest)
	}
	sm.IsSuppressed(valueFinding("IBAN", valueTestIBAN, "docs/other.md", 3))
	if n, _ := sm.ExpiredSkips(); n != 2 {
		t.Errorf("ExpiredSkips = %d after a second file, want 2", n)
	}

	sm, _ = loadText(t, strings.Replace(valueRuleFile(""), "enabled: true", "enabled: false", 1))
	if ok, _ := sm.IsSuppressed(m); ok {
		t.Error("a disabled value rule suppressed")
	}
}

func TestAHashRuleWinsATieWithAValueRule(t *testing.T) {
	m := valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 5)
	sm, _ := loadText(t, valueRuleFile(""))
	if err := sm.GenerateSuppressionRules([]detector.Match{m}, "reviewed", true); err != nil {
		t.Fatal(err)
	}
	sm = NewSuppressionManagerWithOptions(sm.GetConfigPath(), ManagerOptions{})
	ok, rule := sm.IsSuppressed(m)
	if !ok || rule == nil || rule.Hash == "" || rule.ID == "VAL-0001" {
		t.Errorf("the finding was attributed to %+v, want its hash rule", rule)
	}
	if ok, rule := sm.IsSuppressed(valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 50)); !ok || rule.ID != "VAL-0001" {
		t.Errorf("another occurrence attributed to %+v, want VAL-0001", rule)
	}
}

func TestGeneratingRulesLeavesAValueRuleUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte("# kept comment\n"+valueRuleFile("")), 0o600); err != nil {
		t.Fatal(err)
	}
	sm := NewSuppressionManagerWithOptions(path, ManagerOptions{})
	findings := []detector.Match{
		valueFinding("IBAN", valueTestControl, "docs/billing.md", 6),
		valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 5),
	}
	if err := sm.GenerateSuppressionRules(findings, "reviewed", true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.HasPrefix(text, "# kept comment\n") || !strings.Contains(text, valueRuleFile("")[len("version: \"1.0\"\nrules:\n"):]) {
		t.Errorf("the value rule or the file's comment did not survive a save byte for byte:\n%s", text)
	}
	if strings.Contains(text, "hash: \"\"") || strings.Count(text, "value_text:") != 1 {
		t.Errorf("a save gave the value rule a hash or copied it:\n%s", text)
	}
	reloaded, warnings := loadWithWarnings(t, path)
	if warnings != "" {
		t.Errorf("the saved file loads with warnings:\n%s", warnings)
	}
	if n := len(reloaded.ListSuppressions()); n != 3 {
		t.Errorf("%d rules after generating for two findings beside one value rule, want 3", n)
	}
}

func TestValueRuleShapesAreCheckedAtLoad(t *testing.T) {
	rule := func(body string) string {
		return "version: \"1.0\"\nrules:\n    - id: R-1\n      reason: r\n      enabled: true\n      created_at: 2026-12-03T00:00:00Z\n" + body
	}
	cases := []struct {
		name, file string
		suppresses bool
		warning    string
	}{
		{"whole", rule("      value_type: IBAN\n      value_text: " + strconv.Quote(valueTestIBAN) + "\n"), true, ""},
		{"hash and value", rule("      hash: " + strings.Repeat("a", 64) + "\n      value_type: IBAN\n      value_text: " + strconv.Quote(valueTestIBAN) + "\n"), false, "neither a hash rule nor a whole value rule"},
		{"value_text without value_type", rule("      value_text: " + strconv.Quote(valueTestIBAN) + "\n"), false, "value_text needs value_type"},
		{"value_type without value_text", rule("      value_type: IBAN\n"), false, "value_type needs value_text"},
		{"blank value_text", rule("      value_type: IBAN\n      value_text: \"  \"\n"), false, "value_type needs value_text"},
		{"a prefix is not the value", rule("      value_type: IBAN\n      value_text: \"GB29*\"\n"), false, ""},
		{"unknown key still refuses", rule("      value_type: IBAN\n      value_text: " + strconv.Quote(valueTestIBAN) + "\n      value: GB29\n"), false, "NOT applied because they contain keys"},
	}
	m := valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 5)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sm, warnings := loadText(t, c.file)
			if c.warning == "" && warnings != "" {
				t.Errorf("unexpected warnings:\n%s", warnings)
			}
			if !strings.Contains(warnings, c.warning) {
				t.Errorf("warnings %q do not contain %q", warnings, c.warning)
			}
			if ok, _ := sm.IsSuppressed(m); ok != c.suppresses {
				t.Errorf("suppressed = %v, want %v", ok, c.suppresses)
			}
		})
	}
}

func TestAValueRuleCountsAsMatchedInTheUnmatchedReport(t *testing.T) {
	sm, _ := loadText(t, valueRuleFile(""))
	if r := sm.UnmatchedRules(RunScope{AllChecks: true}); r.Unattributed != 1 {
		t.Errorf("before any finding: Unattributed = %d, want 1 (a value rule names no file)", r.Unattributed)
	}
	sm.IsSuppressed(valueFinding("IBAN", valueTestIBAN, "docs/billing.md", 5))
	if r := sm.UnmatchedRules(RunScope{AllChecks: true}); r.Unattributed != 0 || r.Count() != 0 {
		t.Errorf("after a match: %+v, want the rule counted as matched", r)
	}
}

func TestARestoredValueRuleKeepsItsValueFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte("version: \"1.0\"\nrules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sm := NewSuppressionManagerWithOptions(path, ManagerOptions{})
	rule := SuppressionRule{ID: "VAL-0001", ValueType: "IBAN", ValueText: valueTestIBAN, Reason: "r", Enabled: true,
		CreatedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)}
	n, refused, err := sm.RestoreSuppressions([]RuleRestore{{Rule: rule, Position: -1}})
	if err != nil || n != 1 || len(refused) != 0 {
		t.Fatalf("restored %d, refused %v, err %v", n, refused, err)
	}
	reloaded, warnings := loadWithWarnings(t, path)
	if warnings != "" {
		t.Errorf("warnings:\n%s", warnings)
	}
	if ok, _ := reloaded.IsSuppressed(valueFinding("IBAN", valueTestIBAN, "a.txt", 1)); !ok {
		t.Error("the restored value rule does not suppress")
	}
}

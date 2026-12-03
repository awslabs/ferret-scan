// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A value-wide suppression rule (#1117), through the binary: one rule of the shape
// `value_type` + `value_text` suppresses a value on every line of every file, and nothing else.

const valueRulesFile = `version: "1.0"
rules:
    - id: VAL-0001
      value_type: SSN
      value_text: 219-09-9998
      reason: documented example SSN
      enabled: true
      created_at: 2026-12-03T00:00:00Z
`

// valueRuleFixture is one value on three lines of two files, and a second SSN beside it.
func valueRuleFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"docs/a.md": "Employee SSN: 219-09-9998 on file\n\nAgain SSN: 219-09-9998\n",
		"b.txt":     "Roster\nEmployee SSN: 219-09-9998 here\nOther SSN: 219-09-9997 ok\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type valueRuleReport struct {
	Results []struct {
		Type       string `json:"type"`
		Filename   string `json:"filename"`
		LineNumber int    `json:"line_number"`
	} `json:"results"`
	Stats struct {
		Suppressed int `json:"suppressed"`
	} `json:"stats"`
}

func scanWithRules(t *testing.T, bin, dir, rules string, extra ...string) valueRuleReport {
	t.Helper()
	argv := append([]string{"--file", dir, "--recursive", "--config", os.DevNull, "--confidence", "all", "--limit", "0",
		"--format", "json", "--checks", "SSN"}, extra...)
	if rules != "" {
		argv = append(argv, "--suppression-file", rules)
	}
	out, err := exec.Command(bin, argv...).Output() // #nosec G204 -- bin is built by the test
	if err != nil && len(out) == 0 {
		t.Fatalf("scan failed: %v", err)
	}
	var doc valueRuleReport
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("the report is not JSON (%v): %.200s", err, out)
	}
	return doc
}

func TestOneValueRuleSuppressesAValueOnThreeLinesOfTwoFiles(t *testing.T) {
	bin := buildScanner(t)
	dir := valueRuleFixture(t)
	rules := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(rules, []byte(valueRulesFile), 0o600); err != nil {
		t.Fatal(err)
	}

	// Control first: without the rule all four findings are reported, so the checks below measure it.
	if base := scanWithRules(t, bin, dir, ""); len(base.Results) != 4 || base.Stats.Suppressed != 0 {
		t.Fatalf("without a rule: %d findings, %d suppressed, want 4 and 0", len(base.Results), base.Stats.Suppressed)
	}

	got := scanWithRules(t, bin, dir, rules)
	if got.Stats.Suppressed != 3 {
		t.Errorf("suppressed = %d, want the 3 occurrences of the value", got.Stats.Suppressed)
	}
	if len(got.Results) != 1 || got.Results[0].Filename != "b.txt" || got.Results[0].LineNumber != 3 {
		t.Errorf("reported %+v, want only the other SSN on b.txt line 3", got.Results)
	}

	// The value moves: another line, another file name. The rule still holds.
	if err := os.WriteFile(filepath.Join(dir, "docs", "a.md"), []byte("new first line\nEmployee SSN: 219-09-9998 on file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "b.txt"), filepath.Join(dir, "renamed.txt")); err != nil {
		t.Fatal(err)
	}
	if moved := scanWithRules(t, bin, dir, rules); moved.Stats.Suppressed != 2 || len(moved.Results) != 1 {
		t.Errorf("after the move: suppressed %d, reported %d, want 2 and 1", moved.Stats.Suppressed, len(moved.Results))
	}
}

func TestGeneratingSuppressionsWritesNoValueRule(t *testing.T) {
	bin := buildScanner(t)
	dir := valueRuleFixture(t)
	rules := filepath.Join(t.TempDir(), "gen.yaml")
	// #nosec G204 -- bin is built by the test
	if out, err := exec.Command(bin, "--file", dir, "--recursive", "--config", os.DevNull, "--confidence", "all",
		"--limit", "0", "--checks", "SSN", "--generate-suppressions", "--suppression-file", rules).CombinedOutput(); err != nil && len(out) == 0 {
		t.Fatalf("generating: %v", err)
	}
	raw, err := os.ReadFile(rules) // #nosec G304 -- a path inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Count(text, "\n    - id:") != 4 || strings.Contains(text, "value_text") || strings.Contains(text, "value_type") {
		t.Errorf("--generate-suppressions must keep writing one hash rule per finding and no value rule:\n%s", text)
	}
}

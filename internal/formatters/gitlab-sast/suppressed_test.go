// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package gitlabsast

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
)

func suppressedFixture() ([]detector.Match, []detector.SuppressedMatch) {
	active := detector.Match{Text: "liam@example.com", Type: "EMAIL", Confidence: 100, LineNumber: 3,
		Filename: "notes.txt", Validator: "email", StartColumn: 1, EndColumn: 16,
		Context: detector.ContextInfo{FullLine: "liam@example.com"}}
	sup := detector.Match{Text: "maria@example.com", Type: "EMAIL", Confidence: 100, LineNumber: 2,
		Filename: "notes.txt", Validator: "email", StartColumn: 1, EndColumn: 17,
		Context: detector.ContextInfo{FullLine: "maria@example.com"}}
	exp := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	return []detector.Match{active}, []detector.SuppressedMatch{{
		Match: sup, SuppressedBy: "SUP-00000001", RuleReason: "reviewed\nand accepted", ExpiresAt: &exp,
	}}
}

func formatReport(t *testing.T, matches []detector.Match, sup []detector.SuppressedMatch) GitLabSecurityReport {
	t.Helper()
	out, err := NewFormatter().Format(matches, sup, formatters.FormatterOptions{
		Scan: &formatters.ScanScope{}, Stats: &formatters.ScanStats{Suppressed: len(sup)}, ConfidenceLevel: map[string]bool{"high": true, "medium": true, "low": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var r GitLabSecurityReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Scan.Status != "success" {
		t.Fatalf("report failed schema validation: status %q", r.Scan.Status)
	}
	return r
}

// #1166: under --show-suppressed the suppressed finding is listed at Info with the rule's details.
func TestSuppressedFindingIsListedAtInfo(t *testing.T) {
	matches, sup := suppressedFixture()
	r := formatReport(t, matches, sup)
	if len(r.Vulnerabilities) != 2 {
		t.Fatalf("want 2 vulnerabilities, got %d", len(r.Vulnerabilities))
	}
	if v := r.Vulnerabilities[0]; v.Severity != "Critical" || v.Location.StartLine != 3 {
		t.Errorf("active finding changed: %+v", v)
	}
	v := r.Vulnerabilities[1]
	if v.Severity != "Info" || v.Location.StartLine != 2 {
		t.Fatalf("suppressed finding: severity %q line %d", v.Severity, v.Location.StartLine)
	}
	for _, want := range []string{"Suppressed by rule SUP-00000001", "Reason: reviewed and accepted", "Expires: 2030-01-02"} {
		if !strings.HasPrefix(v.Description, "**Suppressed") || !strings.Contains(v.Description, want) {
			t.Errorf("description lacks %q:\n%s", want, v.Description)
		}
	}
	if strings.Contains(v.Description, "maria@example.com") {
		t.Error("suppressed finding's value leaked into the description")
	}
	found := false
	for _, m := range r.Scan.Messages {
		if strings.Contains(m.Value, "are listed at severity Info") {
			found = true
		}
		if strings.Contains(m.Value, "not listed") {
			t.Errorf("stale 'not listed' message: %s", m.Value)
		}
	}
	if !found {
		t.Error("scan.messages does not say suppressed findings are listed")
	}
}

// The id of a suppressed finding is the id it has when active, so GitLab keeps one record.
func TestSuppressedFindingKeepsItsActiveID(t *testing.T) {
	_, sup := suppressedFixture()
	asActive := formatReport(t, []detector.Match{sup[0].Match}, nil)
	asSuppressed := formatReport(t, nil, sup)
	if len(asSuppressed.Vulnerabilities) != 1 {
		t.Fatalf("a run with only suppressed findings must list them, got %d", len(asSuppressed.Vulnerabilities))
	}
	if a, b := asActive.Vulnerabilities[0].ID, asSuppressed.Vulnerabilities[0].ID; a != b {
		t.Errorf("id changed on suppression: %s vs %s", a, b)
	}
}

// A suppressed and an active finding of one type on one line share a hash; the guard must split them.
func TestSuppressedAndActiveOnOneLineGetDistinctIDs(t *testing.T) {
	matches, sup := suppressedFixture()
	sup[0].Match.LineNumber = matches[0].LineNumber
	r := formatReport(t, matches, sup)
	if len(r.Vulnerabilities) != 2 || r.Vulnerabilities[0].ID == r.Vulnerabilities[1].ID {
		t.Fatalf("ids collide: %+v", r.Vulnerabilities)
	}
}

// Without suppressed matches the report is what it was: no Info entry, "not listed" wording.
func TestNoSuppressedMatchesLeavesReportUnchanged(t *testing.T) {
	matches, _ := suppressedFixture()
	out, err := NewFormatter().Format(matches, nil, formatters.FormatterOptions{ConfidenceLevel: map[string]bool{"high": true}, Scan: &formatters.ScanScope{}, Stats: &formatters.ScanStats{Suppressed: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `"Info"`) || !strings.Contains(out, "are not listed") {
		t.Errorf("default report changed:\n%s", out)
	}
}

func TestExpiredRuleIsFlagged(t *testing.T) {
	_, sup := suppressedFixture()
	sup[0].Expired = true
	r := formatReport(t, nil, sup)
	if !strings.Contains(r.Vulnerabilities[0].Description, "The rule has expired.") {
		t.Error("expired rule not flagged")
	}
}

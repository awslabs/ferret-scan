// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package personname

import (
	"reflect"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Tests for the functions of this package that no earlier test executed
// (#1092, second pass).

// GetCulturalVariations and GetPatternPriority read one pattern out of the
// manager by name. Nothing in the scan path calls either (they are exported
// accessors on PatternManager), so the test pins the values the shipped
// patterns carry and the answer for a name that is not there.
func TestPatternManagerAccessorsByName(t *testing.T) {
	pm := NewPatternManager()

	cultural := map[string][]string{
		"basic_western_name":            {"western", "english", "european"},
		"name_with_title":               {"western", "formal"},
		"last_comma_first":              {"formal", "database", "directory"},
		"name_with_professional_suffix": {"academic", "professional", "formal"},
	}
	for name, want := range cultural {
		if got := pm.GetCulturalVariations(name); !reflect.DeepEqual(got, want) {
			t.Errorf("GetCulturalVariations(%q) = %v, want %v", name, got, want)
		}
	}

	priority := map[string]int{
		"tab_separated_name":            2,
		"basic_western_name":            5,
		"name_with_title":               8,
		"name_with_professional_suffix": 9,
	}
	for name, want := range priority {
		if got := pm.GetPatternPriority(name); got != want {
			t.Errorf("GetPatternPriority(%q) = %d, want %d", name, got, want)
		}
	}

	// Every pattern the manager holds answers its own name with its own values.
	for _, p := range pm.GetPatterns() {
		if got := pm.GetPatternPriority(p.Name); got != p.Priority {
			t.Errorf("GetPatternPriority(%q) = %d, pattern carries %d", p.Name, got, p.Priority)
		}
		if got := pm.GetCulturalVariations(p.Name); !reflect.DeepEqual(got, p.Cultural) {
			t.Errorf("GetCulturalVariations(%q) = %v, pattern carries %v", p.Name, got, p.Cultural)
		}
	}

	// An unknown name is "no information", not an error: an empty non-nil
	// slice and priority 0.
	got := pm.GetCulturalVariations("no_such_pattern")
	if got == nil || len(got) != 0 {
		t.Errorf("GetCulturalVariations(unknown) = %#v, want an empty non-nil slice", got)
	}
	if p := pm.GetPatternPriority("no_such_pattern"); p != 0 {
		t.Errorf("GetPatternPriority(unknown) = %d, want 0", p)
	}
	if empty := (&PatternManager{}); empty.GetPatternPriority("name_with_title") != 0 || len(empty.GetCulturalVariations("name_with_title")) != 0 {
		t.Error("a manager with no patterns must answer with the empty values")
	}
}

// isKnownShortName is applyValidationChecks' rule for a match under 4 bytes: a
// short name found in the first-name or last-name database is penalised
// lightly, an unknown one heavily.
//
// CalculateConfidence cannot reach that branch: every name pattern needs at
// least two tokens, so a pattern match is never under 4 bytes. The test
// therefore calls applyValidationChecks (isKnownShortName's only caller)
// directly.
func TestIsKnownShortName(t *testing.T) {
	v := NewValidator()
	v.ensureNamesLoaded()

	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"known first name", "Roy", true},
		{"known first name, other case", "ROY", true},
		{"known first name, two letters", "Ed", true},
		{"known last name that is no first name", "Wu", true},
		{"accented spelling found by its plain form", "Éd", true},
		{"unknown", "Zzz", false},
		{"unknown, two letters", "Xq", false},
		{"empty", "", false},
		{"four bytes or more is never asked", "Roxy", false},
		{"four bytes by accent", "Zoë", false},
	}
	for _, tc := range cases {
		if got := v.isKnownShortName(tc.in); got != tc.want {
			t.Errorf("%s: isKnownShortName(%q) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}

	t.Run("databases not loaded", func(t *testing.T) {
		if (&Validator{}).isKnownShortName("Roy") {
			t.Error("with no databases nothing is known")
		}
	})

	t.Run("applyValidationChecks penalty", func(t *testing.T) {
		known, unknown := map[string]bool{}, map[string]bool{}
		knownAdj := v.applyValidationChecks("Roy", known)
		unknownAdj := v.applyValidationChecks("Zzz", unknown)
		if known["reasonable_length"] || unknown["reasonable_length"] {
			t.Errorf("a match under 4 bytes fails reasonable_length (known=%v unknown=%v)",
				known["reasonable_length"], unknown["reasonable_length"])
		}
		if diff := knownAdj - unknownAdj; diff != 15 {
			t.Errorf("known short name scored %v, unknown %v; the known one must be 15 higher (-5 against -20), got %v",
				knownAdj, unknownAdj, diff)
		}
	})
}

// analyzeSurroundingContext scores the text before and after a match: an e-mail
// address, a phone number and a street word each add to the score, the street
// words once however many appear. AnalyzeContext reaches it when the caller
// supplies BeforeText or AfterText.
func TestAnalyzeSurroundingContext(t *testing.T) {
	v := NewValidator()
	cases := []struct {
		name string
		text string
		want float64
	}{
		{"nothing", "went to the market", 0},
		{"empty", "", 0},
		{"email", "write to jane@example.com", 8},
		{"phone", "call 555-123-4567", 5},
		{"phone with dots", "call 555.123.4567", 5},
		{"street word", "lives on elm street", 3},
		{"two street words count once", "elm street near the avenue and the road", 3},
		{"email and phone", "jane@example.com 555-123-4567", 13},
		{"all three", "jane@example.com 555-123-4567 12 oak lane", 16},
		{"street word is a substring match", "apt 4", 3},
	}
	for _, tc := range cases {
		if got := v.analyzeSurroundingContext(tc.text, "Jane Roe"); got != tc.want {
			t.Errorf("%s: analyzeSurroundingContext(%q) = %v, want %v", tc.name, tc.text, got, tc.want)
		}
	}
}

func TestAnalyzeContextUsesBeforeAndAfterText(t *testing.T) {
	v := NewValidator()

	// No FullLine, so the whole result is the surrounding-text score.
	if got := v.AnalyzeContext("Jane Roe", detector.ContextInfo{BeforeText: "Mail jane@example.com"}); got != 8 {
		t.Errorf("e-mail before the match = %v, want 8", got)
	}
	if got := v.AnalyzeContext("Jane Roe", detector.ContextInfo{AfterText: "Phone 555-123-4567"}); got != 5 {
		t.Errorf("phone after the match = %v, want 5", got)
	}
	// Both sides are joined and lower-cased before the street words are looked up.
	if got := v.AnalyzeContext("Jane Roe", detector.ContextInfo{BeforeText: "12 OAK", AfterText: "STREET"}); got != 3 {
		t.Errorf("street words in upper case = %v, want 3", got)
	}
	if got := v.AnalyzeContext("Jane Roe", detector.ContextInfo{}); got != 0 {
		t.Errorf("no context at all = %v, want 0", got)
	}

	// The total is capped at 25.
	capped := v.AnalyzeContext("Sarah Connor", detector.ContextInfo{
		FullLine:   "Employee name: Sarah Connor, contact, customer, staff",
		BeforeText: "email a@b.com",
		AfterText:  "call 555-123-4567 at 12 main street",
	})
	if capped != 25 {
		t.Errorf("a context that adds more than 25 = %v, want the cap 25", capped)
	}
}

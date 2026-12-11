// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ssn

import (
	"strings"
	"testing"
)

// #1113 part F: a positive label written as a camelCase, concatenated or snake_case key scores what its
// spaced spelling scores. On main the whole-word match never saw "socialSecurityNumber", so the value
// was held to the no-keyword cap (60 dashed, 50 bare) while "social security number" scored 100.

// ssnConfidence returns the confidence of the single SSN finding on line, or -1 when there is none.
func ssnConfidence(t *testing.T, v *Validator, line string) float64 {
	t.Helper()
	matches, err := v.ValidateContent(line, "labels.txt")
	if err != nil {
		t.Fatalf("ValidateContent(%q): %v", line, err)
	}
	conf := -1.0
	for _, m := range matches {
		if m.Type != "SSN" {
			continue
		}
		if conf >= 0 {
			t.Fatalf("%q: more than one SSN finding: %+v", line, matches)
		}
		conf = m.Confidence
	}
	return conf
}

// camelSpelling writes a keyword of several words as a camelCase key: "tax id" -> "taxId".
func camelSpelling(kw string) string {
	words := strings.Fields(kw)
	for i := 1; i < len(words); i++ {
		words[i] = strings.ToUpper(words[i][:1]) + words[i][1:]
	}
	return strings.Join(words, "")
}

// multiWordPositives returns every keyword of several words in the validator's positive lists, once.
func multiWordPositives(v *Validator) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range v.positiveLists() {
		for _, kw := range list {
			if strings.Contains(kw, " ") && !seen[kw] {
				seen[kw] = true
				out = append(out, kw)
			}
		}
	}
	return out
}

// TestPositiveLabelScoresAsItsSpacedSpelling is driven by the keyword lists, so a keyword added later
// is covered: for every positive keyword of several words, each key spelling scores what the spaced
// keyword scores, as the label of a value and beside a value that already carries "SSN" (where the
// domain lists decide the score, since a lone domain keyword does not lift the no-keyword cap).
func TestPositiveLabelScoresAsItsSpacedSpelling(t *testing.T) {
	v := NewValidator()
	spellings := map[string]func(string) string{
		"camelCase":    camelSpelling,
		"PascalCase":   func(kw string) string { c := camelSpelling(kw); return strings.ToUpper(c[:1]) + c[1:] },
		"concatenated": func(kw string) string { return strings.ReplaceAll(kw, " ", "") },
		"UPPER":        func(kw string) string { return strings.ToUpper(strings.ReplaceAll(kw, " ", "")) },
		"snake_case":   func(kw string) string { return strings.ReplaceAll(kw, " ", "_") },
	}
	shapes := []func(key, value string) string{
		func(key, value string) string { return key + ": " + value },
		func(key, value string) string { return `{"` + key + `": "` + value + `"}` },
		func(key, value string) string { return "SSN " + value + " " + key },
	}
	kws := multiWordPositives(v)
	if len(kws) < 20 {
		t.Fatalf("only %d positive keywords of several words; the lists changed shape", len(kws))
	}
	for _, kw := range kws {
		for name, spell := range spellings {
			key := spell(kw)
			for _, value := range []string{"234567801", "234-56-7801"} {
				for _, shape := range shapes {
					spaced, keyed := shape(kw, value), shape(key, value)
					want := ssnConfidence(t, v, spaced)
					if want < 0 {
						t.Fatalf("%q: no finding for the spaced spelling", spaced)
					}
					if got := ssnConfidence(t, v, keyed); got != want {
						t.Errorf("%s %q: confidence %.0f, want %.0f as %q scores", name, keyed, got, want, spaced)
					}
				}
			}
		}
	}
}

// TestIssueKeysScoreAsTheirSpacedForms pins the values of the issue's §7 keys and acceptance box:
// socialSecurityNumber, employeeId and taxId with a bare value score 100, as their spaced forms do.
func TestIssueKeysScoreAsTheirSpacedForms(t *testing.T) {
	v := NewValidator()
	for _, tc := range []struct {
		line string
		want float64
	}{
		{"Social Security Number: 234-56-7801", 100},
		{"socialSecurityNumber: 234-56-7801", 100},       // main: 60
		{`{"socialSecurityNumber": "234-56-7801"}`, 100}, // main: 60
		{`{"socialSecurityNumber": "234567801"}`, 100},   // main: 50
		{`{"SOCIALSECURITYNUMBER": "234567801"}`, 100},   // main: 50
		{`{"social_security_number": "234567801"}`, 100}, // snake_case: 100 on main too
		{"employeeId 234567801", 100},                    // main: 50
		{"employee_id 234567801", 100},
		{"employee id 234567801", 100},
		{"taxId 234567801", 100}, // main: 50
		{"tax_id 234567801", 100},
		{"tax id 234567801", 100},
		{"TAXID=234567801", 100}, // main: 50
	} {
		if got := ssnConfidence(t, v, tc.line); got != tc.want {
			t.Errorf("%q: confidence %.0f, want %.0f", tc.line, got, tc.want)
		}
	}
}

// TestLabelMustBeTheWholeKey holds the decoys at what main reports. The whole-word rule still applies at
// both ends of a key, so a key that merely contains a keyword's letters, or glues another word to a
// label, is no label. A one-word keyword inside a longer key is not found either: that is what keeps
// testSSN and isTestSSN, the test identifiers of this repository, where main puts them.
func TestLabelMustBeTheWholeKey(t *testing.T) {
	v := NewValidator()
	for _, tc := range []struct {
		line string
		want float64 // -1: no finding
	}{
		{"x234567801", -1},
		{"234-56-7801card", -1},
		{"IMG_234567801.jpg", -1},
		{"classname: 234-56-7801", 60},
		{"className: 234567801", 50},
		{"lesson: 234567801", 50},
		{"assnId: 234567801", 50},
		{"fakeSocialSecurityNumber: 234-56-7801", 60},
		{"socialSecurityNumberTest: 234-56-7801", 60},
		{"mytaxid: 234567801", 50},
		{"taxidentity: 234567801", 50},
		{`testSSN := "234-56-7801"`, 60},
		{`isTestSSN("234-56-7801")`, 60},
	} {
		if got := ssnConfidence(t, v, tc.line); got != tc.want {
			t.Errorf("%q: confidence %.0f, want %.0f (main's)", tc.line, got, tc.want)
		}
	}
}

// TestSuppressorsAreNotWidened: only positive lists are matched as labels. A camelCase key spelling a
// negative keyword lowers nothing, as on main, while its spaced spelling still does.
func TestSuppressorsAreNotWidened(t *testing.T) {
	v := NewValidator()
	for _, tc := range []struct {
		line string
		want float64
	}{
		{"part number: 234-56-7801", 55},
		{"partNumber: 234-56-7801", 60},
		{"orderNumber: 234-56-7801", 60},
		{"zipCode: 234567801", 50},
		{"socialSecurityNumber: 234-56-7801 partNumber", 100},
		{"socialSecurityNumber: 234567801 policyNumber", 100},
	} {
		if got := ssnConfidence(t, v, tc.line); got != tc.want {
			t.Errorf("%q: confidence %.0f, want %.0f", tc.line, got, tc.want)
		}
	}
}

// TestKeywordInBothKindsOfListStaysWholeWord: a keyword that is also in a list that lowers a finding
// keeps the whole-word match everywhere, as a label and as a part of a longer label, so a positive list
// can never widen a suppressor. No keyword is in both today; this pins what happens if one is added.
func TestKeywordInBothKindsOfListStaysWholeWord(t *testing.T) {
	v := NewValidator()
	v.negativeKeywords = append(append([]string(nil), v.negativeKeywords...), "social", "employee id")
	for _, tc := range []struct {
		line, kw string
		want     bool
	}{
		{"socialSecurityNumber: 234-56-7801", "social", false},
		{"socialSecurityNumber: 234-56-7801", "social security", true},
		{"socialSecurityNumber: 234-56-7801", "social security number", true},
		{"social security number: 234-56-7801", "social", true},
		{"employeeId: 234-56-7801", "employee id", false},
		{"employee_id: 234-56-7801", "employee id", true},
	} {
		lc := v.newLineContext(tc.line)
		if got := lc.keywordOnLine[tc.kw]; got != tc.want {
			t.Errorf("%q: keywordOnLine[%q] = %v, want %v", tc.line, tc.kw, got, tc.want)
		}
	}

	// Disjoint today, which is why the rule above changes no score of the shipped validator.
	shipped := NewValidator()
	suppressors := map[string]bool{}
	for _, list := range shipped.wholeWordLists() {
		for _, kw := range list {
			suppressors[kw] = true
		}
	}
	for _, list := range shipped.positiveLists() {
		for _, kw := range list {
			if suppressors[kw] {
				t.Errorf("%q is in a positive list and in a whole-word list", kw)
			}
		}
	}
}

// TestCamelCaseLabelLiftsTheURLVeto: the URL-path veto yields to a label naming the identifier, and a
// key spelling that label now yields it too, as the spaced spelling does.
func TestCamelCaseLabelLiftsTheURLVeto(t *testing.T) {
	v := NewValidator()
	spaced := ssnConfidence(t, v, "social security number: https://hr.invalid/people/291135150")
	keyed := ssnConfidence(t, v, "socialSecurityNumber: https://hr.invalid/people/291135150")
	if spaced < 0 || keyed != spaced {
		t.Errorf("URL path value: key spelling %.0f, spaced spelling %.0f; want equal and reported", keyed, spaced)
	}
	if got := ssnConfidence(t, v, "profile: https://hr.invalid/people/291135150"); got != -1 {
		t.Errorf("unlabelled URL path value: confidence %.0f, want no finding", got)
	}
}

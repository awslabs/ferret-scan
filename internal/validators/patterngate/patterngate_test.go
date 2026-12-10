// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package patterngate

import (
	"regexp"
	"testing"
)

func TestNeeds(t *testing.T) {
	cases := []struct {
		re   string
		want bool
	}{
		{`\d`, true},
		{`\d{3}`, true},
		{`\b0\d{2,4}[-.\s]?\d{3,8}`, true},
		{`(?:^|[\s,;|"'<>])\+\d{1,4}`, true},
		{`\b0[1-9](?: \d\d){4}\b|\b0[1-9](?:\.\d\d){4}\b`, true},
		{`(?:800|833)x`, true},
		{`(?:800|abc)`, false},
		{`\w+`, false},
		{`[0-9a]`, false},
		{`[^\d]\d?`, false},
		{`\d*`, false},
		{`\d?x`, false},
		{`(?:\d)?x`, false},
		{`\d{0,3}x`, false},
		{`.`, false},
		{`\b`, false},
		{`x`, false},
		{`(?i)k1`, true},
		{`(?i)k`, false},
		{`[０-９]`, false},  // full-width digits are not ASCII digits
		{`\p{Nd}`, false}, // other scripts' digits
	}
	for _, tc := range cases {
		if got := Needs(regexp.MustCompile(tc.re), Digits); got != tc.want {
			t.Errorf("Needs(%q) = %v, want %v", tc.re, got, tc.want)
		}
	}
}

// Needs is conservative: a pattern it says needs a digit must never match a digit-free string.
func TestNeedsAgreesWithMatching(t *testing.T) {
	samples := []string{"", "abc", " ", "+", "(", "-.-", "ext x", "ＯＫ ０１２", "٠١٢٣", "\xff\xfe", "call me maybe", "+ -", "00", "O0"}
	for _, expr := range []string{`\d`, `\+\d{1,4}`, `\b0\d{2,4}`, `(?:^|\s)\(\d{3}\)`, `\d{3}[-.\s]?\d{4}`} {
		re := regexp.MustCompile(expr)
		if !Needs(re, Digits) {
			t.Fatalf("%q should need a digit", expr)
		}
		for _, s := range samples {
			if !Digits.In(s) && re.MatchString(s) {
				t.Errorf("%q matched the digit-free %q", expr, s)
			}
		}
	}
}

func TestDeriveSwitchesOffAndNamesThePattern(t *testing.T) {
	good := []*regexp.Regexp{regexp.MustCompile(`\d{3}`), regexp.MustCompile(`\+\d`)}
	if _, ok := Derive(good, Digits); !ok {
		t.Fatal("no gate for digit-only patterns")
	}
	bad := append(append([]*regexp.Regexp{}, good...), regexp.MustCompile(`\bcall\b`))
	if _, ok := Derive(bad, Digits); ok {
		t.Fatal("gate kept although a pattern matches a digit-free line")
	}
	if got := Unmet(bad, Digits); len(got) != 1 || got[0] != 2 {
		t.Fatalf("Unmet = %v, want [2]", got)
	}
	if _, ok := Derive(nil, Digits); ok {
		t.Fatal("gate for no patterns")
	}
}

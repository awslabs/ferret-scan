// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package address

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// mixedCaseAllocsPerLine is what ValidateContent allocates for a mixed-case line with no candidate
// beyond what it allocates for the same line in lowercase: one lowercased copy, which every
// keyword scan of the line reads. Each keyword test used to lowercase the line again (#1114).
const mixedCaseAllocsPerLine = 1

// allocMargin absorbs the integer rounding of testing.AllocsPerRun and the race detector, under
// which sync.Pool drops one Put in four, so the regexps rebuild their matchers at random. It is
// far below one keyword list's worth.
const allocMargin = 1

// TestMixedCaseLineIsLoweredOnce bounds what a capital letter costs on a line with no candidate:
// the allocations of a mixed-case line minus those of the same line in lowercase. Lowercasing per
// keyword made that 61 per line on main 58aebb1a; lowering once makes it mixedCaseAllocsPerLine.
// A difference is used because both texts run the same regexps, so the pool refills the race
// detector causes cancel out.
func TestMixedCaseLineIsLoweredOnce(t *testing.T) {
	const lines = 64
	mixed := strings.Repeat("The quarterly review covered the usual topics in some detail.\n", lines)
	surplus := allocsPerLine(t, mixed, lines) - allocsPerLine(t, strings.ToLower(mixed), lines)
	t.Logf("a mixed-case line costs %.2f allocations more than its lowercase twin", surplus)
	if surplus > mixedCaseAllocsPerLine+allocMargin {
		t.Fatalf("a mixed-case line costs %.2f allocations more than its lowercase twin, want at most %d (+%d): "+
			"a keyword scan lowercases the line again instead of reading the copy ValidateContentCtx made",
			surplus, mixedCaseAllocsPerLine, allocMargin)
	}
}

// allocsPerLine returns ValidateContent's allocations per line of content, after checking that
// content holds no candidate.
func allocsPerLine(t *testing.T, content string, lines int) float64 {
	t.Helper()
	v := NewValidator()
	if m, err := v.ValidateContent(content, "probe.txt"); err != nil || len(m) != 0 {
		t.Fatalf("the probe text must hold no candidate: %d findings, error %v", len(m), err)
	}
	return testing.AllocsPerRun(50, func() { _, _ = v.ValidateContent(content, "probe.txt") }) / float64(lines)
}

// TestKeywordListsAreLowercase pins what reading a line lowercased once relies on:
// kwmatch.Contains lowercased the keyword as well, kwmatch.ContainsLower does not, so a keyword
// with a capital letter would never match.
func TestKeywordListsAreLowercase(t *testing.T) {
	v := NewValidator()
	for _, list := range [][]string{v.positiveKeywords, v.negativeKeywords} {
		for _, kw := range list {
			if kw != strings.ToLower(kw) {
				t.Errorf("keyword %q is not lowercase", kw)
			}
		}
	}
}

// A positive keyword raises a street address's confidence in any case, on its own line (+15) and
// on an adjacent line (+8): both texts are lowercased before the keyword scan.
func TestAddressKeywordsCountInAnyCase(t *testing.T) {
	v := NewValidator()
	street := func(content string) float64 {
		t.Helper()
		ms, err := v.ValidateContent(content, "t.txt")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", content, err)
		}
		for _, m := range ms {
			if m.Type == "US_STREET_ADDRESS" && strings.Contains(m.Text, "742 Evergreen Terrace") {
				return m.Confidence
			}
		}
		t.Fatalf("%q: no US_STREET_ADDRESS for 742 Evergreen Terrace in %v", content, ms)
		return 0
	}
	base := street("742 Evergreen Terrace")
	for _, pair := range [][2]string{
		{"shipping address: 742 Evergreen Terrace", "SHIPPING ADDRESS: 742 Evergreen Terrace"},
		{"billing\n742 Evergreen Terrace", "BILLING\n742 Evergreen Terrace"},
	} {
		lower, upper := street(pair[0]), street(pair[1])
		if lower <= base {
			t.Errorf("%q scores %.0f, not above the %.0f of the bare address: the keyword does not count", pair[0], lower, base)
		}
		if upper != lower {
			t.Errorf("%q scores %.0f, %q scores %.0f: a keyword must count in any case", pair[1], upper, pair[0], lower)
		}
	}
}

// AnalyzeContext, which the bridge's adapter calls, finds its keywords in any case.
func TestAnalyzeContextFindsKeywordsInAnyCase(t *testing.T) {
	v := NewValidator()
	for _, pair := range [][2]string{
		{"shipping address on file", "Shipping Address On File"},
		{"see the sample", "See The SAMPLE"},
	} {
		lower := v.AnalyzeContext("", detector.ContextInfo{FullLine: pair[0]})
		upper := v.AnalyzeContext("", detector.ContextInfo{FullLine: pair[1]})
		if lower == 0 || upper != lower {
			t.Errorf("AnalyzeContext: %q gives %.0f, %q gives %.0f; want the same non-zero impact", pair[0], lower, pair[1], upper)
		}
	}
}

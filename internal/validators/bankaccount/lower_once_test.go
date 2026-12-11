// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package bankaccount

import (
	"strings"
	"testing"
)

// mixedCaseAllocsPerLine is what ValidateContent allocates for a mixed-case line with no candidate
// beyond what it allocates for the same line in lowercase: three lowercased copies. The
// strings.ToLower copy every keyword scan in buildLineContext reads and the context string
// AnalyzeContext lowercases cost one allocation each; lineContext.lower, the offset-preserving
// bytefold.Lower copy, costs two (a []byte, then its string). Each keyword test used to lowercase
// the line again (#1114).
const mixedCaseAllocsPerLine = 4

// allocMargin absorbs the integer rounding of testing.AllocsPerRun and the race detector, under
// which sync.Pool drops one Put in four, so the regexps rebuild their matchers at random. It is
// far below one keyword list's worth.
const allocMargin = 1

// TestMixedCaseLineIsLoweredOnce bounds what a capital letter costs on a line with no candidate:
// the allocations of a mixed-case line minus those of the same line in lowercase. Lowercasing per
// keyword made that 86 per line on main 58aebb1a; lowering once makes it mixedCaseAllocsPerLine.
// A difference is used because both texts run the same regexps, so the pool refills the race
// detector causes cancel out.
func TestMixedCaseLineIsLoweredOnce(t *testing.T) {
	const lines = 64
	mixed := strings.Repeat("The quarterly review covered the usual topics in some detail.\n", lines)
	surplus := allocsPerLine(t, mixed, lines) - allocsPerLine(t, strings.ToLower(mixed), lines)
	t.Logf("a mixed-case line costs %.2f allocations more than its lowercase twin", surplus)
	if surplus > mixedCaseAllocsPerLine+allocMargin {
		t.Fatalf("a mixed-case line costs %.2f allocations more than its lowercase twin, want at most %d (+%d): "+
			"a keyword scan lowercases the line again instead of reading the copy buildLineContext made",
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
	for _, list := range [][]string{v.positiveKeywords, v.negativeKeywords, bicLabels, cloudAccountPhrases} {
		for _, kw := range list {
			if kw != strings.ToLower(kw) {
				t.Errorf("keyword %q is not lowercase", kw)
			}
		}
	}
}

// The version word before a number suppresses it in any case: looksLikeVersion lowercases the
// window it reads. The control line shows the number is reported without the word.
func TestVersionWordInAnyCaseSuppressesTheNumber(t *testing.T) {
	v := NewValidator()
	accounts := func(line string) int {
		t.Helper()
		ms, err := v.ValidateContent(line, "t.txt")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", line, err)
		}
		return len(filterByType(ms, "US_BANK_ACCOUNT"))
	}
	if accounts("Bank Account 123456789012") == 0 {
		t.Fatal("control: the account number is not reported without a version word")
	}
	for _, line := range []string{
		"bank account version 123456789012",
		"Bank Account Version 123456789012",
		"BANK ACCOUNT VERSION 123456789012",
	} {
		if n := accounts(line); n != 0 {
			t.Errorf("%q: %d US_BANK_ACCOUNT finding(s) after a version word, want 0", line, n)
		}
	}
}

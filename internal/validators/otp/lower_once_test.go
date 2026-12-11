// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package otp

import (
	"strings"
	"testing"
)

// mixedCaseAllocsPerLine is what ValidateContent allocates for a mixed-case line with no candidate
// beyond what it allocates for the same line in lowercase: two lowercased copies at one allocation
// each, otpLineContext.lower, which every keyword scan of the line reads, and the context string
// AnalyzeContext lowercases. Each keyword test used to lowercase the line again (#1114).
const mixedCaseAllocsPerLine = 2

// allocMargin absorbs the integer rounding of testing.AllocsPerRun and the race detector, under
// which sync.Pool drops one Put in four, so the regexps rebuild their matchers at random. It is
// far below one keyword list's worth.
const allocMargin = 1

// TestMixedCaseLineIsLoweredOnce bounds what a capital letter costs on a line with no candidate:
// the allocations of a mixed-case line minus those of the same line in lowercase. Lowercasing per
// keyword made that 99 per line on main 58aebb1a; lowering once makes it mixedCaseAllocsPerLine.
// A difference is used because both texts run the same regexps, so the pool refills the race
// detector causes cancel out.
func TestMixedCaseLineIsLoweredOnce(t *testing.T) {
	const lines = 64
	mixed := strings.Repeat("The quarterly review covered the usual topics in some detail.\n", lines)
	surplus := allocsPerLine(t, mixed, lines) - allocsPerLine(t, strings.ToLower(mixed), lines)
	t.Logf("a mixed-case line costs %.2f allocations more than its lowercase twin", surplus)
	if surplus > mixedCaseAllocsPerLine+allocMargin {
		t.Fatalf("a mixed-case line costs %.2f allocations more than its lowercase twin, want at most %d (+%d): "+
			"a keyword scan lowercases the line again instead of reading otpLineContext.lower",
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

// The keyword scans read otpLineContext.lower; the JWT test of a "session" line must still read
// the line as written, because the token's pattern is case-sensitive and a lowered JWT is not one.
// Built from parts so the repository self-scan does not read a token in this file.
func TestSessionLineWithAJWTKeepsItsNegativeContext(t *testing.T) {
	jwt := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJl"}, ".")
	line := "Session " + jwt + " TOTP secret K5CUWY3ZNRXW4Z3T"
	if !NewValidator().buildOTPLineContext(line).hasNeg {
		t.Fatalf("%q: a session token beside an OTP secret is negative context", line)
	}
}

// A column header vouches for its column in any case: TOTP_Secret does what totp_secret does in
// column_header_test.go. tabular.Analyze lowercases the headers that hasPositiveContext reads.
func TestMixedCaseColumnHeaderVouchesForItsColumn(t *testing.T) {
	got := hdrDetect(t, "name,TOTP_Secret,notes\nMarcus Whitfield,K5CUWY3ZNRXW4Z3T,ok\nElena Papadopoulos,MFYGC4TLLBQXA5DP,ok\n")
	for _, s := range []string{"K5CUWY3ZNRXW4Z3T", "MFYGC4TLLBQXA5DP"} {
		if _, ok := got[s]; !ok {
			t.Errorf("%q in a TOTP_Secret column was not reported; got %v", s, got)
		}
	}
}

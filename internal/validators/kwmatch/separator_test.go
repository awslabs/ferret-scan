// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package kwmatch

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/perfguard"
)

// A multi-word keyword must match the separator forms the same label takes in
// real files. Config keys, EDI field names and column headers write the same
// label as "member id", "member_id", "member-id" or with padded alignment; a
// keyword list cannot enumerate every spelling, and when the keyword gates a
// shape suppressor rather than a confidence boost, missing one form drops the
// finding entirely.
func TestContainsLower_SeparatorForms(t *testing.T) {
	const kw = "member id"
	for _, tc := range []struct {
		text string
		want bool
		why  string
	}{
		{"member id: X9876543210", true, "canonical space"},
		{"member_id: X9876543210", true, "snake_case"},
		{"member-id: X9876543210", true, "kebab-case"},
		{"member\tid: X9876543210", true, "tab separated"},
		{"member  id: X9876543210", true, "padded alignment"},
		{"member \t _ id: X9876543210", true, "mixed separator run"},

		// A space in the keyword means AT LEAST ONE separator here, so the run-together
		// "memberid" is a different token. #372 did not overturn this: it added
		// [ContainsLabel], an opt-in form whose spaces may match zero separators, and
		// left this default alone -- the default is what every SUPPRESSOR in the tree
		// uses, and widening a suppressor silences real values rather than finding more.
		// The concatenated form is asserted against ContainsLabel in kwmatch_test.go.
		{"memberid: X9876543210", false, "no separator is not a separator"},

		// '.' and '/' are excluded on purpose: they cross sentence and URL
		// boundaries, where the two words are unrelated.
		{"member.id: X9876543210", false, "dot excluded"},
		{"member/id: X9876543210", false, "slash excluded"},

		// The outer whole-word rule still applies at both ends.
		{"remember id: X9876543210", false, "left boundary"},
		{"member idx: X9876543210", false, "right boundary"},
		{"xmember_id", false, "left boundary with separator form"},
		{"member_idx", false, "right boundary with separator form"},
	} {
		if got := ContainsLower(tc.text, kw); got != tc.want {
			t.Errorf("ContainsLower(%q, %q) = %v, want %v (%s)", tc.text, kw, got, tc.want, tc.why)
		}
	}
}

// Separator flexibility must not leak into single-word keywords, which take the
// original scan path untouched.
func TestContainsLower_SingleWordUnchanged(t *testing.T) {
	for _, tc := range []struct {
		text, kw string
		want     bool
	}{
		{"customer_ssn", "ssn", true},
		{"account_number_test", "test", true},
		{"Christopher", "hr", false},
		{"Einstein", "ein", false},
		{"parking", "park", false},
		{"learn", "arn", false},
		{"w-2 wages", "w-2", true},
	} {
		if got := Contains(tc.text, tc.kw); got != tc.want {
			t.Errorf("Contains(%q, %q) = %v, want %v", tc.text, tc.kw, got, tc.want)
		}
	}
}

// Keywords of three or more words must match with independent separators
// between each pair, since real labels mix them.
func TestContainsLower_MultiWordSeparatorsAreIndependent(t *testing.T) {
	const kw = "social security number"
	for _, text := range []string{
		"social security number: 078-05-1120",
		"social_security_number: 078-05-1120",
		"social-security-number: 078-05-1120",
		"social_security number: 078-05-1120",
		"social security-number: 078-05-1120",
		"social\tsecurity_number: 078-05-1120",
	} {
		if !ContainsLower(text, kw) {
			t.Errorf("ContainsLower(%q, %q) = false, want true", text, kw)
		}
	}
	// Zero separators is NOT one of the independent choices for the default matcher --
	// that is [ContainsLabel], which ssn deliberately does not use, because ssn's suppressor
	// list holds "part number", "policy number", "order number", "employee id" and "tax id",
	// every one a common camelCase key that would newly veto a real SSN on the same line.
	for _, text := range []string{
		"socialsecuritynumber: 078-05-1120",
		"social_securitynumber: 078-05-1120",
	} {
		if ContainsLower(text, kw) {
			t.Errorf("ContainsLower(%q, %q) = true, want false: a space is at least one "+
				"separator in the default matcher", text, kw)
		}
		if !ContainsLabelLower(text, kw) {
			t.Errorf("ContainsLabelLower(%q, %q) = false, want true: the opt-in form is what "+
				"admits the concatenation", text, kw)
		}
	}
	for _, text := range []string{
		"social security numbers_are_fine", // right boundary
		"antisocial security number",       // left boundary
	} {
		if ContainsLower(text, kw) {
			t.Errorf("ContainsLower(%q, %q) = true, want false", text, kw)
		}
	}
}

// An empty keyword must never match, so a stray "" in a keyword list cannot
// score every line. Guarded here because the separator path adds a second
// early return that could bypass the original check.
func TestContainsLower_EmptyKeyword(t *testing.T) {
	if ContainsLower("member id", "") {
		t.Error(`ContainsLower(text, "") = true, want false`)
	}
	if ContainsLower("", "member id") {
		t.Error(`ContainsLower("", kw) = true, want false`)
	}
}

// ContainsFunc's accept callback must receive the span of the whole
// separator-flexible match, not just the anchor word — callers use it to reject
// occurrences that do not touch a window junction, and an anchor-only span
// would let a match be accepted on the wrong side of the boundary.
func TestContainsFunc_SpanCoversWholeMatch(t *testing.T) {
	text := "x member_id y"
	var gotStart, gotEnd int
	var calls int
	ok := ContainsFunc(text, "member id", func(start, end int) bool {
		calls++
		gotStart, gotEnd = start, end
		return true
	})
	if !ok {
		t.Fatal("ContainsFunc = false, want true")
	}
	if calls != 1 {
		t.Errorf("accept called %d times, want 1", calls)
	}
	if got := text[gotStart:gotEnd]; got != "member_id" {
		t.Errorf("accepted span = %q, want %q", got, "member_id")
	}
}

// A rejecting accept must not stop the scan at the first occurrence.
func TestContainsFunc_ContinuesPastRejectedMatch(t *testing.T) {
	text := "member_id first, member-id second"
	var spans []string
	ok := ContainsFunc(text, "member id", func(start, end int) bool {
		spans = append(spans, text[start:end])
		return len(spans) == 2 // reject the first, accept the second
	})
	if !ok {
		t.Fatal("ContainsFunc = false, want true")
	}
	if len(spans) != 2 || spans[0] != "member_id" || spans[1] != "member-id" {
		t.Errorf("accepted spans = %v, want [member_id member-id]", spans)
	}
}

// The separator path anchors on the keyword's first word and rescans from the
// next byte on every failure. On input that repeats the anchor without ever
// completing a match, that is the classic quadratic shape — and the prefilter
// cannot help when every keyword word IS present somewhere. Cost must stay
// linear in input size.
//
// The growth is measured by internal/perfguard (CPU clock, GC off across the
// readings, a ratio of minimums over DefaultPairs pairs), not by a wall-clock
// ratio: the wall-clock form of this test read 9.7x for the CORRECT code on
// macos-latest (main 0b3b1bc1, 2026-12-01) against a bound of 9, with a base
// reading of 257µs that one scheduler blip could double. perfguard's package
// comment carries the measurements behind each of its three choices.
//
// The inputs are 256,000 and 1,024,000 repetitions (2.3 MB and 9.2 MB) so the
// base reading sits well above perfguard.MinMeasurableCPU on a fast runner and
// the CPU clock is the one used: measured linux/amd64, 128k reps 3.1ms, 512k
// 12.6ms, 4.0x per 4x of input at every size from 8k up. Linear reads ~4x,
// quadratic ~16x; bound 9 is the geometric midpoint with a 2.2x margin on each
// side, above the repository's ThinMargin rule of 1.5x.
func TestContainsLower_NoQuadraticBlowup(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	const kw = "member id"
	const small, big = 256_000, 1_024_000 // 4x the input
	const maxRatio = 9.0

	// Anchor repeated with a separator that never leads to "id", plus one "id"
	// far away so allWordsPresent cannot short-circuit the scan.
	build := func(n int) string { return strings.Repeat("member_x ", n) + " id" }
	smallText, bigText := build(small), build(big)
	if ContainsLower(smallText, kw) || ContainsLower(bigText, kw) {
		t.Fatal("fixture: the keyword must never match, or the scan short-circuits and measures nothing")
	}

	g, err := perfguard.Measure(perfguard.DefaultPairs,
		func() { ContainsLower(smallText, kw) },
		func() { ContainsLower(bigText, kw) })
	if err != nil {
		t.Fatalf("measuring growth: %v", err)
	}
	t.Logf("separator scan: %.2fx on the %s clock for 4x the input (min base=%v big=%v, per-pair %s)",
		g.Ratio, g.Clock, g.BaseMin, g.BigMin, perfguard.FormatRatios(g.Samples))
	perfguard.ReportMargin(t, "separator scan linear", g, maxRatio, perfguard.StayBelow)
	if g.Ratio > maxRatio {
		t.Errorf("scaling looks super-linear: 4x input cost %v vs %v (ratio %.1f, bound %.1f; linear is ~4, quadratic ~16)",
			g.BigMin, g.BaseMin, g.Ratio, maxRatio)
	}
}

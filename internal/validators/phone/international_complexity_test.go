// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package phone

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/perfguard"
)

// internationalLine builds one line (no '\n') of at least n bytes packed with distinct "+CC" and
// "00CC" numbers, the forms #889's grammar and E.164 gate read. Every number is distinct (area
// 161 3xx-8xx, any subscriber), so per-line dedup cannot pin the match count and hide a per-match
// cost, and none is in an Ofcom drama block.
func internationalLine(n int) string {
	var b strings.Builder
	b.Grow(n + 32)
	b.WriteString("contacts ")
	for i := 0; b.Len() < n; i++ {
		area := 300 + (i/10000)%600
		if i%2 == 0 {
			fmt.Fprintf(&b, "+44 161 %03d %04d ", area, i%10000)
		} else {
			fmt.Fprintf(&b, "0044 161 %03d %04d ", area, i%10000)
		}
	}
	return b.String()
}

// TestInternationalLineScalesLinearly is #889's complexity row: one single line of international
// numbers at 128 KiB and at 4x that, 512 KiB. It asserts the measurement is not vacuous (findings at
// both sizes, more at the larger), a ceiling on the larger scan, and that 4x the input costs at most
// maxIntlGrowth x the CPU time, which a per-match rescan of the line (quadratic) cannot meet.
//
// The timing runs without -race, in CI's complexity step (COMPLEXITY_GUARDS in
// .github/workflows/go-test.yml), where every guard is measured the same way: perfguard.Measure,
// minimum of DefaultPairs readings on the CPU clock. Under -race the main suite scans one 64 KiB
// line, so the race detector still sees the validator on this input, and returns. It used to scan the
// 256 KiB, 512 KiB and 1 MiB lines three times each there, 103 s of the package's 148 s under -race,
// for a check of the finding count alone: the timing assertions were skipped under -race and the
// test was in no step that ran without it.
//
// Linear on this input, 4x the input measured 4.26x to 4.85x at 32 KiB to 1 MiB (linux/amd64), so
// the bound has the repository's 1.5x margin.
//
// shortcut: this lives in the phone package because internal/goldencorpus/complexity_guard_test.go
// (TestValidatorComplexityIsSubQuadratic) is not this change's to edit; its phone row there could
// take an international generator instead.
func TestInternationalLineScalesLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("timing guard skipped in -short mode")
	}
	v := NewValidator()
	scan := func(line string) int {
		if strings.Contains(line, "\n") {
			t.Fatal("the input must be a single line")
		}
		ms, err := v.ValidateContent(line, "intl.txt")
		if err != nil {
			t.Fatalf("ValidateContent: %v", err)
		}
		return len(ms)
	}
	if raceEnabled {
		if n := scan(internationalLine(64 << 10)); n == 0 {
			t.Fatal("vacuous input: no findings on the 64 KiB international line")
		}
		t.Logf("timing guard runs without -race, in CI's complexity step")
		return
	}

	const maxIntlGrowth = 8.0
	// Generous on purpose: the ratio below is what catches a quadratic path; the ceiling only
	// catches a hang. The 512 KiB scan takes about 0.9 s on linux/amd64.
	const ceiling = 15 * time.Second
	base, big := internationalLine(128<<10), internationalLine(512<<10)
	var nBase, nBig int
	g, err := perfguard.Measure(perfguard.DefaultPairs,
		func() { nBase = scan(base) },
		func() { nBig = scan(big) })
	if err != nil {
		t.Fatalf("measuring: %v", err)
	}
	if nBase == 0 || nBig <= nBase {
		t.Fatalf("vacuous measurement: %d and %d findings, want non-zero and more on the larger line", nBase, nBig)
	}
	t.Logf("%d -> %d bytes, %d -> %d findings: 4x the input costs %s", len(base), len(big), nBase, nBig, g)
	if g.BigWallMin > ceiling {
		t.Errorf("the %d-byte international line took %v, want under %v", len(big), g.BigWallMin, ceiling)
	}
	if _, ok := g.Ticks(); !ok {
		t.Logf("growth ratio NOT asserted: %s", g.ResolutionNote())
		return
	}
	perfguard.ReportMargin(t, "phone international line", g, maxIntlGrowth, perfguard.StayBelow)
	if g.Ratio > maxIntlGrowth {
		t.Errorf("4x the input cost %s, want at most %.0fx: super-linear", g, maxIntlGrowth)
	}
}

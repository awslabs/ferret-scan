// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ssn

import (
	"strings"
	"testing"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/perfguard"
)

// TestSSNValidator_SingleLineDoSRegression guards against the O(n^2) blowup that
// previously made ValidateContent quadratic in the length of a single line.
//
// The worst case is ONE very long line (no newlines) densely packed with valid
// SSN tokens. The original code recomputed per-line-global work (whole-line
// strings.ToLower, keyword scans, tabular/encoded detectors) and re-ran
// strings.Index(line, match) once PER MATCH, so M matches on a length-N line cost
// O(M*N). With M growing linearly in N, that is O(N^2): at ~16KB this line took
// ~14s, and a 1MB line did not finish within 10 minutes.
//
// After hoisting the line-global work out of the per-match loop and caching the
// first-occurrence offset of each token, the line is linear. The guard is a growth
// ratio: 128 KiB of tokens against 4x that, 512 KiB, on the CPU clock
// (perfguard.Measure, minimum of DefaultPairs readings), with a ceiling on the larger
// scan that only catches a hang. It runs without -race, in CI's complexity step
// (COMPLEXITY_GUARDS in .github/workflows/go-test.yml). It used to scan a 1 MiB line
// under -race in the main suite, 23 s on a 32-core linux/amd64 machine, with its
// ceiling loosened to 180 s there, and no step ran it without -race.
//
// Linear on this input: 4x the input measured 4.1x to 4.7x at bases from 32 KiB to 256 KiB
// (linux/amd64), so the bound has the repository's 1.5x margin. A hang is reported by
// go test's own timeout with the stack of the stuck goroutine, so the scan runs on the
// test's goroutine and needs no watchdog of its own.
//
// Under -race the main suite scans 32 KiB once, so the race detector still sees the
// per-line cached state, and returns.
func TestSSNValidator_SingleLineDoSRegression(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping DoS timing regression test in -short mode")
	}

	// "219-09-9999 " — 219 is a valid area number, group 09, serial 9999, so each
	// token is a valid SSN that survives all structural checks (worst case for the
	// per-match analysis path).
	line := func(targetBytes int) string {
		var sb strings.Builder
		sb.Grow(targetBytes + 32)
		for sb.Len() < targetBytes {
			sb.WriteString("219-09-9999 ")
		}
		return sb.String()
	}

	v := NewValidator()
	scan := func(content string) int {
		matches, err := v.ValidateContent(content, "dos_regression.txt")
		if err != nil {
			t.Fatalf("ValidateContent returned error: %v", err)
		}
		return len(matches)
	}

	if raceEnabled {
		if n := scan(line(32 << 10)); n == 0 {
			t.Fatalf("expected matches on the worst-case line, got 0")
		}
		t.Logf("timing guard runs without -race, in CI's complexity step")
		return
	}

	const maxGrowth = 8.0
	// Generous: the 512 KiB scan takes about 2 s on linux/amd64. The ratio is what catches a
	// quadratic path; this catches a hang that still ends.
	//
	// The sizes set what the ratio can see. A quadratic term has to cost half the linear work at
	// the base size before 4x the input reads 8x, so a larger base sees a cheaper one. A byte loop
	// over a prefix of the line for every finding, which takes the 1 MiB line from 3 s to 22 s,
	// read 7.9x at 64 KiB and 256 KiB and passed; at these sizes it reads over 9x.
	const ceiling = 30 * time.Second
	base, big := line(128<<10), line(512<<10)
	var nBase, nBig int
	g, err := perfguard.Measure(perfguard.DefaultPairs,
		func() { nBase = scan(base) },
		func() { nBig = scan(big) })
	if err != nil {
		t.Fatalf("measuring: %v", err)
	}
	if nBase == 0 || nBig <= nBase {
		t.Fatalf("vacuous measurement: %d and %d matches, want non-zero and more on the larger line", nBase, nBig)
	}
	t.Logf("%d -> %d bytes, %d -> %d matches: 4x the input costs %s", len(base), len(big), nBase, nBig, g)
	if g.BigWallMin > ceiling {
		t.Errorf("ValidateContent on a %d-byte single line took %v, want under %v: likely a hang", len(big), g.BigWallMin, ceiling)
	}
	if _, ok := g.Ticks(); !ok {
		t.Logf("growth ratio NOT asserted: %s", g.ResolutionNote())
		return
	}
	perfguard.ReportMargin(t, "ssn single line", g, maxGrowth, perfguard.StayBelow)
	if g.Ratio > maxGrowth {
		t.Errorf("4x the input cost %s, want at most %.0fx: the O(n^2) per-match line rescan may have regressed", g, maxGrowth)
	}
}

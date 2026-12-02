// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package precommit

import (
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// The exit code is this package's entire contract with a pre-commit hook.
//
// The hook reads:
//
//	0 = nothing to stop the commit
//	1 = a blocking finding: STOP
//	2 = the tool could not complete: an infrastructure problem
//
// So returning 2 when a real secret was found does not merely mislabel the run,
// it changes what the hook does with it. Production decides the code with
// Resolve(...).WithToolError(...) (#682 replaced the older GetExitCode mapper);
// this file pins the precedence #270 established, through that path.

func blockAt(level string) *PrecommitConfig {
	return &PrecommitConfig{ExitOnFindings: level}
}

// confidenceOf maps a band name to a Confidence that lands in it, so the table below keeps reading in bands.
func confidenceOf(band string) float64 {
	switch band {
	case "high":
		return 100
	case "medium":
		return 75
	default:
		return 30
	}
}

// exitCodeFor is the production path: the finding policy, then the tool-error escalation.
func exitCodeFor(hasFindings, hasErrors bool, band string, cfg *PrecommitConfig) int {
	var matches []detector.Match
	if hasFindings {
		matches = []detector.Match{{Confidence: confidenceOf(band)}}
	}
	return Resolve(matches, cfg).WithToolError(hasErrors).ExitCode
}

// The regression this file exists for (#270): a blocking finding must outrank a
// processing error. One mislabeled file, a .docx that is really plain text with
// no attacker required, must not downgrade a real secret from "STOP" to "the tool
// broke".
func TestBlockingFindingOutranksProcessingError(t *testing.T) {
	if got := exitCodeFor(true, true, "high", blockAt("medium")); got != 1 {
		t.Errorf("findings=true, errors=true, high = %d, want 1: a hook reads 2 as 'the tool "+
			"broke' and lets the commit through, so one unreadable file would silently disable "+
			"secret blocking for the whole commit", got)
	}
}

// The complement: with nothing blocking to report, an incomplete scan must still
// not look like a clean pass.
func TestProcessingErrorStillReportedWhenNothingBlocks(t *testing.T) {
	if got := exitCodeFor(false, true, "", blockAt("medium")); got != 2 {
		t.Errorf("findings=false, errors=true = %d, want 2: a file that was never read must not pass as clean", got)
	}
	// Findings below the blocking threshold are not blocking, so the error is still reported.
	if got := exitCodeFor(true, true, "low", blockAt("high")); got != 2 {
		t.Errorf("low finding, errors=true, block-at-high = %d, want 2", got)
	}
}

// Every combination, so neither precedence nor the threshold can invert unnoticed.
func TestExitCodePrecedenceTable(t *testing.T) {
	cases := []struct {
		desc        string
		hasFindings bool
		hasErrors   bool
		confidence  string
		blockAt     string
		want        int
	}{
		{"clean scan", false, false, "", "medium", 0},
		{"clean scan, errors", false, true, "", "medium", 2},

		{"high finding, blocks at high", true, false, "high", "high", 1},
		{"high finding, blocks at medium", true, false, "high", "medium", 1},
		{"high finding, blocks at low", true, false, "high", "low", 1},

		{"medium finding, blocks at medium", true, false, "medium", "medium", 1},
		{"medium finding, blocks at high only", true, false, "medium", "high", 0},
		{"low finding, blocks at low", true, false, "low", "low", 1},
		{"low finding, blocks at medium", true, false, "low", "medium", 0},

		{"exit-on-findings none, high finding", true, false, "high", "none", 0},
		{"exit-on-findings none, high finding + errors", true, true, "high", "none", 2},

		// The regression rows.
		{"blocking finding AND errors", true, true, "high", "medium", 1},
		{"blocking medium finding AND errors", true, true, "medium", "medium", 1},
		{"non-blocking finding AND errors", true, true, "low", "high", 2},
	}

	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			if got := exitCodeFor(tc.hasFindings, tc.hasErrors, tc.confidence, blockAt(tc.blockAt)); got != tc.want {
				t.Errorf("findings=%v, errors=%v, conf=%q, blockAt=%q = %d, want %d",
					tc.hasFindings, tc.hasErrors, tc.confidence, tc.blockAt, got, tc.want)
			}
		})
	}
}

// A nil config must not block. The caller passes nil when pre-commit mode is off,
// and blocking a commit on a config that was never loaded would be a false stop.
func TestNilConfigNeverBlocks(t *testing.T) {
	if got := exitCodeFor(true, false, "high", nil); got != 0 {
		t.Errorf("nil config = %d, want 0: with no pre-commit config loaded there is no "+
			"configured threshold to block against", got)
	}
	// An error is still an error without a config.
	if got := exitCodeFor(true, true, "high", nil); got != 2 {
		t.Errorf("errors=true, nil config = %d, want 2", got)
	}
}

// ShouldExitOnFindings decides what "blocking" means, so the exit code inherits its
// behaviour. Pinned here because the exit-code table above assumes it.
func TestShouldExitOnFindingsThresholds(t *testing.T) {
	cases := []struct {
		blockAt    string
		confidence string
		want       bool
	}{
		{"none", "high", false},
		{"none", "medium", false},
		{"none", "low", false},

		{"high", "high", true},
		{"high", "medium", false},
		{"high", "low", false},

		{"medium", "high", true},
		{"medium", "medium", true},
		{"medium", "low", false},

		{"low", "high", true},
		{"low", "medium", true},
		{"low", "low", true},

		// A PrecommitConfig built in code with an unrecognised setting fails SAFE
		// (block only on high). A mistyped FERRET_PRECOMMIT_EXIT_ON never reaches
		// here: generateOptimizedConfig records it as ConfigError and the CLI exits
		// 1 before scanning (#772), since "high only" is fail-OPEN for an operator
		// who asked for MEDIUM.
		{"nonsense", "high", true},
		{"nonsense", "medium", false},
		{"", "high", true},
		{"", "low", false},
	}
	for _, tc := range cases {
		got := blockAt(tc.blockAt).ShouldExitOnFindings(tc.confidence)
		if got != tc.want {
			t.Errorf("ExitOnFindings=%q, confidence=%q: got %v, want %v",
				tc.blockAt, tc.confidence, got, tc.want)
		}
	}
}

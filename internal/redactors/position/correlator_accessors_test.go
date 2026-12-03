// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package position

import (
	"math"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestCorrelatorSettersAndGetters(t *testing.T) {
	c := NewDefaultPositionCorrelator()
	if c.GetConfidenceThreshold() != 0.8 || c.GetContextWindowSize() != 500 || !c.IsFuzzyMatchingEnabled() {
		t.Fatalf("defaults = %v / %d / %v", c.GetConfidenceThreshold(), c.GetContextWindowSize(), c.IsFuzzyMatchingEnabled())
	}

	c.SetConfidenceThreshold(0.5)
	c.SetConfidenceThreshold(1.01) // out of range: ignored
	c.SetConfidenceThreshold(-0.2)
	if c.GetConfidenceThreshold() != 0.5 {
		t.Errorf("threshold = %v, want 0.5", c.GetConfidenceThreshold())
	}
	c.SetContextWindowSize(100)
	c.SetContextWindowSize(0) // non-positive: ignored
	c.SetContextWindowSize(-5)
	if c.GetContextWindowSize() != 100 {
		t.Errorf("window = %d, want 100", c.GetContextWindowSize())
	}
	c.EnableFuzzyMatching(false)
	if c.IsFuzzyMatchingEnabled() {
		t.Error("EnableFuzzyMatching(false) did not stick")
	}
}

func TestValidateCorrelation(t *testing.T) {
	c := NewDefaultPositionCorrelator()
	ok := func() *PositionCorrelation {
		return &PositionCorrelation{
			ExtractedPosition: redactors.TextPosition{Line: 1, StartChar: 2, EndChar: 5},
			ConfidenceScore:   0.9,
		}
	}
	if err := c.ValidateCorrelation(ok()); err != nil {
		t.Fatalf("a well-formed correlation was refused: %v", err)
	}
	for name, tc := range map[string]struct {
		mutate func(*PositionCorrelation)
		want   string
	}{
		"score above 1": {func(p *PositionCorrelation) { p.ConfidenceScore = 1.5 }, "confidence score"},
		"score below 0": {func(p *PositionCorrelation) { p.ConfidenceScore = -0.1 }, "confidence score"},
		"line 0":        {func(p *PositionCorrelation) { p.ExtractedPosition.Line = 0 }, "line must be >= 1"},
		"negative start": {func(p *PositionCorrelation) {
			p.ExtractedPosition.StartChar = -1
			p.ExtractedPosition.EndChar = 3
		}, "start char must be >= 0"},
		"end before start": {func(p *PositionCorrelation) { p.ExtractedPosition.EndChar = 1 }, "end char must be >= start char"},
	} {
		p := ok()
		tc.mutate(p)
		if err := c.ValidateCorrelation(p); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", name, err, tc.want)
		}
	}
	if err := c.ValidateCorrelation(nil); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Errorf("nil: err = %v", err)
	}
}

func TestCorrelatePositionsKeepsOrderAndRecordsFailuresInPlace(t *testing.T) {
	c := NewDefaultPositionCorrelator()
	text := "alpha line\nbeta secret-value here\ngamma"
	good := redactors.TextPosition{Line: 2, StartChar: 5, EndChar: 17}
	bad := redactors.TextPosition{Line: 9, StartChar: 0, EndChar: 5} // no such line

	if _, err := c.CorrelatePositions(nil, text, []byte(text), "text"); err == nil {
		t.Error("an empty position list must be an error")
	}

	got, err := c.CorrelatePositions([]redactors.TextPosition{good, bad}, text, []byte(text), "text")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d correlations, want 2", len(got))
	}
	if got[0].MatchedText != "secret-value" || got[0].ConfidenceScore < 0.8 || got[0].OriginalPosition == nil {
		t.Errorf("good position = %+v", got[0])
	}
	if got[0].OriginalPosition.CharOffset != strings.Index(text, "secret-value") {
		t.Errorf("CharOffset = %d, want %d", got[0].OriginalPosition.CharOffset, strings.Index(text, "secret-value"))
	}
	f := got[1]
	if f.ConfidenceScore != 0 || f.OriginalPosition != nil || f.ExtractedPosition != bad || f.DocumentType != "text" ||
		f.Method != CorrelationHeuristic || f.Metadata["position"] != 1 {
		t.Errorf("failed position = %+v", f)
	}
	if msg, _ := f.Metadata["error"].(string); !strings.Contains(msg, "out of range") {
		t.Errorf("failure reason = %q", msg)
	}
}

func TestEstimatePositionByLine(t *testing.T) {
	c := NewDefaultPositionCorrelator()
	const text = "abc\ndefgh\nij"
	for _, tc := range []struct {
		name string
		pos  redactors.TextPosition
		want int
	}{
		{"line below 1", redactors.TextPosition{Line: 0, StartChar: 3}, 0},
		{"line past the end", redactors.TextPosition{Line: 7}, len(text)},
		{"first line offset", redactors.TextPosition{Line: 1, StartChar: 2}, 2},
		{"second line start", redactors.TextPosition{Line: 2}, 4},
		{"second line offset", redactors.TextPosition{Line: 2, StartChar: 3}, 7},
		{"offset clamped to the line", redactors.TextPosition{Line: 2, StartChar: 99}, 9},
		{"last line", redactors.TextPosition{Line: 3, StartChar: 1}, 11},
	} {
		if got := c.estimatePositionByLine(tc.pos, text); got != tc.want {
			t.Errorf("%s: estimatePositionByLine = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestHeuristicMatch(t *testing.T) {
	c := NewDefaultPositionCorrelator()
	text := "one\ntwo target-text here\nthree"
	pos := redactors.TextPosition{Line: 2, StartChar: 4}

	found := c.tryHeuristicMatch(pos, "target-text", text, "text")
	idx := strings.Index(text, "target-text")
	if found.MatchedText != "target-text" || found.Method != CorrelationHeuristic || found.OriginalPosition.CharOffset != idx {
		t.Fatalf("found = %+v", found)
	}
	if found.Metadata["actual_index"] != idx || found.Metadata["estimated_index"] != 8 || found.Metadata["distance"] != idx-8 {
		t.Errorf("metadata = %v", found.Metadata)
	}
	if want := 0.6 * (1 - float64(idx-8)/250); !near(found.ConfidenceScore, want) {
		t.Errorf("confidence = %v, want %v", found.ConfidenceScore, want)
	}

	missing := c.tryHeuristicMatch(pos, "not-in-the-document", text, "text")
	if missing.ConfidenceScore != 0.1 || missing.MatchedText != "" || missing.Method != CorrelationHeuristic ||
		missing.OriginalPosition == nil || missing.Metadata["estimated_index"] != 8 {
		t.Errorf("missing = %+v", missing)
	}
}

func TestCalculateHeuristicMatchConfidenceAndAbs(t *testing.T) {
	c := NewDefaultPositionCorrelator() // window 500: the heuristic half-window is 250
	for _, tc := range []struct {
		est, actual int
		want        float64
	}{
		{100, 100, 0.6},  // on the estimate
		{100, 225, 0.3},  // half way to the edge
		{100, -25, 0.3},  // distance is absolute
		{100, 350, 0.0},  // exactly at the edge: no distance credit left
		{100, 351, 0.1},  // past the edge: the floor
		{1000, 100, 0.1}, // far
	} {
		if got := c.calculateHeuristicMatchConfidence(tc.est, tc.actual, "x"); !near(got, tc.want) {
			t.Errorf("confidence(est=%d, actual=%d) = %v, want %v", tc.est, tc.actual, got, tc.want)
		}
	}
	if abs(-4) != 4 || abs(4) != 4 || abs(0) != 0 {
		t.Error("abs is wrong")
	}
}

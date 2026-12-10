// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package intellectualproperty

import (
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// AnalyzeContext is required by detector.Validator. The scan path scores whole
// lines through analyzeLineKeywordImpact (which reproduces this function, see
// its comment), so nothing in production calls AnalyzeContext on this type
// (#1092, second pass). The expected values are the weights of the rules in the
// function: +7 for a positive keyword in the line, +3 when it is only in the
// text around, -15 and -7 for a negative one, the sum bounded to [-50, 25].
func TestAnalyzeContextWeightsAndBounds(t *testing.T) {
	v := NewValidator()

	cases := []struct {
		name string
		ctx  detector.ContextInfo
		want float64
	}{
		{"no context", detector.ContextInfo{}, 0},
		{"no keyword", detector.ContextInfo{FullLine: "meeting at noon"}, 0},
		{"positive keyword in the line", detector.ContextInfo{FullLine: "the invention"}, 7},
		{"positive keyword only before", detector.ContextInfo{BeforeText: "the invention", FullLine: "xyz"}, 3},
		{"positive keyword only after", detector.ContextInfo{FullLine: "xyz", AfterText: "the invention"}, 3},
		// The line holds the keyword in capitals; the comparison for "same line" is against the
		// lower-cased keyword, so it counts as surrounding text.
		{"capitalised keyword in the line counts as around", detector.ContextInfo{FullLine: "Invention"}, 3},
		{"negative keyword in the line", detector.ContextInfo{FullLine: "this is a dummy"}, -15},
		{"negative keyword only around", detector.ContextInfo{BeforeText: "dummy", FullLine: "xyz"}, -7},
		{"positive and negative add", detector.ContextInfo{FullLine: "patent example"}, -8},
		{"upper bound", detector.ContextInfo{FullLine: "patent trademark copyright inventor"}, 25},
		{"lower bound", detector.ContextInfo{FullLine: "dummy fake mock sample demo test"}, -50},
	}
	for _, tc := range cases {
		if got := v.AnalyzeContext("match", tc.ctx); got != tc.want {
			t.Errorf("%s: AnalyzeContext = %v, want %v", tc.name, got, tc.want)
		}
	}
}

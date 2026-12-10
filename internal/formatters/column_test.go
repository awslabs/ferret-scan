// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package formatters_test

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
)

// Two findings for the same value on one line (#321) must differ in every format
// that carries a position, not only SARIF (#1126). The columns are the ones
// detector.AssignLineColumns recorded (#331).
func TestSameLineFindingsDifferByColumnInEveryFormat(t *testing.T) {
	mk := func(start, end int) detector.Match {
		return detector.Match{
			Text: "jane.doe@example.com", Type: "EMAIL", Confidence: 76, LineNumber: 1,
			Filename: "hdr.txt", Validator: "email", StartColumn: start, EndColumn: end,
			Context: detector.ContextInfo{FullLine: "From: jane.doe@example.com To: jane.doe@example.com"},
		}
	}
	matches := []detector.Match{mk(7, 27), mk(62, 82)}

	for _, tc := range []struct {
		format string
		want   []string
	}{
		{"json", []string{`"start_column": 7`, `"start_column": 62`, `"end_column": 27`, `"end_column": 82`}},
		{"yaml", []string{"start_column: 7\n", "start_column: 62\n", "end_column: 27\n", "end_column: 82\n"}},
		{"csv", []string{",7,27", ",62,82"}},
		{"text", []string{" 1:7 ", " 1:62 "}},
		{"junit", []string{"Line 1, column 7:", "Line 1, column 62:"}},
	} {
		t.Run(tc.format, func(t *testing.T) {
			f, ok := formatters.Get(tc.format)
			if !ok {
				t.Fatalf("%s formatter is not registered", tc.format)
			}
			out, err := f.Format(matches, nil, formatters.FormatterOptions{
				ConfidenceLevel: map[string]bool{"high": true, "medium": true, "low": true},
				ShowMatch:       true, NoColor: true,
			})
			if err != nil {
				t.Fatalf("Format: %v", err)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("%s output lacks %q:\n%s", tc.format, w, out)
				}
			}
		})
	}
}

// A finding with no literal span has no column; no format may invent one.
func TestNoColumnWhenNoneRecorded(t *testing.T) {
	m := detector.Match{Text: "x", Type: "EMAIL", Confidence: 76, LineNumber: 3, Filename: "a.txt"}
	for _, format := range []string{"json", "yaml", "csv", "text", "junit"} {
		t.Run(format, func(t *testing.T) {
			f, _ := formatters.Get(format)
			out, err := f.Format([]detector.Match{m}, nil, formatters.FormatterOptions{
				ConfidenceLevel: map[string]bool{"high": true, "medium": true, "low": true}, NoColor: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "start_column") || strings.Contains(out, "column 0") || strings.Contains(out, ":0") {
				t.Errorf("%s invented a column:\n%s", format, out)
			}
		})
	}
}

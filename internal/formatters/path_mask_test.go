// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package formatters

import "testing"

func TestMaskSensitivePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"449-87-4100_export.txt", "[HIDDEN]_export.txt"},
		{"449-87-4100_dir/inner.txt", "[HIDDEN]_dir/inner.txt"},
		{"jordan@example.com.txt", "[HIDDEN]"},
		{"exports/jordan@example.com/report.csv", "exports/[HIDDEN]/report.csv"},
		{"4111-1111-1111-1111.csv", "[HIDDEN].csv"},
		{"AKIAIOSFODNN7EXAMPLE.txt", "[HIDDEN].txt"},
		{"call-415-555-0132.txt", "call-[HIDDEN].txt"},
		// Not sensitive: invalid SSN ranges, Luhn-failing card, ordinary names.
		{"000-12-3456_export.txt", "000-12-3456_export.txt"},
		{"666-12-3456_export.txt", "666-12-3456_export.txt"},
		{"4111-1111-1111-1112.csv", "4111-1111-1111-1112.csv"},
		{"quarterly-report-2026.txt", "quarterly-report-2026.txt"},
		{"src/main.go", "src/main.go"},
		{"", ""},
	}
	for _, c := range cases {
		if got := MaskSensitivePath(c.in); got != c.want {
			t.Errorf("MaskSensitivePath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestReportPathMasksUnlessShowMatch(t *testing.T) {
	opts := FormatterOptions{SourceRoot: "/scan"}
	if got := opts.ReportPath("/scan/449-87-4100_export.txt"); got != "[HIDDEN]_export.txt" {
		t.Errorf("ReportPath masked = %q", got)
	}
	opts.ShowMatch = true
	if got := opts.ReportPath("/scan/449-87-4100_export.txt"); got != "449-87-4100_export.txt" {
		t.Errorf("ReportPath show-match = %q", got)
	}
}

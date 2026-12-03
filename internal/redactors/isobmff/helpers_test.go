// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package isobmff

import "testing"

func TestSpanLen(t *testing.T) {
	if got := (Span{Start: 10, End: 25}).Len(); got != 15 {
		t.Errorf("Len = %d, want 15", got)
	}
	if got := (Span{Start: 7, End: 7}).Len(); got != 0 {
		t.Errorf("empty span Len = %d, want 0", got)
	}
}

func TestFindISO6709(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"decimal degrees with height", "xx+36.3506-082.6985+447.403/yy", "+36.3506-082.6985+447.403/"},
		{"degrees and minutes", "+4012.22-07500.25/", "+4012.22-07500.25/"},
		{"degrees minutes seconds", "loc +401222-0750025/ end", "+401222-0750025/"},
		{"with a CRS", "+27.5916+086.5640+8850CRSWGS_84/", "+27.5916+086.5640+8850CRSWGS_84/"},
		{"first of two", "+10.5+020.25/ +11.5+021.25/", "+10.5+020.25/"},
		{"no terminating slash", "+36.3506-082.6985", ""},
		{"prose", "no coordinates here", ""},
		{"empty", "", ""},
	} {
		got := FindISO6709([]byte(tc.in))
		if string(got) != tc.want || (tc.want == "") != (got == nil) {
			t.Errorf("%s: FindISO6709(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

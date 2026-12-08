// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package dob

import "testing"

// #1093: a date-shaped prefix of a dotted quad, or a date-shaped run inside an ARN, is not a birth date. The candidate is dropped, never demoted,
// and the answer is shape-based, so it holds with the ipaddress and cloudresources checks disabled
// (this validator runs alone here). The controls are the same shapes standing alone, and a bare value
// that shares a line with the container: those must keep being reported.
func TestEmbeddedShapeIsNotReported(t *testing.T) {
	v := NewValidator()
	decoys := []string{
		"gateway 12.19.85.4 is up",
		"born 12.19.85.4 or so",
		"DOB: 10.20.30.1994",
		"date of birth arn:aws:s3:::bucket/12.19.85 key",
	}
	for _, line := range decoys {
		got, err := v.ValidateContent(line, "<stdin>")
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range got {
			t.Errorf("%q: reported %s %q, want nothing", line, m.Type, m.Text)
		}
	}
	controls := []struct {
		line string
		want int
	}{
		{"Date of birth: 12.19.85", 1},
		{"12.19.85", 1},
		{"Date of birth: 12/19/1985 role arn:aws:iam::123456789012:role/x", 1},
	}
	for _, c := range controls {
		got, err := v.ValidateContent(c.line, "<stdin>")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.want {
			t.Errorf("%q: %d findings, want %d: %+v", c.line, len(got), c.want, got)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package otp

import "testing"

// #1093: a hyphenated field inside an ARN is not a recovery code. The candidate is dropped, never demoted,
// and the answer is shape-based, so it holds with the ipaddress and cloudresources checks disabled
// (this validator runs alone here). The controls are the same shapes standing alone, and a bare value
// that shares a line with the container: those must keep being reported.
func TestEmbeddedShapeIsNotReported(t *testing.T) {
	v := NewValidator()
	decoys := []string{
		"recovery codes backup arn:aws:s3:::bucket/abcd-efgh arn:aws:s3:::bucket/ijkl-mnop",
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
		{"recovery codes: abcd-efgh ijkl-mnop", 2},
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

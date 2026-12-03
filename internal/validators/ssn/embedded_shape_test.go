// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ssn

import "testing"

// #1093: a nine-digit resource id inside an ARN is not an SSN. The candidate is dropped, never demoted,
// and the answer is shape-based, so it holds with the ipaddress and cloudresources checks disabled
// (this validator runs alone here). The controls are the same shapes standing alone, and a bare value
// that shares a line with the container: those must keep being reported.
func TestEmbeddedShapeIsNotReported(t *testing.T) {
	v := NewValidator()
	decoys := []string{
		"SSN arn:aws:iam::123456789012:user/130075728",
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
		{"SSN: 130-07-5728", 1},
		{"SSN: 214-89-6712 arn:aws:iam::123456789012:user/130075728", 1},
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

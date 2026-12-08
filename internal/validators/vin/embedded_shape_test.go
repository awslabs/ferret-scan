// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package vin

import "testing"

// #1093: a 17-character resource id inside an ARN is not a vehicle number. The candidate is dropped, never demoted,
// and the answer is shape-based, so it holds with the ipaddress and cloudresources checks disabled
// (this validator runs alone here). The controls are the same shapes standing alone, and a bare value
// that shares a line with the container: those must keep being reported.
func TestEmbeddedShapeIsNotReported(t *testing.T) {
	v := NewValidator()
	decoys := []string{
		"vehicle VIN arn:aws:ec2:us-east-1:123456789012:instance/1HGCM82633A004352",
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
		{"VIN: 1HGCM82633A004352", 1},
		{"VIN: 1HGCM82633A004352 arn:aws:ec2:us-east-1:123456789012:instance/1HGCM82633A004352", 1},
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

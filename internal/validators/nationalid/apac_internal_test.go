// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import "testing"

// TestVerhoeffKnownVectors pins the Verhoeff tables to the two examples every description of the
// algorithm gives: 236 takes check digit 3 and 12345 takes 1. A single changed digit never survives.
func TestVerhoeffKnownVectors(t *testing.T) {
	for _, v := range []string{"2363", "123451"} {
		if !verhoeffValid(v) {
			t.Errorf("%s should pass Verhoeff", v)
		}
		for i := 0; i < len(v); i++ {
			for d := byte('0'); d <= '9'; d++ {
				if d == v[i] {
					continue
				}
				b := []byte(v)
				b[i] = d
				if verhoeffValid(string(b)) {
					t.Errorf("%s with digit %d changed to %c still passes", v, i, d)
				}
			}
		}
	}
}

// TestTrimFillerReadsFullwidthPunctuation: a CJK label is followed by a fullwidth colon or an
// ideographic space, which are filler as the ASCII colon is.
func TestTrimFillerReadsFullwidthPunctuation(t *testing.T) {
	for _, p := range []string{"身份证号：", "身份证号 ：", "身份证号　", "身份证号、"} {
		if got := p[:trimFiller(p, len(p))]; got != "身份证号" {
			t.Errorf("trimFiller(%q) kept %q", p, got)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package phone

import (
	"maps"
	"testing"
)

// TestCalculateConfidenceIsTheScoreTheValidatorUses pins the exported (*Validator).CalculateConfidence
// (#1092: no test ran it). It is the phone validator's implementation of the detector's
// CalculateConfidence method, and scanning scores through the unexported calculateConfidence, so the
// two must return the same score and the same checks.
func TestCalculateConfidenceIsTheScoreTheValidatorUses(t *testing.T) {
	v := NewValidator()
	for _, match := range []string{"212-201-0173", "(297) 201-0001 x12", "+44 20 7946 0958", "222-222-2222", "123-45-6789", "not a phone"} {
		conf, checks := v.CalculateConfidence(match)
		want, _, wantChecks, _ := v.calculateConfidence(match)
		if conf != want || !maps.Equal(checks, wantChecks) {
			t.Errorf("CalculateConfidence(%q) = %v, %v; calculateConfidence gives %v, %v", match, conf, checks, want, wantChecks)
		}
	}

	plausible, _ := v.CalculateConfidence("212-201-0173")
	repeating, checks := v.CalculateConfidence("222-222-2222")
	if checks["not_repeating"] || repeating >= plausible {
		t.Errorf("222-222-2222: not_repeating %v, confidence %v; want false and below 212-201-0173's %v", checks["not_repeating"], repeating, plausible)
	}
	if _, checks := v.CalculateConfidence("123-45-6789"); checks["not_ssn_pattern"] {
		t.Error("123-45-6789: not_ssn_pattern is true; an SSN-shaped match must fail that check")
	}
}

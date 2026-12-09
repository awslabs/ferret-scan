// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

func TestOfficeRedactorNamesTypesAndStrategies(t *testing.T) {
	r := NewOfficeRedactor(nil, nil)
	if r.GetName() != "office_redactor" || r.GetComponentName() != "office_redactor" {
		t.Errorf("names = %q / %q", r.GetName(), r.GetComponentName())
	}
	types := map[string]bool{}
	for _, ty := range r.GetSupportedTypes() {
		types[ty] = true
	}
	for _, ext := range []string{"docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "ott", "ots", "otp"} {
		if !types[ext] || !types["."+ext] {
			t.Errorf("%s must be claimed with and without the dot", ext)
		}
	}
	if len(r.GetSupportedStrategies()) != 3 {
		t.Errorf("strategies = %v, want all three", r.GetSupportedStrategies())
	}
}

func TestOfficeRedactorSettersAndStats(t *testing.T) {
	r := NewOfficeRedactor(nil, nil)
	r.SetPositionCorrelationEnabled(false)
	r.SetFallbackToSimple(false)
	r.SetConfidenceThreshold(0.3)
	r.SetConfidenceThreshold(1.7) // out of range: ignored
	r.SetConfidenceThreshold(-1)
	s := r.GetPositionCorrelationStats()
	if s["correlation_enabled"] != false || s["fallback_enabled"] != false || s["confidence_threshold"] != 0.3 {
		t.Errorf("stats = %v", s)
	}
	if ct, _ := s["correlator_type"].(string); !strings.Contains(ct, "Correlator") {
		t.Errorf("correlator_type = %v", s["correlator_type"])
	}
	r.SetPositionCorrelationEnabled(true)
	r.SetFallbackToSimple(true)
	if s := r.GetPositionCorrelationStats(); s["correlation_enabled"] != true || s["fallback_enabled"] != true {
		t.Errorf("stats after re-enabling = %v", s)
	}
}

func TestOfficeGenerateReplacementDelegatesToTheSharedGenerator(t *testing.T) {
	const email = "jane.doe@example.com"
	r := NewOfficeRedactor(nil, nil)

	simple, err := r.generateReplacement(email, "EMAIL", redactors.RedactionSimple)
	if err != nil || simple != "[EMAIL-REDACTED]" {
		t.Errorf("simple = %q, %v", simple, err)
	}
	fp, err := r.generateReplacement(email, "EMAIL", redactors.RedactionFormatPreserving)
	if err != nil || fp == email || !strings.HasSuffix(fp, "@example.com") || len(fp) != len(email) {
		t.Errorf("format_preserving = %q, %v", fp, err)
	}

	// Synthetic draws from the redactor's scope: none is an error, one gives a stable replacement.
	if _, err := r.generateReplacement(email, "EMAIL", redactors.RedactionSynthetic); err == nil {
		t.Error("synthetic without a scope must be refused")
	}
	r.SetSyntheticScope(redactors.NewSyntheticScope())
	a, err := r.generateReplacement(email, "EMAIL", redactors.RedactionSynthetic)
	if err != nil || a == "" || a == email {
		t.Fatalf("synthetic = %q, %v", a, err)
	}
	if b, _ := r.generateReplacement(email, "EMAIL", redactors.RedactionSynthetic); b != a {
		t.Errorf("one value must get one replacement within a scope: %q then %q", a, b)
	}
}

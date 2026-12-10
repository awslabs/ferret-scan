// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import (
	"io"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

// Tests for the methods of Validator that no earlier test executed (#1092,
// second pass). CalculateConfidence and AnalyzeContext are required by
// detector.Validator; the scan path scores inside ValidateContentCtx, so
// nothing in production calls them on this type.

var _ detector.Validator = (*Validator)(nil)

// Values are built from a base and the check-digit functions, as the rest of
// this package's tests do, so no line here holds a ready-made valid number.
func TestCalculateConfidenceScoresABareValue(t *testing.T) {
	v := NewValidator()

	valid := cpf("123456780")
	conf, checks := v.CalculateConfidence(valid)
	if conf != confidenceAcronym || len(checks) != 1 || !checks["check_digit"] {
		t.Errorf("CalculateConfidence(valid CPF) = (%v, %v), want (%d, map[check_digit:true])", conf, checks, confidenceAcronym)
	}

	// The same value in its dotted spelling is the same identifier.
	if conf, _ := v.CalculateConfidence(dotCPF(valid)); conf != confidenceAcronym {
		t.Errorf("CalculateConfidence(dotted CPF) = %v, want %d", conf, confidenceAcronym)
	}

	// A row other than the first is found too: a valid Canadian SIN.
	if conf, checks := v.CalculateConfidence(sin("12345678")); conf != confidenceAcronym || !checks["check_digit"] {
		t.Errorf("CalculateConfidence(valid SIN) = (%v, %v), want (%d, check_digit true)", conf, checks, confidenceAcronym)
	}

	// Right shape, wrong check digits: 0 and the check reported failed.
	mistyped := []byte(valid)
	mistyped[10] = '0' + (mistyped[10]-'0'+1)%10
	for name, in := range map[string]string{
		"check digit off by one": string(mistyped),
		"empty":                  "",
		"words":                  "not a number",
		"repeated digits":        "11111111111",
	} {
		conf, checks := v.CalculateConfidence(in)
		if conf != 0 || len(checks) != 1 || checks["check_digit"] {
			t.Errorf("%s: CalculateConfidence(%q) = (%v, %v), want (0, map[check_digit:false])", name, in, conf, checks)
		}
	}
}

func TestAnalyzeContextIsAlwaysZero(t *testing.T) {
	v := NewValidator()
	ctx := detector.ContextInfo{
		BeforeText: "CPF:", FullLine: "CPF: " + cpf("123456780"), AfterText: "example only",
		ConfidenceImpact: 12,
	}
	if got := v.AnalyzeContext(cpf("123456780"), ctx); got != 0 {
		t.Errorf("AnalyzeContext = %v, want 0: the label gate in ValidateContentCtx is the context rule", got)
	}
	if got := v.AnalyzeContext("", detector.ContextInfo{}); got != 0 {
		t.Errorf("AnalyzeContext on empty input = %v, want 0", got)
	}
}

func TestSetObserverStoresTheObserver(t *testing.T) {
	v := NewValidator()
	if v.observer != nil {
		t.Fatal("a new validator has an observer")
	}
	obs := observability.NewStandardObserver(observability.ObservabilityMetrics, io.Discard)
	v.SetObserver(obs)
	if v.observer != observability.Observer(obs) {
		t.Errorf("observer = %v, want the one passed in", v.observer)
	}
	v.SetObserver(nil)
	if v.observer != nil {
		t.Errorf("observer = %v after SetObserver(nil), want nil", v.observer)
	}
}

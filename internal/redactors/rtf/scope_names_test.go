// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package rtf

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

func TestRTFRedactorNamesAndStrategies(t *testing.T) {
	r, _ := newRedactor(t)
	if r.GetName() != "rtf_redactor" || r.GetComponentName() != "rtf_redactor" {
		t.Errorf("names = %q / %q", r.GetName(), r.GetComponentName())
	}
	if len(r.GetSupportedStrategies()) != 3 {
		t.Errorf("strategies = %v, want all three", r.GetSupportedStrategies())
	}
}

// SetSyntheticScope must reach the inner redactor: without a scope the synthetic strategy refuses,
// with one it writes a replacement and the value is gone.
func TestSetSyntheticScopeEnablesTheSyntheticStrategy(t *testing.T) {
	match := []detector.Match{{Text: ssn, Type: "SSN", Confidence: 100, Validator: "ssn"}}

	r, dir := newRedactor(t)
	in := write(t, dir, "doc.rtf", verbatimRTF)
	if _, err := r.RedactDocument(in, filepath.Join(dir, "no-scope.rtf"), match, redactors.RedactionSynthetic); !errors.Is(err, redactors.ErrNoSyntheticScope) {
		t.Fatalf("without a scope err = %v, want ErrNoSyntheticScope", err)
	}

	r.SetSyntheticScope(redactors.NewSyntheticScope())
	out := filepath.Join(dir, "with-scope.rtf")
	res, err := r.RedactDocument(in, out, match, redactors.RedactionSynthetic)
	if err != nil || res == nil || !res.Success {
		t.Fatalf("with a scope: %+v, %v", res, err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), ssn) || !strings.HasPrefix(string(got), "{\\rtf1") {
		t.Errorf("output = %q", got)
	}
}

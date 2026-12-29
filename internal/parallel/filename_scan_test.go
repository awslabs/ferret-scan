// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package parallel

import (
	"context"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

// fakeFilenameValidator stands in for the structured validators: an SSN at
// content MEDIUM, an email capped by a test-pattern ceiling, and a person
// name that filename scanning must filter out.
type fakeFilenameValidator struct{}

func (fakeFilenameValidator) CalculateConfidence(string) (float64, map[string]bool) {
	return 0, nil
}
func (fakeFilenameValidator) AnalyzeContext(string, detector.ContextInfo) float64 { return 0 }
func (fakeFilenameValidator) ValidateContent(content, _ string) ([]detector.Match, error) {
	var out []detector.Match
	if strings.Contains(content, "449-87-4100") {
		out = append(out, detector.Match{Text: "449-87-4100", Type: "SSN", Validator: "ssn", Confidence: 60})
	}
	if strings.Contains(content, "jordan@example.com") {
		out = append(out, detector.Match{Text: "jordan@example.com", Type: "BUSINESS", Validator: "email", Confidence: 55,
			Metadata: map[string]interface{}{"confidence_ceiling": 55.0}})
	}
	if strings.Contains(content, "jordan") {
		out = append(out, detector.Match{Text: "jordan", Type: "PERSON_NAME", Validator: "personname", Confidence: 80})
	}
	return out, nil
}

func TestScanFilenameComponents(t *testing.T) {
	wp := NewParallelProcessor(observability.NewStandardObserver(observability.ObservabilityMetrics, nil))
	validators := []detector.Validator{fakeFilenameValidator{}}

	matches := wp.workerPool.scanFilenameComponents(context.Background(), validators, "/tmp/449-87-4100_dir/jordan@example.com.txt")
	if len(matches) != 2 {
		t.Fatalf("got %d matches, want 2 (dir SSN + file email, person name filtered): %+v", len(matches), matches)
	}
	byValidator := map[string]detector.Match{}
	for _, m := range matches {
		byValidator[m.Validator] = m
		if !isFilenameMatch(m) {
			t.Errorf("%s match not marked as filename finding", m.Validator)
		}
		if m.Filename != "/tmp/449-87-4100_dir/jordan@example.com.txt" {
			t.Errorf("%s match Filename = %q", m.Validator, m.Filename)
		}
	}
	// Underscore normalization + HIGH floor: the SSN that content validation
	// scores MEDIUM (and misses entirely with the underscore) blocks.
	if got := byValidator["ssn"].Confidence; got != 90 {
		t.Errorf("ssn filename confidence = %v, want 90", got)
	}
	if got := byValidator["ssn"].Metadata["filename_component_kind"]; got != "directory" {
		t.Errorf("ssn component kind = %v, want directory", got)
	}
	// The validator's test-pattern ceiling still caps the floor.
	if got := byValidator["email"].Confidence; got != 55 {
		t.Errorf("email filename confidence = %v, want ceiling 55", got)
	}
}

func TestScanFilenameComponentsCleanName(t *testing.T) {
	wp := NewParallelProcessor(observability.NewStandardObserver(observability.ObservabilityMetrics, nil))
	matches := wp.workerPool.scanFilenameComponents(context.Background(),
		[]detector.Validator{fakeFilenameValidator{}}, "/tmp/reports/quarterly-summary.txt")
	if len(matches) != 0 {
		t.Fatalf("clean name produced %d matches: %+v", len(matches), matches)
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// SARIF 2.1.0 §3.27.23: the suppressions values of all results in a run are
// either all null (absent) or all non-null; an empty array means "not
// suppressed". §3.35.2 / §3.35.4 NOTE: a suppression stored in a separate file
// is kind "external". These tests read marshalled bytes, because a nil slice
// and an empty slice differ only on the wire.

func activeMatch(line int) detector.Match {
	return detector.Match{Text: "130-07-5728", Type: "SSN", Confidence: 100, Filename: "t.txt", LineNumber: line, Validator: "ssn"}
}

func suppressedMatch(line int, reason string) detector.SuppressedMatch {
	return detector.SuppressedMatch{Match: activeMatch(line), SuppressedBy: "SUP-00000001", RuleReason: reason}
}

// suppressionResults renders and returns each result as a raw key map.
func suppressionResults(t *testing.T, matches []detector.Match, supp []detector.SuppressedMatch) (string, []map[string]json.RawMessage) {
	t.Helper()
	out, err := NewFormatter().Format(matches, supp, allBands())
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	var doc struct {
		Runs []struct {
			Results []map[string]json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return out, doc.Runs[0].Results
}

// assertRunInvariant checks the run-level rules on every result.
func assertRunInvariant(t *testing.T, raw string, results []map[string]json.RawMessage) {
	t.Helper()
	if strings.Contains(raw, `"suppressions": null`) || strings.Contains(raw, `"suppressions":null`) {
		t.Errorf("a result carries \"suppressions\": null (schema-invalid)")
	}
	if strings.Contains(raw, "inSource") {
		t.Errorf("inSource must never be emitted: ferret's only suppressions are an external rules file")
	}
	present := -1
	for i, r := range results {
		_, ok := r["suppressions"]
		n := 0
		if ok {
			n = 1
		}
		if present == -1 {
			present = n
		} else if present != n {
			t.Errorf("result %d: suppressions key presence differs from result 0 (§3.27.23)", i)
		}
	}
}

func decodeSupps(t *testing.T, r map[string]json.RawMessage) []map[string]any {
	t.Helper()
	var s []map[string]any
	if err := json.Unmarshal(r["suppressions"], &s); err != nil {
		t.Fatalf("suppressions is not an array: %v (%s)", err, r["suppressions"])
	}
	return s
}

func TestSuppressionsNoneSuppressedOmitsKey(t *testing.T) {
	raw, results := suppressionResults(t, []detector.Match{activeMatch(1), activeMatch(2)}, nil)
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d", len(results))
	}
	assertRunInvariant(t, raw, results)
	if strings.Contains(raw, "suppress") {
		t.Errorf("a run with no suppressed result must contain no suppression text")
	}
}

func TestSuppressionsAllSuppressed(t *testing.T) {
	raw, results := suppressionResults(t, nil, []detector.SuppressedMatch{suppressedMatch(1, "reviewed"), suppressedMatch(2, "")})
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d", len(results))
	}
	assertRunInvariant(t, raw, results)
	for i, r := range results {
		s := decodeSupps(t, r)
		if len(s) != 1 || s[0]["kind"] != "external" || s[0]["status"] != "accepted" {
			t.Errorf("result %d: want one external/accepted suppression, got %v", i, s)
		}
		if _, ok := s[0]["guid"]; ok {
			t.Errorf("result %d: guid must not be emitted", i)
		}
		if _, ok := s[0]["location"]; ok {
			t.Errorf("result %d: location must not be emitted", i)
		}
	}
	if s := decodeSupps(t, results[0]); s[0]["justification"] != "reviewed" {
		t.Errorf("justification = %v", s[0]["justification"])
	}
	if s := decodeSupps(t, results[1]); s[0]["justification"] != nil {
		t.Errorf("empty rule reason must omit justification, got %v", s[0]["justification"])
	}
}

func TestSuppressionsMixedRunGivesActiveResultsEmptyArray(t *testing.T) {
	raw, results := suppressionResults(t, []detector.Match{activeMatch(1), activeMatch(2)}, []detector.SuppressedMatch{suppressedMatch(3, "reviewed")})
	if len(results) != 3 {
		t.Fatalf("want 3 results, got %d", len(results))
	}
	assertRunInvariant(t, raw, results)
	for i := 0; i < 2; i++ {
		if got := string(results[i]["suppressions"]); got != "[]" {
			t.Errorf("active result %d: suppressions = %s, want []", i, got)
		}
	}
	s := decodeSupps(t, results[2])
	if len(s) != 1 || s[0]["kind"] != "external" || s[0]["status"] != "accepted" {
		t.Errorf("suppressed result: got %v", s)
	}
	if string(results[2]["level"]) != `"none"` {
		t.Errorf("suppressed level = %s, want \"none\"", results[2]["level"])
	}
}

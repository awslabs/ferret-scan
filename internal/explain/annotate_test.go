// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package explain

import (
	"reflect"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// stubExplainer answers a fixed explanation for every finding.
type stubExplainer struct{ ex Explanation }

func (s stubExplainer) Explain(detector.Match) Explanation { return s.ex }

func TestAnnotateClampsHighVerdict(t *testing.T) {
	stub := stubExplainer{Explanation{
		Rationale:           "stub rationale",
		Verdict:             VerdictLikelyTest,
		DraftSuppressReason: "Test fixture (stub).",
	}}
	for _, tc := range []struct {
		conf     float64
		wantReal bool
	}{
		{100, true},
		{90, true},
		{89.9, false},
	} {
		ms := []detector.Match{mk(tc.conf, "a.txt", nil)}
		Annotate(ms, stub)
		got, ok := FromMatch(ms[0])
		if !ok {
			t.Fatalf("confidence %v: no explanation stored", tc.conf)
		}
		if tc.wantReal {
			want := NewSignalSynthesizer().Explain(ms[0])
			if got.Verdict != VerdictLikelyReal || got != want {
				t.Errorf("confidence %v: got %+v, want the synthesizer's %+v", tc.conf, got, want)
			}
		} else if got != stub.ex {
			t.Errorf("confidence %v below HIGH: got %+v, want the explainer's answer returned as is", tc.conf, got)
		}
	}
}

func TestSignalSynthesizerOutputUnchangedByClamp(t *testing.T) {
	s := NewSignalSynthesizer()
	meta := func() map[string]any {
		return map[string]any{"validation_checks": map[string]bool{"luhn": true, "not_test": false}}
	}
	for _, conf := range []float64{100, 95, 90, 89.9, 75, 60, 59.9, 40, 5} {
		for _, file := range []string{"a.txt", "internal/foo_test.go"} {
			ms := []detector.Match{mk(conf, file, meta())}
			want := s.Explain(mk(conf, file, meta()))
			Annotate(ms, s)
			got, _ := FromMatch(ms[0])
			if !reflect.DeepEqual(got, want) {
				t.Errorf("confidence %v in %s: Annotate stored %+v, Explain returns %+v", conf, file, got, want)
			}
		}
	}
}

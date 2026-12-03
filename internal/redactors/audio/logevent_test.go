// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package audio

import (
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

type recordingObserver struct {
	observability.Observer
	got []observability.StandardObservabilityData
}

func (o *recordingObserver) LogOperation(d observability.StandardObservabilityData) {
	o.got = append(o.got, d)
}

func TestLogEventForwardsComponentOperationAndMetadata(t *testing.T) {
	obs := &recordingObserver{Observer: observability.NewStandardObserver(observability.ObservabilityMetrics, nil)}
	r := NewAudioRedactor(nil, obs)
	r.logEvent("tags_overwritten", true, map[string]interface{}{"count": 3})
	r.logEvent("tags_refused", false, nil)

	if len(obs.got) != 2 {
		t.Fatalf("recorded %d events, want 2", len(obs.got))
	}
	first := obs.got[0]
	if first.Component != r.GetComponentName() || first.Operation != "tags_overwritten" || !first.Success || first.Metadata["count"] != 3 {
		t.Errorf("first event = %+v", first)
	}
	if second := obs.got[1]; second.Operation != "tags_refused" || second.Success || second.Metadata != nil {
		t.Errorf("second event = %+v", second)
	}

	// With no observer (a zero-value redactor) the call is a no-op rather than a panic.
	(&AudioRedactor{}).logEvent("x", true, nil)
}

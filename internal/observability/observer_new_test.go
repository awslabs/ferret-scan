// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package observability

import (
	"bytes"
	"strings"
	"testing"
)

func emit(o Observer) {
	for i := 0; i < 3; i++ {
		o.StartTiming("c", "op", "/p")(true, nil)
		o.LogOperation(StandardObservabilityData{Component: "c", Operation: "err", Error: "boom"})
	}
}

func TestNew_DebugWritesRecordsAndCarriesDebugObserver(t *testing.T) {
	var buf bytes.Buffer
	o := New(true, &buf)
	if o.Debug() == nil {
		t.Fatal("New(true) must attach a DebugObserver")
	}
	emit(o)
	if got := strings.Count(buf.String(), `{"component":"c"`); got != 6 {
		t.Fatalf("want 6 records, got %d: %q", got, buf.String())
	}
	o.Debug().LogDetail("c", "d")
	if !strings.Contains(buf.String(), "→ c: d") {
		t.Fatalf("debug observer must share the writer: %q", buf.String())
	}
}

func TestNew_NotDebugWritesNothing(t *testing.T) {
	var buf bytes.Buffer
	o := New(false, &buf)
	if o.Debug() != nil {
		t.Fatal("New(false) must not attach a DebugObserver")
	}
	emit(o)
	if buf.Len() != 0 {
		t.Fatalf("want 0 bytes, got %q", buf.String())
	}
}

func TestNilWriterNeverPanicsAtAnyLevel(t *testing.T) {
	for _, lvl := range []ObservabilityLevel{ObservabilityOff, ObservabilityMetrics, ObservabilityDebug} {
		emit(NewStandardObserver(lvl, nil))
	}
	emit(New(true, nil))
	emit(New(false, nil))
	d := NewDebugObserver(nil)
	d.StartStep("c", "s", "/p")(true, "")
	d.LogDetail("c", "d")
	d.LogMetric("c", "m", 1)
}

func TestMetricsLevelWritesWhatOffWrites(t *testing.T) {
	var off, met bytes.Buffer
	emit(NewStandardObserver(ObservabilityOff, &off))
	emit(NewStandardObserver(ObservabilityMetrics, &met))
	if off.Len() != 0 || met.Len() != 0 {
		t.Fatalf("Off=%d Metrics=%d bytes, both must be 0", off.Len(), met.Len())
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package observability

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// StandardObserver implements observability for all components
type StandardObserver struct {
	level         ObservabilityLevel
	writer        io.Writer
	DebugObserver *DebugObserver // Reference to debug observer when in debug mode
}

type ObservabilityLevel int

const (
	ObservabilityOff ObservabilityLevel = 0
	// ObservabilityMetrics writes nothing: LogOperation encodes only at
	// ObservabilityDebug, so this level behaves exactly like Off. It is kept
	// because 19 construction sites outside this package still name it; use
	// New(debug, w) for new code. Retiring it is tracked in #1129.
	ObservabilityMetrics ObservabilityLevel = 1
	ObservabilityDebug   ObservabilityLevel = 2
)

// NewStandardObserver creates observability component
//
// A nil writer is replaced by io.Discard, so no level can dereference it.
func NewStandardObserver(level ObservabilityLevel, writer io.Writer) *StandardObserver {
	if writer == nil {
		writer = io.Discard
	}
	return &StandardObserver{
		level:  level,
		writer: &lockedWriter{w: writer},
	}
}

// lockedWriter serialises Write calls: the worker pool emits records from
// several goroutines, and an arbitrary io.Writer (a bytes.Buffer, say) is not
// safe for that.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// New returns the observer a component should use for the resolved debug
// setting. With debug true it writes JSON operation records to w and carries a
// DebugObserver (step-by-step lines) that shares the same writer; with debug
// false it writes nothing. A nil w is replaced by io.Discard.
func New(debug bool, w io.Writer) *StandardObserver {
	if !debug {
		return NewStandardObserver(ObservabilityOff, w)
	}
	d := NewDebugObserver(w)
	obs := d.StandardObserver
	obs.DebugObserver = d
	return obs
}

// StandardObserver is the production implementation of the Observer seam.
var _ Observer = (*StandardObserver)(nil)

// Debug returns the attached debug observer, or nil when debug logging is off.
// It implements the Observer interface so components can hold the interface
// instead of this concrete type while still reaching the debug observer.
func (o *StandardObserver) Debug() *DebugObserver {
	if o == nil {
		return nil
	}
	return o.DebugObserver
}

// StartTiming returns a function to complete timing
func (o *StandardObserver) StartTiming(component, operation, filePath string) func(success bool, metadata map[string]interface{}) {
	start := time.Now()

	return func(success bool, metadata map[string]interface{}) {
		duration := time.Since(start)

		data := StandardObservabilityData{
			Component:  component,
			Operation:  operation,
			FilePath:   filePath,
			DurationMs: duration.Milliseconds(),
			Success:    success,
			Metadata:   metadata,
		}

		o.LogOperation(data)
	}
}

// LogOperation logs operation data
func (o *StandardObserver) LogOperation(data StandardObservabilityData) {
	if o.level == ObservabilityOff {
		return
	}

	data.RequestID = "req-" + time.Now().Format("20060102-150405")

	// Only log JSON in debug mode
	if o.level == ObservabilityDebug {
		json.NewEncoder(o.writer).Encode(data)
	}
}

// StandardObservabilityData for all components
type StandardObservabilityData struct {
	Component     string                 `json:"component"`
	Operation     string                 `json:"operation"`
	RequestID     string                 `json:"request_id"`
	FilePath      string                 `json:"file_path,omitempty"`
	DurationMs    int64                  `json:"duration_ms,omitempty"`
	Success       bool                   `json:"success"`
	Error         string                 `json:"error,omitempty"`
	ContentLength int                    `json:"content_length,omitempty"`
	MatchCount    int                    `json:"match_count,omitempty"`
	Metadata      map[string]interface{} `json:"metadata,omitempty"`
}

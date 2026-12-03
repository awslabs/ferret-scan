// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

func TestRouterMetricsRecordAndSummary(t *testing.T) {
	m := NewRouterMetrics()
	m.RecordProcessing("pdf", 12)
	m.RecordProcessing("pdf", 30)
	m.RecordProcessing("image", 5)
	m.RecordError("timeout")
	m.RecordError("timeout")
	m.RecordFileType(".pdf")
	m.RecordFileType(".pdf")
	m.RecordFileType(".png")

	if m.FilesProcessed != 3 {
		t.Errorf("FilesProcessed = %d, want 3", m.FilesProcessed)
	}
	if m.ProcessingTimeMs["pdf"] != 42 || m.ProcessingTimeMs["image"] != 5 {
		t.Errorf("ProcessingTimeMs = %v, want pdf=42 image=5", m.ProcessingTimeMs)
	}

	s := m.GetSummary()
	if s["files_processed"] != int64(3) {
		t.Errorf("summary files_processed = %v, want 3", s["files_processed"])
	}
	if got := s["error_counts"].(map[string]int64)["timeout"]; got != 2 {
		t.Errorf("summary error_counts[timeout] = %d, want 2", got)
	}
	if got := s["file_type_counts"].(map[string]int64); got[".pdf"] != 2 || got[".png"] != 1 {
		t.Errorf("summary file_type_counts = %v", got)
	}
	if got := s["processing_time_ms"].(map[string]int64)["pdf"]; got != 42 {
		t.Errorf("summary processing_time_ms[pdf] = %d, want 42", got)
	}
}

func TestDebugLoggerWritesOneJSONLinePerEntryOnlyWhenEnabled(t *testing.T) {
	var off bytes.Buffer
	NewDebugLogger(false, &off).Log("router", "route", map[string]interface{}{"k": "v"})
	if off.Len() != 0 {
		t.Fatalf("a disabled logger wrote %q", off.String())
	}

	var on bytes.Buffer
	NewDebugLogger(true, &on).Log("router", "route", map[string]interface{}{"k": "v"})
	var entry struct {
		Timestamp, Component, Operation string
		Data                            map[string]string
	}
	if err := json.Unmarshal(on.Bytes(), &entry); err != nil {
		t.Fatalf("log line is not JSON: %v (%q)", err, on.String())
	}
	if entry.Component != "router" || entry.Operation != "route" || entry.Data["k"] != "v" || entry.Timestamp == "" {
		t.Errorf("entry = %+v", entry)
	}
	if strings.Count(on.String(), "\n") != 1 {
		t.Errorf("want exactly one line, got %q", on.String())
	}
}

func TestProcessingContextLogDebugAddsRequestIdentity(t *testing.T) {
	var buf bytes.Buffer
	ctx := &ProcessingContext{
		FilePath:  "/x/a.txt",
		RequestID: "req-1",
		Debug:     true,
		logger:    NewDebugLogger(true, &buf),
	}
	ctx.LogDebug("comp", "op", map[string]interface{}{})
	var entry struct{ Data map[string]string }
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if entry.Data["request_id"] != "req-1" || entry.Data["file_path"] != "/x/a.txt" {
		t.Errorf("data = %v, want request_id and file_path stamped in", entry.Data)
	}

	// Debug off, or no logger: nothing is written and nothing panics.
	buf.Reset()
	ctx.Debug = false
	ctx.LogDebug("comp", "op", map[string]interface{}{})
	(&ProcessingContext{Debug: true}).LogDebug("comp", "op", map[string]interface{}{})
	if buf.Len() != 0 {
		t.Errorf("debug-off context wrote %q", buf.String())
	}
}

func TestFileRouterCreateProcessingContext(t *testing.T) {
	fr := NewFileRouter(false)
	path := filepath.Join(t.TempDir(), "Report.PDF")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, err := fr.CreateProcessingContext(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.FilePath != path || ctx.FileSize != 5 || ctx.FileExt != ".pdf" {
		t.Errorf("file fields = %q %d %q", ctx.FilePath, ctx.FileSize, ctx.FileExt)
	}
	if ctx.MaxFileSize != MaxFileSize || !ctx.Debug || ctx.StartTime.IsZero() {
		t.Errorf("runtime fields = %d debug=%v start=%v", ctx.MaxFileSize, ctx.Debug, ctx.StartTime)
	}
	if len(ctx.RequestID) != 16 {
		t.Errorf("RequestID = %q, want 16 hex chars", ctx.RequestID)
	}
	if ctx.metrics != fr.GetMetrics() || ctx.logger != fr.logger {
		t.Error("context must share the router's metrics and logger")
	}

	other, err := fr.CreateProcessingContext(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if other.RequestID == ctx.RequestID {
		t.Errorf("two contexts share RequestID %q", ctx.RequestID)
	}

	if _, err := fr.CreateProcessingContext(filepath.Join(t.TempDir(), "missing.txt"), false); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file error = %v, want ErrNotExist", err)
	}
}

func TestFileRouterGetMetadataTypeAndPreprocessorCount(t *testing.T) {
	fr := NewFileRouter(true) // debug level also exercises the observer logging branch
	cases := map[string]string{
		"a.docx": PreprocessorTypeOfficeMetadata,
		"a.PDF":  PreprocessorTypeDocumentMetadata,
		"a.jpg":  PreprocessorTypeImageMetadata,
		"a.mp4":  PreprocessorTypeVideoMetadata,
		"a.mp3":  PreprocessorTypeAudioMetadata,
		"a.txt":  "none",
		"noext":  "none",
	}
	for name, want := range cases {
		if got := fr.GetMetadataType(name); got != want {
			t.Errorf("GetMetadataType(%q) = %q, want %q", name, got, want)
		}
	}
	if fr.CanContainMetadata("a.txt") || !fr.CanContainMetadata("a.jpg") {
		t.Error("CanContainMetadata disagrees with GetMetadataType")
	}

	if got := fr.GetPreprocessorCount(); got != 0 {
		t.Errorf("fresh router has %d preprocessors, want 0", got)
	}
	fr.preprocessors = append(fr.preprocessors, nil, nil)
	if got := fr.GetPreprocessorCount(); got != 2 {
		t.Errorf("GetPreprocessorCount = %d, want 2", got)
	}
}

func TestContentRouterErrorMessageAndSetters(t *testing.T) {
	cause := errors.New("boom")
	e := &ContentRouterError{Operation: "route_content", FilePath: "/p/f.txt", Cause: cause}
	if got, want := e.Error(), "content router route_content failed for /p/f.txt: boom"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}

	cr := NewContentRouter()
	fr := NewFileRouter(false)
	obs := observability.NewStandardObserver(observability.ObservabilityMetrics, &bytes.Buffer{})
	cr.SetFileRouter(fr)
	cr.SetObserver(obs)
	if cr.fileRouter != fr || cr.observer != obs {
		t.Error("setters did not store their arguments")
	}
}

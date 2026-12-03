// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package parallel

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

// runObserved scans paths with an observer built the way cmd/main.go builds it
// (observability.New(debug, w)) and returns the JSON records written.
func runObserved(t *testing.T, debug bool, paths []string, v detector.Validator) []map[string]interface{} {
	t.Helper()
	var buf bytes.Buffer
	pp := NewParallelProcessor(observability.New(debug, &buf))
	_, _, err := pp.ProcessFilesWithProgress(paths, []detector.Validator{v}, newTestFileRouter(t), &JobConfig{}, nil, nil)
	if err != nil {
		t.Fatalf("process: %v", err)
	}
	var recs []map[string]interface{}
	for _, line := range strings.Split(buf.String(), "\n") {
		if !strings.HasPrefix(line, `{"component"`) {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad record %q: %v", line, err)
		}
		recs = append(recs, m)
	}
	return recs
}

const plantedValue = "PLANTED-SECRET-4000123456789017"

func threeFiles(t *testing.T) []string {
	dir := t.TempDir()
	var ps []string
	for _, n := range []string{"a.txt", "b.txt", "c.txt"} {
		ps = append(ps, writeTxt(t, dir, n, "card "+plantedValue))
	}
	return ps
}

func count(recs []map[string]interface{}, comp, op string) int {
	n := 0
	for _, r := range recs {
		if r["component"] == comp && r["operation"] == op {
			n++
		}
	}
	return n
}

func TestDebug_ParallelProcessorAndWorkerPoolEmitRecords(t *testing.T) {
	recs := runObserved(t, true, threeFiles(t), &batchStubValidator{})
	if got := count(recs, "parallel_processor", "process_files"); got != 1 {
		t.Errorf("process_files records = %d, want 1", got)
	}
	if got := count(recs, "worker_pool", "process_job"); got != 3 {
		t.Errorf("process_job records = %d, want 3", got)
	}
}

func TestNoDebug_ParallelEmitsNoRecords(t *testing.T) {
	if recs := runObserved(t, false, threeFiles(t), &batchStubValidator{}); len(recs) != 0 {
		t.Fatalf("want 0 records without debug, got %d", len(recs))
	}
}

func TestDebug_NoMatchedValueInAnyRecord(t *testing.T) {
	var buf bytes.Buffer
	pp := NewParallelProcessor(observability.New(true, &buf))
	v := &plantedValidator{}
	if _, _, err := pp.ProcessFilesWithProgress(threeFiles(t), []detector.Validator{v}, newTestFileRouter(t), &JobConfig{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected debug output")
	}
	if strings.Contains(buf.String(), plantedValue) {
		t.Fatalf("matched value leaked into debug output: %s", buf.String())
	}
}

// plantedValidator reports the planted value as a match.
type plantedValidator struct{ batchStubValidator }

func (plantedValidator) ValidateContent(content, p string) ([]detector.Match, error) {
	return []detector.Match{{Type: "CARD", Text: plantedValue, Filename: p, Validator: "planted"}}, nil
}

func TestDebug_UnopenableFileRecordsFailureWithoutPayload(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.docx")
	if err := os.WriteFile(bad, []byte("PK\x03\x04junk "+plantedValue), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	pp := NewParallelProcessor(observability.New(true, &buf))
	_, stats, err := pp.ProcessFilesWithProgress([]string{bad}, []detector.Validator{&batchStubValidator{}}, newTestFileRouter(t), &JobConfig{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(stats.FailedFiles) == 0 {
		t.Skip("fixture was not unopenable on this build")
	}
	if !strings.Contains(buf.String(), `"operation":"file_processing"`) || !strings.Contains(buf.String(), `"success":false`) {
		t.Fatalf("missing file_processing success:false record: %s", buf.String())
	}
	if strings.Contains(buf.String(), plantedValue) {
		t.Fatalf("payload leaked: %s", buf.String())
	}
}

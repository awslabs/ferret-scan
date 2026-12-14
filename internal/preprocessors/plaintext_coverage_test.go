// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCovTextPreprocessorNameAndObserver(t *testing.T) {
	tp := NewTextPreprocessor()
	if tp.GetName() != "Text Extractor" {
		t.Errorf("GetName = %q", tp.GetName())
	}
	var log bytes.Buffer
	obs := debugObserver(&log)
	tp.SetObserver(obs)
	if tp.observer != obs {
		t.Error("SetObserver did not store the observer")
	}
}

func TestCovPlainTextProcess(t *testing.T) {
	ptp := NewPlainTextPreprocessorWithConfig(false)
	if ptp.GetName() != "Plain Text Preprocessor" {
		t.Errorf("GetName = %q", ptp.GetName())
	}

	body := "first line with jane.doe@example.com\n\nsecond paragraph here\nthird\n"
	got, err := ptp.Process(covFile(t, "notes.txt", []byte(body)))
	if err != nil || !got.Success {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if got.Text != body || got.Format != "Plain Text" || got.ProcessorType != "plaintext" || got.Filename != "notes.txt" {
		t.Errorf("content = %+v", got)
	}
	if got.WordCount != 8 || got.LineCount != 5 || got.CharCount != len(body) || got.Paragraphs != 2 {
		t.Errorf("counts: words=%d lines=%d chars=%d paragraphs=%d", got.WordCount, got.LineCount, got.CharCount, got.Paragraphs)
	}
	if got.Metadata["file_extension"] != ".txt" || got.Metadata["file_type"] != "Plain Text" {
		t.Errorf("metadata = %v", got.Metadata)
	}
	if got.PositionTrackingEnabled || len(got.PositionMappings) != 0 {
		t.Error("position tracking is off unless redaction is enabled")
	}

	t.Run("missing file", func(t *testing.T) {
		res, err := ptp.Process(filepath.Join(t.TempDir(), "gone.txt"))
		if err == nil || res.Success || res.ProcessorType != "plaintext" || res.Filename != "gone.txt" {
			t.Errorf("res=%+v err=%v", res, err)
		}
	})
}

func TestCovPlainTextProcessWithObserver(t *testing.T) {
	var log bytes.Buffer
	ptp := NewPlainTextPreprocessorWithConfig(true)
	ptp.SetObserver(debugObserver(&log))

	got, err := ptp.Process(covFile(t, "app.go", []byte("package main\n\nfunc main() {}\n")))
	if err != nil || !got.Success {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if got.Metadata["file_type"] != "Go Source Code" {
		t.Errorf("file_type = %v", got.Metadata["file_type"])
	}
	if !strings.Contains(log.String(), "Processed plain text file: 5 words, 4 lines") {
		t.Errorf("log = %q", log.String())
	}

	var failLog bytes.Buffer
	ptp.SetObserver(debugObserver(&failLog))
	if _, err := ptp.Process(filepath.Join(t.TempDir(), "gone.txt")); err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(failLog.String(), "Failed to read text file") {
		t.Errorf("failure log = %q", failLog.String())
	}
}

func TestCovPlainTextPositionMappings(t *testing.T) {
	ptp := NewPlainTextPreprocessorWithConfig(true)
	// Line 2 is blank and line 3 is two characters: both are too short to map.
	body := "alpha line\n\nab\nomega line\n"
	got, err := ptp.Process(covFile(t, "map.txt", []byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if !got.PositionTrackingEnabled || got.PositionConfidence != 1.0 ||
		got.PositionMetadata["mapping_method"] != "direct" ||
		got.PositionMetadata["confidence_reason"] != "plain_text_1to1_mapping" {
		t.Errorf("tracking state = %+v", got)
	}
	if len(got.PositionMappings) != 2 {
		t.Fatalf("mappings = %+v, want lines 1 and 4 only", got.PositionMappings)
	}
	first, last := got.PositionMappings[0], got.PositionMappings[1]
	if first.ExtractedPosition.Line != 1 || first.ExtractedPosition.AbsoluteOffset != 0 || first.ExtractedPosition.EndChar != len("alpha line") {
		t.Errorf("first = %+v", first)
	}
	wantOffset := len("alpha line\n\nab\n")
	if last.ExtractedPosition.Line != 4 || last.ExtractedPosition.AbsoluteOffset != wantOffset ||
		last.OriginalPosition.CharOffset != wantOffset || last.OriginalPosition.LineNumber != 4 {
		t.Errorf("last = %+v, want absolute offset %d", last, wantOffset)
	}
	if first.Method != "direct_mapping_optimized" || first.ConfidenceScore != 1.0 {
		t.Errorf("method/confidence = %q %v", first.Method, first.ConfidenceScore)
	}
	// The context is the line plus up to two lines either side.
	if first.Context != "alpha line\n\nab" {
		t.Errorf("first context = %q", first.Context)
	}
	if last.Context != "\nab\nomega line\n" {
		t.Errorf("last context = %q", last.Context)
	}
}

func TestCovPlainTextHelpers(t *testing.T) {
	ptp := NewPlainTextPreprocessorWithConfig(false)

	for text, want := range map[string]int{"": 0, "one": 1, " a  b\tc\n d ": 4} {
		if got := ptp.countWords(text); got != want {
			t.Errorf("countWords(%q) = %d, want %d", text, got, want)
		}
	}
	for text, want := range map[string]int{
		"":                0,
		"   \n\n  ":       0,
		"single":          1,
		"a\n\nb":          2,
		"a\n\n\n\nb\n\nc": 3,
		"a\nb\nc":         1,
		"a\n\n   \n\nb":   2,
	} {
		if got := ptp.countParagraphs(text); got != want {
			t.Errorf("countParagraphs(%q) = %d, want %d", text, got, want)
		}
	}

	offsets := ptp.preCalculateLineOffsets([]string{"ab", "", "cde"})
	if len(offsets) != 3 || offsets[0] != 0 || offsets[1] != 3 || offsets[2] != 4 {
		t.Errorf("offsets = %v, want [0 3 4]", offsets)
	}

	lines := []string{"l0", "l1", "l2", "l3", "l4", "l5"}
	for idx, want := range map[int]string{0: "l0\nl1\nl2", 1: "l0\nl1\nl2\nl3", 3: "l1\nl2\nl3\nl4\nl5", 5: "l3\nl4\nl5"} {
		if got := ptp.getLineContext(lines, idx); got != want {
			t.Errorf("getLineContext(%d) = %q, want %q", idx, got, want)
		}
	}

	for ext, want := range map[string]string{
		".txt": "Plain Text", ".md": "Markdown", ".yaml": "YAML Configuration", ".json": "JSON Data",
		".py": "Python Source Code", ".sql": "SQL Script", ".csv": "CSV Data", ".env": "Environment Variables",
		".unheard": "Text File",
	} {
		if got := ptp.getFileTypeDescription(ext); got != want {
			t.Errorf("getFileTypeDescription(%q) = %q, want %q", ext, got, want)
		}
	}
}

func TestCovPlainTextReadTextFile(t *testing.T) {
	ptp := NewPlainTextPreprocessorWithConfig(false)

	t.Run("utf-16 with a BOM is decoded", func(t *testing.T) {
		raw := fixtureUTF16("hello wörld", false, true)
		got, _, err := ptp.readTextFile(covFile(t, "u16.txt", raw))
		if err != nil || got != "hello wörld" {
			t.Errorf("got %q, err %v", got, err)
		}
	})
	t.Run("legacy single-byte text keeps its accented bytes as characters", func(t *testing.T) {
		got, _, err := ptp.readTextFile(covFile(t, "l1.txt", []byte("Jos\xe9 Garc\xeda")))
		if err != nil || !strings.Contains(got, "Jos") || strings.ContainsRune(got, '\uFFFD') {
			t.Errorf("got %q, err %v", got, err)
		}
	})
	t.Run("a directory cannot be read", func(t *testing.T) {
		if _, _, err := ptp.readTextFile(t.TempDir()); err == nil {
			t.Error("reading a directory must fail")
		}
	})
	t.Run("an over-long file is refused", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "lines.txt")
		// A million and one newlines: the line cap, not the size cap, is what stops it.
		if err := os.WriteFile(p, bytes.Repeat([]byte("\n"), 1_000_001), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ptp.readTextFile(p); err == nil || !strings.Contains(err.Error(), "too many lines") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a missing file", func(t *testing.T) {
		if _, _, err := ptp.readTextFile(filepath.Join(t.TempDir(), "gone")); err == nil ||
			!strings.Contains(err.Error(), "failed to open file") {
			t.Errorf("err = %v", err)
		}
	})
}

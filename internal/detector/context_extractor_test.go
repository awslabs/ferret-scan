// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package detector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ContextExtractor has no caller outside this package today (a search of the
// module for ExtractContext, WithContextLines and WithContextChars finds only
// the definitions), so these tests are its only executable specification.

func writeExtractorFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func TestContextExtractorBuilders(t *testing.T) {
	ce := NewContextExtractor()
	if ce.ContextLines != 2 || ce.ContextChars != 50 {
		t.Fatalf("defaults = %d lines, %d chars; want 2 and 50", ce.ContextLines, ce.ContextChars)
	}
	if got := ce.WithContextLines(7); got != ce || ce.ContextLines != 7 {
		t.Fatalf("WithContextLines(7): returned same=%v, ContextLines=%d", got == ce, ce.ContextLines)
	}
	if got := ce.WithContextChars(9); got != ce || ce.ContextChars != 9 {
		t.Fatalf("WithContextChars(9): returned same=%v, ContextChars=%d", got == ce, ce.ContextChars)
	}
	if ce.ContextLines != 7 {
		t.Fatalf("WithContextChars changed ContextLines to %d", ce.ContextLines)
	}
}

func TestExtractContextMiddleOfFile(t *testing.T) {
	path := writeExtractorFile(t, "l1\nl2\nprefix-MATCH-suffix\nl4\nl5\nl6\n")
	ce := NewContextExtractor().WithContextLines(1).WithContextChars(4)

	got, err := ce.ExtractContext(path, 3, "MATCH")
	if err != nil {
		t.Fatalf("ExtractContext: %v", err)
	}
	if got.FullLine != "prefix-MATCH-suffix" {
		t.Errorf("FullLine = %q", got.FullLine)
	}
	// One line before, then the 4 characters before the match in the line.
	if want := "l2\nfix-"; got.BeforeText != want {
		t.Errorf("BeforeText = %q, want %q", got.BeforeText, want)
	}
	if want := "-suf\nl4"; got.AfterText != want {
		t.Errorf("AfterText = %q, want %q", got.AfterText, want)
	}

	// Two lines on each side: the lines of a side are joined with newlines.
	got, err = ce.WithContextLines(2).ExtractContext(path, 3, "MATCH")
	if err != nil {
		t.Fatalf("ExtractContext: %v", err)
	}
	if want := "l1\nl2\nfix-"; got.BeforeText != want {
		t.Errorf("two lines: BeforeText = %q, want %q", got.BeforeText, want)
	}
	if want := "-suf\nl4\nl5"; got.AfterText != want {
		t.Errorf("two lines: AfterText = %q, want %q", got.AfterText, want)
	}
}

func TestExtractContextEdgesOfFileAndLine(t *testing.T) {
	path := writeExtractorFile(t, "MATCH here\nsecond\n")
	ce := NewContextExtractor().WithContextLines(3).WithContextChars(100)

	got, err := ce.ExtractContext(path, 1, "MATCH")
	if err != nil {
		t.Fatalf("ExtractContext: %v", err)
	}
	// First line: nothing before it, so the text before the match is empty and
	// no "\n" is prepended; the following line is appended.
	if got.BeforeText != "" {
		t.Errorf("BeforeText = %q, want empty", got.BeforeText)
	}
	if want := " here\nsecond"; got.AfterText != want {
		t.Errorf("AfterText = %q, want %q", got.AfterText, want)
	}

	// Last line: window is clamped at the end of the file and of the line.
	got, err = ce.ExtractContext(path, 2, "second")
	if err != nil {
		t.Fatalf("ExtractContext: %v", err)
	}
	if want := "MATCH here\n"; got.BeforeText != want {
		t.Errorf("BeforeText = %q, want %q", got.BeforeText, want)
	}
	if got.AfterText != "" {
		t.Errorf("AfterText = %q, want empty", got.AfterText)
	}
}

func TestExtractContextMatchTextNotOnTheLine(t *testing.T) {
	path := writeExtractorFile(t, "a\nb\nc\n")
	got, err := NewContextExtractor().WithContextLines(1).ExtractContext(path, 2, "absent")
	if err != nil {
		t.Fatalf("ExtractContext: %v", err)
	}
	if got.FullLine != "b" {
		t.Errorf("FullLine = %q, want b", got.FullLine)
	}
	// The in-line split is skipped, only the neighbouring lines are attached.
	if want := "a\n"; got.BeforeText != want {
		t.Errorf("BeforeText = %q, want %q", got.BeforeText, want)
	}
	if want := "\nc"; got.AfterText != want {
		t.Errorf("AfterText = %q, want %q", got.AfterText, want)
	}
}

func TestExtractContextLineBeyondEndOfFile(t *testing.T) {
	path := writeExtractorFile(t, "only\n")
	got, err := NewContextExtractor().ExtractContext(path, 10, "only")
	if err != nil {
		t.Fatalf("ExtractContext: %v", err)
	}
	if got.FullLine != "" || got.BeforeText != "" || got.AfterText != "" {
		t.Fatalf("a line past the end must give an empty context, got %+v", got)
	}
}

func TestExtractContextErrors(t *testing.T) {
	if _, err := NewContextExtractor().ExtractContext(filepath.Join(t.TempDir(), "missing.txt"), 1, "x"); err == nil {
		t.Fatal("missing file: want an error")
	}

	// A line longer than bufio.Scanner's 64 KiB token limit surfaces as a scanner error.
	path := writeExtractorFile(t, strings.Repeat("x", 70*1024)+"\n")
	got, err := NewContextExtractor().ExtractContext(path, 1, "x")
	if err == nil {
		t.Fatal("over-long line: want the scanner error")
	}
	if got.FullLine != "" || got.BeforeText != "" || got.AfterText != "" {
		t.Fatalf("on error the context must be empty, got a %d-byte FullLine", len(got.FullLine))
	}
}

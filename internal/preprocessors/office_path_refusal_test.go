// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOfficePathRefusalMatchesTheReader pins isOfficePathRefusal to the Office reader's own
// output. The reader returns its path refusals as plain errors, so the preprocessor recognizes
// them by message; if the reader's wording changes this fails instead of the refusal silently
// going undisclosed again (#1198).
func TestOfficePathRefusalMatchesTheReader(t *testing.T) {
	omp := NewOfficeMetadataPreprocessor()

	for _, path := range []string{
		"../in.docx",
		filepath.Join("..", "..", "a", "in.docx"),
		"https://host/in.docx",
	} {
		_, err := omp.Process(path)
		if err == nil {
			t.Fatalf("Process(%q): want the reader's refusal, got nil", path)
		}
		if !errors.Is(err, ErrRefused) {
			t.Errorf("Process(%q) = %q; does not match ErrRefused", path, err)
		}
		// The message is the reader's own, unchanged by the marker.
		if !strings.HasPrefix(err.Error(), "security validation failed: ") {
			t.Errorf("Process(%q) message %q is not the reader's own", path, err)
		}
	}
}

// A file the reader could not parse is not a refusal: the bytes are wrong, not the name.
func TestOfficeParseFailureIsNotARefusal(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "broken.docx")
	if err := os.WriteFile(bad, []byte("this is not a zip archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewOfficeMetadataPreprocessor().Process(bad)
	if err == nil {
		t.Fatal("want an error for a file that is not an archive")
	}
	if errors.Is(err, ErrRefused) {
		t.Errorf("a parse failure must not match ErrRefused: %v", err)
	}
}

// A path that is only spelled with two dots inside a name is not refused.
func TestOfficeDottedNameIsNotARefusal(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "my..report.docx")
	if err := os.WriteFile(bad, []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewOfficeMetadataPreprocessor().Process(bad)
	if err != nil && errors.Is(err, ErrRefused) {
		t.Errorf("my..report.docx must not be refused: %v", err)
	}
}

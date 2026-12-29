// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

func writeZip(t *testing.T, members map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range members {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "bundle.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestArchivePreprocessorZipTextMembers(t *testing.T) {
	p := writeZip(t, map[string][]byte{
		"inside.txt": []byte("SSN 449-87-4100\n"),
		"image.bin":  {0x89, 0x00, 0x01, 0x02},
	})
	content, err := NewArchivePreprocessor().Process(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content.Text, "449-87-4100") {
		t.Errorf("member text missing from extraction: %q", content.Text)
	}
	if !strings.Contains(content.Text, "archive member: inside.txt") {
		t.Errorf("member header missing: %q", content.Text)
	}
	if content.ExtractionWarning != "" {
		t.Errorf("binary member should not warn, got %q", content.ExtractionWarning)
	}
	if len(content.Sections) != 1 {
		t.Errorf("sections = %d, want 1 text member", len(content.Sections))
	}
}

func TestArchivePreprocessorTarGzipAndGzip(t *testing.T) {
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	body := []byte("contact jordan@example.com\n")
	if err := tw.WriteHeader(&tar.Header{Name: "inside.txt", Mode: 0o600, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tgz := filepath.Join(dir, "logs.tar.gz")
	if err := os.WriteFile(tgz, tarBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := NewArchivePreprocessor().Process(tgz)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content.Text, "jordan@example.com") {
		t.Errorf("tar.gz member missing: %q", content.Text)
	}

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	if _, err := gzw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	gzp := filepath.Join(dir, "inside.txt.gz")
	if err := os.WriteFile(gzp, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	content, err = NewArchivePreprocessor().Process(gzp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content.Text, "jordan@example.com") {
		t.Errorf("gz member missing: %q", content.Text)
	}
}

func TestArchivePreprocessorNestedAndBudgetWarning(t *testing.T) {
	inner := writeZip(t, map[string][]byte{"deep.txt": []byte("SSN 449-87-4100\n")})
	innerBytes, err := os.ReadFile(inner)
	if err != nil {
		t.Fatal(err)
	}
	outer := writeZip(t, map[string][]byte{"inner.zip": innerBytes})
	content, err := NewArchivePreprocessor().Process(outer)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content.Text, "449-87-4100") {
		t.Errorf("nested member missing: %q", content.Text)
	}

	// An over-budget member is a disclosed coverage loss, not a clean scan.
	big := bytes.Repeat([]byte("a"), maxArchiveEntryBytes+1)
	p := writeZip(t, map[string][]byte{"big.txt": big, "small.txt": []byte("hello\n")})
	content, err = NewArchivePreprocessor().Process(p)
	if err != nil {
		t.Fatal(err)
	}
	if content.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("cause = %v, want CauseCutShort (warning %q)", content.ExtractionCause, content.ExtractionWarning)
	}
}

func TestArchivePreprocessorCanProcess(t *testing.T) {
	ap := NewArchivePreprocessor()
	for _, name := range []string{"a.zip", "a.tar", "a.tar.gz", "a.tgz", "a.txt.gz"} {
		if !ap.CanProcess(name) {
			t.Errorf("CanProcess(%q) = false", name)
		}
	}
	if ap.CanProcess("a.txt") {
		t.Error("CanProcess(a.txt) = true")
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
)

// TestAnUnrelatedPictureComesOutByteForByte is the reason the skip exists: the image redactor
// decodes and re-encodes, so a picture holding nothing reported must be copied through untouched.
// The document's body holds a value and so does a second, geotagged picture, so the container is
// redacted and its parts are judged; the plain picture must keep its SHA-256 under every strategy.
func TestAnUnrelatedPictureComesOutByteForByte(t *testing.T) {
	cfg := config.LoadConfigOrDefault("")
	plain := tinyJPEG
	geotagged := jpegWith(exifAPP1(exifBlock(nil, gpsEntries(false))))
	for _, s := range allStrategies {
		t.Run(s, func(t *testing.T) {
			dir := t.TempDir()
			in := filepath.Join(dir, "report.docx")
			data := docxWith(t, `<w:r><w:t>`+sfNote+`</w:t></w:r>`,
				member{"word/media/image1.jpg", plain},
				member{"word/media/image2.jpg", geotagged})
			if err := os.WriteFile(in, data, 0o600); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "redacted")
			res, err := core.RedactFile(core.RedactConfig{FilePath: in, OutputDir: out, Strategy: s, Config: cfg})
			if err != nil {
				t.Fatalf("RedactFile: %v", err)
			}
			if !reported(res.Matches, sfSSN) || !reported(res.Matches, sfGPS) {
				t.Fatalf("fixture: want the body's SSN and the picture's position reported, got %s", describe(res.Matches))
			}
			copied := memberBytes(t, res.RedactedFilePath, "word/media/image1.jpg")
			if sha256.Sum256(copied) != sha256.Sum256(plain) {
				t.Errorf("the unrelated picture was rewritten (%d bytes in, %d out): it holds nothing that was "+
					"reported and must be copied through byte for byte", len(plain), len(copied))
			}
			if bytes.Equal(memberBytes(t, res.RedactedFilePath, "word/media/image2.jpg"), geotagged) {
				t.Error("the geotagged picture was copied through unchanged")
			}
		})
	}
}

// TestAStoredFormThreeDocumentsDownIsRewritten: a geotagged picture in a .docx in a .docx in a
// .docx, the deepest level the scan reads (embedded.MaxDepth). Each container reads its own parts
// through the scan's reader, so the decision is taken again at every level and the picture is
// rewritten; a scan of the copy reports nothing.
func TestAStoredFormThreeDocumentsDownIsRewritten(t *testing.T) {
	cfg := config.LoadConfigOrDefault("")
	inner := docxWith(t, "", member{"word/media/image1.jpg", jpegWith(exifAPP1(exifBlock(nil, gpsEntries(false))))})
	mid := docxWith(t, "", member{"word/embeddings/inner.docx", inner})
	outer := docxWith(t, "", member{"word/embeddings/mid.docx", mid})
	dir := t.TempDir()
	in := filepath.Join(dir, "outer.docx")
	if err := os.WriteFile(in, outer, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := core.RedactFile(core.RedactConfig{FilePath: in, OutputDir: filepath.Join(dir, "redacted"), Config: cfg})
	if err != nil {
		t.Fatalf("RedactFile: %v", err)
	}
	if !reported(res.Matches, sfGPS) {
		t.Fatalf("fixture: the scan did not report the position three levels down (%s)", describe(res.Matches))
	}
	again, err := core.ScanFile(core.ScanConfig{FilePath: res.RedactedFilePath, EnablePreprocessors: true, Config: cfg})
	if err != nil {
		t.Fatalf("scanning the copy: %v", err)
	}
	if reported(again.Matches, sfGPS) {
		t.Error("the copy still yields the position three levels down")
	}
}

// memberBytes returns one member of the zip at path.
func memberBytes(t *testing.T, path, name string) []byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	t.Fatalf("%s has no member %s", path, name)
	return nil
}

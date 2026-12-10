// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractofficelib

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// #1195: an OpenDocument package keeps its pictures under Pictures/. The part predicate knew
// only the OOXML folders, so a picture in an .odt, .ods or .odp was skipped without a note and
// the file read as fully examined. Both loops over a package's entries use the predicate, so
// both are covered here.

// pngSignature is a part body no reader needs to parse: these tests are about which parts the
// loops admit, so the bytes only have to exist.
var pngSignature = []byte("\x89PNG\r\n\x1a\n")

type odfEntry struct {
	name string
	body []byte
}

// writeODF writes an OpenDocument package: mimetype first and stored, then the entries.
func writeODF(t *testing.T, dir, name, mime string, entries ...odfEntry) string {
	t.Helper()
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	zw := zip.NewWriter(f)
	add := func(n string, body []byte, method uint16) {
		w, werr := zw.CreateHeader(&zip.FileHeader{Name: n, Method: method})
		if werr != nil {
			t.Fatalf("zip entry %s: %v", n, werr)
		}
		if _, werr = w.Write(body); werr != nil {
			t.Fatalf("write %s: %v", n, werr)
		}
	}
	if mime != "" {
		add("mimetype", []byte(mime), zip.Store)
	}
	add("content.xml", []byte(`<?xml version="1.0" encoding="UTF-8"?><office:document-content `+
		`xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"/>`), zip.Deflate)
	for _, e := range entries {
		add(e.name, e.body, zip.Deflate)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close file: %v", err)
	}
	return path
}

// countOpenDocumentProps runs the metadata loop (extractEmbeddedImages) on the package and
// returns the EmbeddedMediaCount it records. ExtractMetadata does not call that loop for an
// OpenDocument file, so it is driven directly.
func countOpenDocumentProps(t *testing.T, path string) int {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer zr.Close()
	md := &Metadata{Properties: map[string]string{}}
	extractEmbeddedImages(zr, md)
	var n int
	if v := md.Properties["EmbeddedMediaCount"]; v != "" {
		if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
			t.Fatalf("EmbeddedMediaCount %q: %v", v, err)
		}
	}
	return n
}

func originalNames(media []EmbeddedMedia) []string {
	names := make([]string, 0, len(media))
	for _, m := range media {
		names = append(names, m.OriginalName)
	}
	sort.Strings(names)
	return names
}

func TestOpenDocumentPicturesAreExtractedForEveryFormat(t *testing.T) {
	for _, tc := range []struct{ ext, mime string }{
		{".odt", "application/vnd.oasis.opendocument.text"},
		{".ods", "application/vnd.oasis.opendocument.spreadsheet"},
		{".odp", "application/vnd.oasis.opendocument.presentation"},
		{".ott", "application/vnd.oasis.opendocument.text-template"},
	} {
		t.Run(tc.ext, func(t *testing.T) {
			path := writeODF(t, t.TempDir(), "in"+tc.ext, tc.mime,
				odfEntry{"Pictures/photo.jpg", pngSignature},
				odfEntry{"Pictures/chart.png", pngSignature},
				odfEntry{"styles.xml", []byte("<s/>")},
			)

			media, notExamined, err := ExtractEmbeddedMediaForProcessing(path, nil)
			if err != nil {
				t.Fatalf("ExtractEmbeddedMediaForProcessing: %v", err)
			}
			defer CleanupEmbeddedMedia(media)
			if len(notExamined) != 0 {
				t.Errorf("unexpected not-examined notes: %v", notExamined)
			}
			got := originalNames(media)
			want := []string{"Pictures/chart.png", "Pictures/photo.jpg"}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("extracted %v, want %v", got, want)
			}
			for _, m := range media {
				if m.MediaType != "image" {
					t.Errorf("%s classified %q, want image", m.OriginalName, m.MediaType)
				}
			}

			// The metadata loop admits the same parts: its verdict feeds the
			// EmbeddedMedia_N_* properties the validators read.
			if got := countOpenDocumentProps(t, path); got != 2 {
				t.Errorf("EmbeddedMediaCount = %d, want 2", got)
			}
		})
	}
}

// TestPicturesOutsideAnOpenDocumentPackageAreNotAdmitted — the decision is the package type,
// not the folder name. A package with no OpenDocument mimetype entry, and one that declares
// another type, behave as they did.
func TestPicturesOutsideAnOpenDocumentPackageAreNotAdmitted(t *testing.T) {
	for _, tc := range []struct{ name, mime string }{
		{"no-mimetype.odt", ""},
		{"other-mimetype.odt", "application/epub+zip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeODF(t, t.TempDir(), tc.name, tc.mime,
				odfEntry{"Pictures/photo.jpg", pngSignature})
			media, notExamined, err := ExtractEmbeddedMediaForProcessing(path, nil)
			if err != nil {
				t.Fatalf("ExtractEmbeddedMediaForProcessing: %v", err)
			}
			defer CleanupEmbeddedMedia(media)
			if len(media) != 0 || len(notExamined) != 0 {
				t.Errorf("admitted %v with notes %v from a package that is not OpenDocument",
					originalNames(media), notExamined)
			}
		})
	}
}

// TestOpenDocumentPicturesKeepTheOOXMLFoldersWorking — an OpenDocument package that already
// used a media folder is still read, and the new rule adds to it.
func TestOpenDocumentPicturesKeepTheOOXMLFoldersWorking(t *testing.T) {
	path := writeODF(t, t.TempDir(), "in.odt", "application/vnd.oasis.opendocument.text",
		odfEntry{"Pictures/media/photo.jpg", pngSignature},
		odfEntry{"Pictures/photo.jpg", pngSignature})
	media, _, err := ExtractEmbeddedMediaForProcessing(path, nil)
	if err != nil {
		t.Fatalf("ExtractEmbeddedMediaForProcessing: %v", err)
	}
	defer CleanupEmbeddedMedia(media)
	want := []string{"Pictures/media/photo.jpg", "Pictures/photo.jpg"}
	if got := originalNames(media); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("extracted %v, want %v", got, want)
	}
}

// TestOpenDocumentPictureOverThePartSizeIsDisclosed — the per-part limit is the same one OOXML
// has, and an OpenDocument picture past it is named in the notes, not skipped.
func TestOpenDocumentPictureOverThePartSizeIsDisclosed(t *testing.T) {
	big := make([]byte, MaxEmbeddedMediaSize+4096)
	path := writeODF(t, t.TempDir(), "big.odt", "application/vnd.oasis.opendocument.text",
		odfEntry{"Pictures/small.png", pngSignature},
		odfEntry{"Pictures/huge.png", big})

	media, notExamined, err := ExtractEmbeddedMediaForProcessing(path, nil)
	if err != nil {
		t.Fatalf("ExtractEmbeddedMediaForProcessing: %v", err)
	}
	defer CleanupEmbeddedMedia(media)

	if got := originalNames(media); len(got) != 1 || got[0] != "Pictures/small.png" {
		t.Errorf("extracted %v, want only Pictures/small.png", got)
	}
	joined := strings.Join(notExamined, "\n")
	if !strings.Contains(joined, `embedded part "huge.png" was not examined`) ||
		!strings.Contains(joined, fmt.Sprintf("over the %d-byte embedded cap", MaxEmbeddedMediaSize)) {
		t.Errorf("the over-size picture is not disclosed with its cause.\ngot: %q", joined)
	}
	if strings.Contains(joined, "Pictures/") {
		t.Errorf("a note repeats the part's path, which reports carry no paths of: %q", joined)
	}
}

// TestOpenDocumentPicturesPastThePartCountAreDisclosed — the count limit binds on Pictures/
// entries as it does on media/ entries, and the notes say how many were not examined.
func TestOpenDocumentPicturesPastThePartCountAreDisclosed(t *testing.T) {
	const over = 7
	entries := make([]odfEntry, 0, maxEmbeddedParts+over)
	for i := 0; i < maxEmbeddedParts+over; i++ {
		entries = append(entries, odfEntry{fmt.Sprintf("Pictures/p%05d.png", i), pngSignature})
	}
	path := writeODF(t, t.TempDir(), "many.odt", "application/vnd.oasis.opendocument.text", entries...)

	media, notExamined, err := ExtractEmbeddedMediaForProcessing(path, nil)
	if err != nil {
		t.Fatalf("ExtractEmbeddedMediaForProcessing: %v", err)
	}
	defer CleanupEmbeddedMedia(media)

	if len(media) != maxEmbeddedParts {
		t.Errorf("extracted %d parts, want exactly maxEmbeddedParts (%d)", len(media), maxEmbeddedParts)
	}
	joined := strings.Join(notExamined, "\n")
	for _, want := range []string{
		fmt.Sprintf("%d embedded part(s) beyond the %d-part limit", over, maxEmbeddedParts),
		fmt.Sprintf("container declares %d", maxEmbeddedParts+over),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("disclosure does not contain %q.\ngot:\n%s", want, joined)
		}
	}

	if got := countOpenDocumentProps(t, path); got != maxEmbeddedParts {
		t.Errorf("EmbeddedMediaCount = %d, want %d", got, maxEmbeddedParts)
	}
}

// TestOpenDocumentPicturesDirectoryEntryIsNotAPart — the Pictures/ folder's own entry holds no
// bytes and is not extracted or reported.
func TestOpenDocumentPicturesDirectoryEntryIsNotAPart(t *testing.T) {
	path := writeODF(t, t.TempDir(), "dir.odt", "application/vnd.oasis.opendocument.text",
		odfEntry{"Pictures/", nil})
	media, notExamined, err := ExtractEmbeddedMediaForProcessing(path, nil)
	if err != nil {
		t.Fatalf("ExtractEmbeddedMediaForProcessing: %v", err)
	}
	defer CleanupEmbeddedMedia(media)
	if len(media) != 0 || len(notExamined) != 0 {
		t.Errorf("a directory entry produced media %v / notes %v", originalNames(media), notExamined)
	}
}

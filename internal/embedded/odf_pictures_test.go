// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package embedded

import (
	"archive/zip"
	"bytes"
	"testing"
)

// #1195: an OpenDocument package keeps its pictures under Pictures/, which IsPartPath
// (the OOXML test: "/media/" or "/embeddings/") does not match. A picture there was
// never read, and the file reported as fully examined.

// zipEntry is one entry of a package built in memory.
type zipEntry struct {
	name   string
	body   string
	stored bool
}

// buildZip returns the parsed entries of an in-memory package.
func buildZip(t *testing.T, entries ...zipEntry) []*zip.File {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		method := zip.Deflate
		if e.stored {
			method = zip.Store
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: method})
		if err != nil {
			t.Fatalf("creating %s: %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("writing %s: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("closing zip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("reading zip: %v", err)
	}
	return zr.File
}

func TestIsOpenDocumentPackageReadsTheMimetypeEntry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []zipEntry
		want    bool
	}{
		{"text", []zipEntry{{"mimetype", "application/vnd.oasis.opendocument.text", true}}, true},
		{"spreadsheet", []zipEntry{{"mimetype", "application/vnd.oasis.opendocument.spreadsheet", true}}, true},
		{"presentation", []zipEntry{{"mimetype", "application/vnd.oasis.opendocument.presentation", true}}, true},
		{"text template", []zipEntry{{"mimetype", "application/vnd.oasis.opendocument.text-template", true}}, true},
		{"deflated mimetype", []zipEntry{{"mimetype", "application/vnd.oasis.opendocument.text", false}}, true},
		{"not first", []zipEntry{
			{"content.xml", "<x/>", false},
			{"mimetype", "application/vnd.oasis.opendocument.text", true},
		}, true},
		{"no mimetype entry", []zipEntry{{"word/document.xml", "<x/>", false}}, false},
		{"other mimetype", []zipEntry{{"mimetype", "application/epub+zip", true}}, false},
		{"empty mimetype", []zipEntry{{"mimetype", "", true}}, false},
		{"prefix cut short", []zipEntry{{"mimetype", "application/vnd.oasis.opendocument", true}}, false},
		{"mimetype in a folder", []zipEntry{{"x/mimetype", "application/vnd.oasis.opendocument.text", true}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsOpenDocumentPackage(buildZip(t, tc.entries...)); got != tc.want {
				t.Errorf("IsOpenDocumentPackage = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsPartPathInAdmitsPicturesOnlyForOpenDocument(t *testing.T) {
	for _, name := range []string{
		"Pictures/photo.jpg",
		"Pictures/100000000000000800000008ABCDEF12.png",
		"Pictures/sub/photo.jpg",
		"pictures/photo.jpg",
		"PICTURES/PHOTO.JPG",
	} {
		if !IsPartPathIn(true, name) {
			t.Errorf("IsPartPathIn(true, %q) = false; an OpenDocument picture", name)
		}
		if IsPartPathIn(false, name) {
			t.Errorf("IsPartPathIn(false, %q) = true; Pictures/ is admitted by package type, "+
				"not by name alone", name)
		}
	}

	// Not parts of either kind, whatever the package.
	for _, name := range []string{
		"Pictures/",   // the directory entry holds no bytes
		"content.xml", // body
		"meta.xml",    // properties
		"styles.xml",  // styles
		"META-INF/manifest.xml",
		"mimetype",
		"MyPictures/a.jpg", // a folder that only ends in the name
		"Thumbnails/thumbnail.png",
		"a/Pictures/b.jpg", // not at the package root
	} {
		if IsPartPathIn(true, name) {
			t.Errorf("IsPartPathIn(true, %q) = true for a name that is not a picture part", name)
		}
	}
}

// TestIsPartPathInKeepsTheOOXMLRule — the new entry point must answer exactly as
// IsPartPath for every name IsPartPath already decides, in both package kinds.
func TestIsPartPathInKeepsTheOOXMLRule(t *testing.T) {
	for _, name := range []string{
		"word/media/image1.jpg",
		"word/embeddings/oleObject1.docx",
		"xl/media/image1.png",
		"ppt/embeddings/oleObject1.xlsx",
		"Pictures/media/photo.jpg", // an OpenDocument package that already used a media folder
		"word/document.xml",
		"docProps/core.xml",
		"mediafile.jpg",
	} {
		if got, want := IsPartPathIn(false, name), IsPartPath(name); got != want {
			t.Errorf("IsPartPathIn(false, %q) = %v, IsPartPath = %v", name, got, want)
		}
		if IsPartPath(name) && !IsPartPathIn(true, name) {
			t.Errorf("IsPartPathIn(true, %q) = false but IsPartPath is true", name)
		}
	}
}

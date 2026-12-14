// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1195: the scanner now reads the pictures of an OpenDocument package (Pictures/). The write
// side has to hand the same parts to the redactor that owns their format, or a reported value
// is left in cleartext inside the copy: a reported-but-unredacted value, at exit 0.

func TestOpenDocumentPicturesAreDispatchedForEveryFormat(t *testing.T) {
	for _, tc := range []struct{ ext, mime string }{
		{".odt", "application/vnd.oasis.opendocument.text"},
		{".ods", "application/vnd.oasis.opendocument.spreadsheet"},
		{".odp", "application/vnd.oasis.opendocument.presentation"},
	} {
		t.Run(tc.ext, func(t *testing.T) {
			dir := t.TempDir()
			in := buildODF(t, filepath.Join(dir, "in"+tc.ext), tc.mime,
				odfPart{name: "content.xml", body: odfContentXML()},
				odfPart{name: "Pictures/photo.jpg", body: "EXIF " + embSSN},
				// Not a picture part: must not be dispatched.
				odfPart{name: "styles.xml", body: "<s/>"},
			)

			fd := &fakeDispatcher{outFor: rewrittenAsItsOwnType}
			or := NewOfficeRedactor(nil, nil)
			or.SetEmbeddedRedactor(fd)

			out := filepath.Join(dir, "out"+tc.ext)
			if _, err := or.RedactDocument(in, out, embMatches(), redactors.RedactionSimple); err != nil {
				t.Fatalf("RedactDocument: %v", err)
			}
			if len(fd.calls) != 1 || fd.calls[0] != "Pictures/photo.jpg" {
				t.Fatalf("dispatched %v, want exactly [Pictures/photo.jpg]", fd.calls)
			}
			parts := readPartsInsideZip(t, out)
			if got := parts["Pictures/photo.jpg"]; !bytes.Equal(got, rewrittenAsItsOwnType("Pictures/photo.jpg")) {
				t.Errorf("Pictures/photo.jpg in the copy = %d bytes, want the redactor's output", len(got))
			}
		})
	}
}

// TestOpenDocumentPictureThatKeepsTheValueFailsClosed — the residue check that guards an OOXML
// child guards a Pictures/ child the same way: a redactor that claims success and leaves the
// value behind yields no copy.
func TestOpenDocumentPictureThatKeepsTheValueFailsClosed(t *testing.T) {
	dir := t.TempDir()
	in := buildODF(t, filepath.Join(dir, "in.odt"), "application/vnd.oasis.opendocument.text",
		odfPart{name: "content.xml", body: odfContentXML()},
		odfPart{name: "Pictures/photo.jpg", body: "EXIF " + embSSN})

	or := NewOfficeRedactor(nil, nil)
	or.SetEmbeddedRedactor(&fakeDispatcher{out: []byte("EXIF still holding " + embSSN)})
	if _, err := or.RedactDocument(in, filepath.Join(dir, "out.odt"), embMatches(), redactors.RedactionSimple); err == nil {
		t.Fatal("RedactDocument accepted a picture that still holds the reported value")
	} else if !strings.Contains(err.Error(), "still present") {
		t.Errorf("error %q should say the value is still present", err.Error())
	}
}

// TestPicturesFolderOfANonOpenDocumentPackageIsNotDispatched — the folder alone is not the rule.
// The package type decides, as the scanner decides it. This package is named .odt but has no
// mimetype entry, which is how the scanner's loop sees it too.
func TestPicturesFolderOfANonOpenDocumentPackageIsNotDispatched(t *testing.T) {
	dir := t.TempDir()
	in := writeOuter(t, dir, "outer.docx", map[string][]byte{
		"Pictures/photo.jpg": []byte("EXIF " + embSSN),
	})
	fd := &fakeDispatcher{out: []byte("clean")}
	or := NewOfficeRedactor(nil, nil)
	or.SetEmbeddedRedactor(fd)

	out := filepath.Join(dir, "out.docx")
	if _, err := or.RedactDocument(in, out, embMatches(), redactors.RedactionSimple); err != nil {
		t.Fatalf("RedactDocument: %v", err)
	}
	if len(fd.calls) != 0 {
		t.Errorf("dispatched %v from a package with no OpenDocument mimetype", fd.calls)
	}
	if got := readPartsInsideZip(t, out)["Pictures/photo.jpg"]; !bytes.Contains(got, []byte(embSSN)) {
		t.Errorf("the part was rewritten although it is not a part of this package type")
	}
}

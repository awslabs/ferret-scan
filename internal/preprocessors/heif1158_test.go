// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// #1158: a HEIF container is an image the metadata preprocessor reads. These tests build only what
// the preprocessor layer needs (the exiflib tests build full Exif items); the layouts here are the
// minimum that exercises each outcome of the content it hands back.

func heif1158Box(typ string, body ...[]byte) []byte {
	var b []byte
	for _, p := range body {
		b = append(b, p...)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(8+len(b)))
	return append(append(out, typ...), b...)
}

// heif1158File is ftyp(heic) + mdat: a HEIF container with no meta box, so nothing to read and
// nothing lost.
func heif1158File() []byte {
	return append(heif1158Box("ftyp", []byte("heic"), []byte{0, 0, 0, 0}, []byte("mif1")),
		heif1158Box("mdat", []byte("compressed pixels"))...)
}

func TestHEIF1158_PreprocessorClaimsTheExtensions(t *testing.T) {
	imp := NewImageMetadataPreprocessor()
	for _, ext := range []string{".heic", ".heif", ".avif", ".HEIC"} {
		if !imp.CanProcess("photo" + ext) {
			t.Errorf("%s is not claimed", ext)
		}
	}
}

// A HEIF file with no Exif and no XMP item is processed, with no warning: nothing was missed.
func TestHEIF1158_NoItemsIsProcessedAndSilent(t *testing.T) {
	p := writeFile(t, t.TempDir(), "plain.heic", heif1158File())
	c, err := NewImageMetadataPreprocessor().Process(p)
	if err != nil || c == nil || !c.Success {
		t.Fatalf("Process: %v / %+v", err, c)
	}
	if c.ExtractionWarning != "" || c.ExtractionCause != coverage.CauseUnset {
		t.Errorf("a fully examined file carries a note: %q / %v", c.ExtractionWarning, c.ExtractionCause)
	}
}

// A meta box that declares more bytes than the file holds means the file was not fully examined: the
// preprocessor copies the extractor's payload-free warning onto the content, as cut short, and does
// not fail the file.
func TestHEIF1158_DisclosureReachesTheContent(t *testing.T) {
	truncated := append(heif1158Box("ftyp", []byte("heic"), []byte{0, 0, 0, 0}, []byte("mif1")),
		binary.BigEndian.AppendUint32(nil, 4096)...)
	truncated = append(truncated, "meta\x00\x00\x00\x00"...)
	p := writeFile(t, t.TempDir(), "cut.heic", truncated)

	c, err := NewImageMetadataPreprocessor().Process(p)
	if err != nil || c == nil || !c.Success {
		t.Fatalf("Process: %v / %+v", err, c)
	}
	if !strings.HasPrefix(c.ExtractionWarning, "image metadata may be incomplete: ") ||
		!strings.Contains(c.ExtractionWarning, "meta box") {
		t.Errorf("ExtractionWarning = %q", c.ExtractionWarning)
	}
	if c.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("ExtractionCause = %v, want cut short: part of the file WAS read", c.ExtractionCause)
	}
	if strings.Contains(c.ExtractionWarning, filepath.Base(p)) || strings.Contains(c.ExtractionWarning, "cut.heic") {
		t.Errorf("the warning names the file: %q", c.ExtractionWarning)
	}
}

// A .heic whose bytes are neither HEIF nor any image signature behaves as a .jpg with the same bytes
// does: the same outcome, and the same error. Matching, not inventing, a policy for it.
func TestHEIF1158_NotAnImageBehavesLikeTheOtherExtensions(t *testing.T) {
	dir := t.TempDir()
	body := []byte("this is plain text, not an image of any kind\n")
	var got [3]struct {
		failed bool
		msg    string
	}
	for i, ext := range []string{".heic", ".jpg", ".png"} {
		path := writeFile(t, dir, "x"+ext, body)
		c, err := NewImageMetadataPreprocessor().Process(path)
		got[i].failed = err != nil || c == nil || !c.Success
		if err != nil {
			// The path and the extension are the only things that may differ.
			got[i].msg = strings.ReplaceAll(strings.ReplaceAll(err.Error(), path, "PATH"), ext, ".EXT")
		}
	}
	if !got[1].failed {
		t.Fatalf("a .jpg holding text was processed as an image; this test pins the wrong baseline: %+v", got)
	}
	if got[0] != got[1] || got[0] != got[2] {
		t.Errorf(".heic %+v, .jpg %+v, .png %+v: the three must agree", got[0], got[1], got[2])
	}
}

// isValidImageFormat is the check that separates "an image without EXIF" from "not an image": it
// accepts a HEIF brand, major or compatible, and refuses a non-HEIF ISO file.
func TestHEIF1158_IsValidImageFormatByBrand(t *testing.T) {
	imp := NewImageMetadataPreprocessor()
	dir := t.TempDir()
	ftyp := func(major string, compat ...string) []byte {
		parts := [][]byte{[]byte(major), {0, 0, 0, 0}}
		for _, c := range compat {
			parts = append(parts, []byte(c))
		}
		return heif1158Box("ftyp", parts...)
	}
	cases := []struct {
		name string
		file []byte
		want bool
	}{
		{"heic major", ftyp("heic"), true},
		{"avif major", ftyp("avif", "mif1"), true},
		{"garbage major, heic compatible", ftyp("zzzz", "mif1"), true},
		{"mp4", ftyp("isom", "mp41"), false},
		{"quicktime", ftyp("qt  "), false},
	}
	for _, tc := range cases {
		if got := imp.isValidImageFormat(writeFile(t, dir, "f.bin", tc.file)); got != tc.want {
			t.Errorf("%s: isValidImageFormat = %v, want %v", tc.name, got, tc.want)
		}
	}
}

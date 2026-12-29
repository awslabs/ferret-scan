// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office_test

// #1266: two pictures of one document that carry the same reported value (one position, one Artist
// name) were taken for two findings on one line, because every picture's metadata is numbered from
// line 1 and the overlap pass identified a line by its number and its text alone. The group could not
// be located in the document's own XML, and no copy was written. Each picture is now its own file for
// the overlap pass, so each is rewritten like a single picture.

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// sharedPicture builds the n-th picture of a document. The pictures of one document differ in a byte
// that nothing reports (the JFIF density of a JPEG, a private chunk of a PNG, a spare IFD entry
// value of a TIFF), so they are different files that carry one reported value.
type sharedPicture struct {
	name  string
	ext   string
	value string // what the scan reports from every picture
	// perPicture is how many findings one picture gives for the value: the default configuration
	// reports a name as AUTHOR_INFO and as PERSON_NAME.
	perPicture int
	build      func(n int) []byte
	// refused is true when no redactor rewrites the picture, so the document must be refused.
	refused bool
}

func jfifVariant(n int) []byte {
	b := slices.Clone(jpegWith(exifAPP1(exifBlock([]ifdEntry{asciiEntry(0x013B, sfName)}, nil))))
	// jpegWith puts the segments after the JFIF header; the density sits at bytes 14 and 15 of tinyJPEG.
	binary.BigEndian.PutUint16(b[14:], uint16(1+n))
	return b
}

func sharedPictures() []sharedPicture {
	return []sharedPicture{
		{name: "jpg_artist_name", ext: ".jpg", value: sfName, perPicture: 2, build: jfifVariant},
		{name: "jpg_position", ext: ".jpg", value: sfGPS, perPicture: 1, build: func(n int) []byte {
			b := slices.Clone(jpegWith(exifAPP1(exifBlock(nil, gpsEntries(false)))))
			binary.BigEndian.PutUint16(b[14:], uint16(1+n))
			return b
		}},
		{name: "png_position", ext: ".png", value: sfGPS, perPicture: 1, build: func(n int) []byte {
			return pngWith(pngChunk("eXIf", exifBlock(nil, gpsEntries(false))), pngChunk("teSt", []byte{byte(n)}))
		}},
		{name: "tiff_position", ext: ".tif", value: sfGPS, perPicture: 1, refused: true, build: func(int) []byte {
			return tinyTIFF(gpsEntries(false))
		}},
	}
}

// documentWith places pictures in a container of the given kind.
func documentWith(t testing.TB, container, bodyText string, ext string, pictures [][]byte) (string, []byte) {
	t.Helper()
	name := "photos__in." + container
	var ms []member
	for i, p := range pictures {
		base := "image" + string(rune('1'+i)) + ext
		switch container {
		case "docx":
			ms = append(ms, member{"word/media/" + base, p})
		case "xlsx":
			ms = append(ms, member{"xl/media/" + base, p})
		case "pptx":
			ms = append(ms, member{"ppt/media/" + base, p})
		default:
			ms = append(ms, member{"Pictures/photo" + string(rune('1'+i)) + ext, p})
		}
	}
	switch container {
	case "docx":
		run := ""
		if bodyText != "" {
			run = `<w:r><w:t>` + bodyText + `</w:t></w:r>`
		}
		return name, docxWith(t, run, ms...)
	case "xlsx":
		return name, xlsxWith(t, ms...)
	case "pptx":
		run := ""
		if bodyText != "" {
			run = `<a:r><a:t>` + bodyText + `</a:t></a:r>`
		}
		return name, pptxWith(t, run, ms...)
	case "odt":
		return name, odfWith(t, "text", ms...)
	case "odp":
		return name, odfWith(t, "presentation", ms...)
	}
	t.Fatalf("unknown container %q", container)
	return "", nil
}

// countReported is how many findings carry the value.
func countReported(ms []detector.Match, value string) int {
	n := 0
	for _, m := range ms {
		if strings.Contains(m.Text, value) {
			n++
		}
	}
	return n
}

// redactShared writes the document, redacts it and, when a copy is expected, scans the copy. It
// returns the scan of the original and of the copy.
func redactShared(t *testing.T, name string, data []byte, strategy string, wantCopy bool, value string, wantFindings int) {
	t.Helper()
	cfg := config.LoadConfigOrDefault("")
	dir := t.TempDir()
	in := filepath.Join(dir, name)
	if err := os.WriteFile(in, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "redacted")
	res, err := core.RedactFile(core.RedactConfig{FilePath: in, OutputDir: out, Strategy: strategy, Config: cfg})
	written := filesUnder(t, out)
	if !wantCopy {
		if err == nil {
			t.Fatalf("no redactor rewrites this picture, yet the document was written (%v); the copy holds the value", written)
		}
		if strings.Contains(err.Error(), "overlapping group") {
			t.Fatalf("refused for the wrong reason: %v", err)
		}
		if len(written) > 0 {
			t.Fatalf("refused with %v, but files were left in the output directory: %v", err, written)
		}
		return
	}
	if err != nil {
		t.Fatalf("RedactFile: %v", err)
	}
	if got := countReported(res.Matches, value); got != wantFindings {
		t.Fatalf("fixture: want %d findings of %q, got %d (%s)", wantFindings, value, got, describe(res.Matches))
	}
	if len(written) != 1 {
		t.Fatalf("want one redacted copy, got %v", written)
	}
	again, err := core.ScanFile(core.ScanConfig{FilePath: written[0], EnablePreprocessors: true, Config: cfg})
	if err != nil {
		t.Fatalf("scanning the copy: %v", err)
	}
	if reported(again.Matches, value) {
		t.Errorf("a scan of the copy reports %q again (%s)", value, describe(again.Matches))
	}
	// The whole result: a scan of the copy reports nothing at all, not only not this value. The one
	// exception is a body name under the synthetic strategy, which is replaced by another made-up name
	// that the person-name check reports in its turn.
	syntheticName := strategy == "synthetic" && strings.Contains(name, "body")
	if len(again.Matches) != 0 && !syntheticName {
		t.Errorf("a scan of the copy reports %s; it must report nothing", describe(again.Matches))
	}
}

// Two pictures with one value, in every container, every picture kind, every strategy where it is
// cheap: the first container takes all three strategies.
func TestPicturesSharingAValueGetACopy_1266(t *testing.T) {
	for _, p := range sharedPictures() {
		for i, c := range []string{"docx", "xlsx", "pptx", "odt", "odp"} {
			strategies := allStrategies
			if i > 0 {
				strategies = []string{"format_preserving"}
			}
			for _, s := range strategies {
				t.Run(p.name+"/"+c+"/"+s, func(t *testing.T) {
					name, data := documentWith(t, c, "", p.ext, [][]byte{p.build(0), p.build(1)})
					redactShared(t, name, data, s, !p.refused, p.value, 2*p.perPicture)
				})
			}
		}
	}
}

// Three pictures, a picture stored under two part names, and the value also written in the body
// (where it is a real group of findings on one line of one part, which still has to be written).
func TestPicturesSharingAValueVariants_1266(t *testing.T) {
	p := sharedPictures()[0]
	cases := []struct {
		name     string
		body     string
		pictures [][]byte
		want     int
	}{
		{"three_pictures", "", [][]byte{p.build(0), p.build(1), p.build(2)}, 6},
		{"one_picture_stored_twice", "", [][]byte{p.build(0), p.build(0)}, 4},
		{"value_also_in_the_body", "Photographs by " + sfName + ".", [][]byte{p.build(0), p.build(1)}, 5},
	}
	for _, c := range cases {
		for _, s := range allStrategies {
			t.Run(c.name+"/"+s, func(t *testing.T) {
				name, data := documentWith(t, "docx", c.body, p.ext, c.pictures)
				if c.body != "" {
					name = "body_" + name
				}
				redactShared(t, name, data, s, true, sfName, c.want)
			})
		}
	}
}

// Decoys: two pictures with two different values were never refused, and still get a copy.
func TestPicturesWithDifferentValuesStillGetACopy_1266(t *testing.T) {
	a := jfifVariant(0)
	b := slices.Clone(jpegWith(exifAPP1(exifBlock([]ifdEntry{asciiEntry(0x013B, "Casey Sample-Rivera")}, nil))))
	binary.BigEndian.PutUint16(b[14:], 2)
	for _, s := range allStrategies {
		t.Run(s, func(t *testing.T) {
			name, data := documentWith(t, "docx", "", ".jpg", [][]byte{a, b})
			redactShared(t, name, data, s, true, sfName, 2)
		})
	}
}

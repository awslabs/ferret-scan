// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package image

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// jpegWithImageDescription returns a tiny JPEG whose EXIF APP1 segment holds one ASCII
// ImageDescription (tag 0x010E) tag, so the exif walker has a real field to report.
func jpegWithImageDescription(t *testing.T, desc string) []byte {
	t.Helper()
	var plain bytes.Buffer
	if err := jpeg.Encode(&plain, image.NewGray(image.Rect(0, 0, 4, 3)), nil); err != nil {
		t.Fatal(err)
	}
	text := append([]byte(desc), 0) // ASCII values are NUL terminated
	var tiff bytes.Buffer
	tiff.WriteString("II")
	binary.Write(&tiff, binary.LittleEndian, uint16(42))
	binary.Write(&tiff, binary.LittleEndian, uint32(8)) // IFD0 follows the 8-byte header
	binary.Write(&tiff, binary.LittleEndian, uint16(1)) // one entry
	binary.Write(&tiff, binary.LittleEndian, uint16(0x010E))
	binary.Write(&tiff, binary.LittleEndian, uint16(2)) // ASCII
	binary.Write(&tiff, binary.LittleEndian, uint32(len(text)))
	binary.Write(&tiff, binary.LittleEndian, uint32(8+2+12+4)) // value sits after the IFD
	binary.Write(&tiff, binary.LittleEndian, uint32(0))        // no next IFD
	tiff.Write(text)

	payload := append([]byte("Exif\x00\x00"), tiff.Bytes()...)
	var seg bytes.Buffer
	seg.Write([]byte{0xFF, 0xE1})
	binary.Write(&seg, binary.BigEndian, uint16(len(payload)+2))
	seg.Write(payload)

	out := append([]byte{}, plain.Bytes()[:2]...) // SOI
	out = append(out, seg.Bytes()...)
	return append(out, plain.Bytes()[2:]...)
}

func TestImageRedactorSettersAndNames(t *testing.T) {
	r := NewImageMetadataRedactor(nil, nil)

	if r.GetName() != "image_metadata_redactor" || r.GetComponentName() != "image_metadata_redactor" {
		t.Errorf("names = %q / %q", r.GetName(), r.GetComponentName())
	}

	got := r.GetSupportedStrategies()
	want := []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving, redactors.RedactionSynthetic}
	if len(got) != len(want) {
		t.Fatalf("strategies = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("strategy[%d] = %v, want %v", i, got[i], want[i])
		}
	}

	// Every declared-unimplemented type is also a supported one, with and without the dot, and
	// JPEG/PNG (the formats that are implemented) are not on the list.
	un := r.UnimplementedTypes()
	supported := map[string]bool{}
	for _, ty := range r.GetSupportedTypes() {
		supported[ty] = true
	}
	for ty := range un {
		if !supported[ty] {
			t.Errorf("%q is declared unimplemented but is not a supported type", ty)
		}
	}
	for _, ty := range []string{".jpg", "jpg", ".jpeg", ".png", "png"} {
		if _, bad := un[ty]; bad {
			t.Errorf("%q is implemented and must not be declared unimplemented", ty)
		}
	}
	if len(un) != 10 {
		t.Errorf("UnimplementedTypes has %d keys, want 10 (5 formats x with/without dot)", len(un))
	}

	// The setters store what they are given, and a threshold outside [0,1] is ignored.
	r.SetPositionCorrelationEnabled(true)
	r.SetFallbackToSimple(true)
	r.SetPreserveImageQuality(false)
	r.SetConfidenceThreshold(0.4)
	r.SetConfidenceThreshold(1.5)
	r.SetConfidenceThreshold(-0.1)
	stats := r.GetPositionCorrelationStats()
	if stats["confidence_threshold"] != 0.4 {
		t.Errorf("confidence_threshold = %v, want 0.4 (out-of-range values must be ignored)", stats["confidence_threshold"])
	}
	if stats["preserve_quality"] != false || stats["correlator_type"] != "not_applicable" ||
		stats["correlation_enabled"] != false || stats["fallback_enabled"] != false {
		t.Errorf("stats = %v", stats)
	}
	if stats["supported_formats"] != 8 {
		t.Errorf("supported_formats = %v, want 8", stats["supported_formats"])
	}
	if !r.enablePositionCorrelation || !r.fallbackToSimple {
		t.Error("setters did not store their flags")
	}
}

func TestImageRedactorIsImageFileAndSupportedTypes(t *testing.T) {
	r := NewImageMetadataRedactor(nil, nil)
	for p, want := range map[string]bool{
		"a.jpg": true, "a.JPEG": true, "dir/a.png": true, "a.tif": true, "a.webp": true,
		"a.txt": false, "a": false, "a.jpg.bak": false,
	} {
		if got := r.IsImageFile(p); got != want {
			t.Errorf("IsImageFile(%q) = %v, want %v", p, got, want)
		}
	}
	types := r.GetSupportedTypes()
	if !sort.StringsAreSorted(types[:2]) || types[0] != ".bmp" || types[1] != "bmp" {
		t.Errorf("types must be sorted by extension, dotted form first: %v", types)
	}
}

func TestImageRedactorGetImageMetadataReadsExifAndDimensions(t *testing.T) {
	r := NewImageMetadataRedactor(nil, nil)
	dir := t.TempDir()

	exifPath := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(exifPath, jpegWithImageDescription(t, "Quarterly report"), 0o600); err != nil {
		t.Fatal(err)
	}
	md, err := r.GetImageMetadata(exifPath)
	if err != nil {
		t.Fatal(err)
	}
	if md.Format != FormatJPEG || md.Dimensions.Width != 4 || md.Dimensions.Height != 3 || md.FileSize == 0 {
		t.Errorf("metadata = %+v", md)
	}
	if !md.HasEXIF {
		t.Fatalf("EXIF segment was not read: %+v", md)
	}
	found := false
	for k, v := range md.EXIFData {
		if strings.Contains(v, "Quarterly report") {
			found = true
			if k != "ImageDescription" {
				t.Errorf("field name = %q, want ImageDescription", k)
			}
		}
	}
	if !found {
		t.Errorf("walker did not report the ImageDescription value: %v", md.EXIFData)
	}

	// A PNG carries no EXIF here, and a non-image extension with a PNG header is sniffed.
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, image.NewGray(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	pngPath := filepath.Join(dir, "pic.png")
	if err := os.WriteFile(pngPath, pngBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	md, err = r.GetImageMetadata(pngPath)
	if err != nil || md.Format != FormatPNG || md.HasEXIF || md.Dimensions.Width != 2 {
		t.Errorf("png metadata = %+v, %v", md, err)
	}

	if _, err := r.GetImageMetadata(filepath.Join(dir, "missing")); err == nil ||
		!strings.Contains(err.Error(), "failed to detect image format") {
		t.Errorf("missing extensionless file: %v", err)
	}
}

func TestImageRedactorHasSensitiveMetadata(t *testing.T) {
	r := NewImageMetadataRedactor(nil, nil)
	fields := r.GetEXIFFields()
	if len(fields) == 0 {
		t.Fatal("no sensitive EXIF fields declared")
	}
	seen := map[string]bool{}
	for _, f := range fields {
		if f == "" || seen[f] {
			t.Errorf("field list has an empty or duplicate entry %q", f)
		}
		seen[f] = true
	}
	for _, must := range []string{"GPS Latitude", "GPS Longitude", "Artist", "Camera Serial Number"} {
		if !seen[must] {
			t.Errorf("sensitive field %q is missing from GetEXIFFields", must)
		}
	}

	if r.HasSensitiveMetadata(&ImageMetadata{HasEXIF: false, EXIFData: map[string]string{fields[0]: "x"}}) {
		t.Error("an image without EXIF must report no sensitive metadata")
	}
	if r.HasSensitiveMetadata(&ImageMetadata{HasEXIF: true, EXIFData: map[string]string{"Orientation": "1"}}) {
		t.Error("a harmless field must not count")
	}
	if !r.HasSensitiveMetadata(&ImageMetadata{HasEXIF: true, EXIFData: map[string]string{"Artist": "Jane"}}) {
		t.Error("an Artist field must count")
	}
}

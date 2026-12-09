// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractexiflib

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// exifJPEG builds a JPEG whose Exif APP1 holds a little-endian TIFF with an IFD0 of two ASCII tags:
// Make (0x010F, stored out of line because it is longer than 4 bytes) and Model (0x0110, inline).
func exifJPEG(make_, model string) []byte {
	le := binary.LittleEndian
	mk, md := make_+"\x00", model+"\x00" // ASCII values are NUL terminated
	const ifdStart, entries = 8, 2
	valueOff := ifdStart + 2 + entries*12 + 4

	tiff := make([]byte, valueOff)
	copy(tiff, "II*\x00")
	le.PutUint32(tiff[4:], ifdStart)
	le.PutUint16(tiff[ifdStart:], entries)
	entry := func(i int, tag uint16, n int, off uint32, inline string) {
		e := tiff[ifdStart+2+i*12:]
		le.PutUint16(e, tag)
		le.PutUint16(e[2:], 2) // type ASCII
		le.PutUint32(e[4:], uint32(n))
		if inline != "" {
			copy(e[8:12], inline)
			return
		}
		le.PutUint32(e[8:], off)
	}
	if len(md) > 4 {
		panic("model must fit inline")
	}
	entry(0, 0x010F, len(mk), uint32(valueOff), "")
	entry(1, 0x0110, len(md), 0, md)
	tiff = append(tiff, mk...)

	return jpegWith(jpegSeg(0xE1, append([]byte("Exif\x00\x00"), tiff...)))
}

// TestExtractExifWalksEveryDecodedTag pins exifWalker.Walk: every tag the decoder visits lands in
// Tags under its field name with the decoder's string rendering of the value.
func TestExtractExifWalksEveryDecodedTag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "photo.jpg")
	if err := os.WriteFile(path, exifJPEG("AcmeCam", "X1"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ExtractExif(path)
	if err != nil {
		t.Fatalf("ExtractExif: %v", err)
	}
	if data.FilePath != path {
		t.Errorf("FilePath = %q, want %q", data.FilePath, path)
	}
	if got, want := data.Tags["Make"], `"AcmeCam"`; got != want {
		t.Errorf(`Tags["Make"] = %q, want %q`, got, want)
	}
	if got, want := data.Tags["Model"], `"X1"`; got != want {
		t.Errorf(`Tags["Model"] = %q, want %q`, got, want)
	}
}

func TestExifWalkerSkipsNilTag(t *testing.T) {
	w := &exifWalker{tags: map[string]string{}}
	if err := w.Walk("Make", nil); err != nil {
		t.Fatalf("Walk(nil tag) = %v, want nil", err)
	}
	if len(w.tags) != 0 {
		t.Errorf("a nil tag must add nothing, got %v", w.tags)
	}
}

// TestGetSortedKeys pins the ordering and the three raw GPS keys it hides (the preprocessor renders
// GPS from the derived decimal fields instead).
func TestGetSortedKeys(t *testing.T) {
	d := &ExifData{Tags: map[string]string{
		"Model": "m", "Make": "k", "Artist": "a",
		"GPSLatitude": "x", "GPSLongitude": "y", "GPSTimeStamp": "z",
		"GPSAltitude": "5", // not hidden: only the three raw fields are
	}}
	want := []string{"Artist", "GPSAltitude", "Make", "Model"}
	if got := d.GetSortedKeys(); !reflect.DeepEqual(got, want) {
		t.Errorf("GetSortedKeys() = %v, want %v", got, want)
	}
	if got := (&ExifData{}).GetSortedKeys(); len(got) != 0 {
		t.Errorf("no tags must give no keys, got %v", got)
	}
}

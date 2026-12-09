// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractexiflib

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// #1163: the TIFF pre-check written for HEIF in #1158 now guards every format whose Exif reaches
// exif.Decode. Each crafted block below makes the decoder allocate gigabytes or loop (measured on main:
// ptr-short/ptr-long2 ask for one 12,889,096,192-byte block, the cycle and amplify shapes 3.4-3.8 GB).
// The block is wrapped as a TIFF file, a JPEG APP1, a PNG eXIf chunk and a raw "Exif" block; the guard
// must refuse each wrapping before the decoder runs, and ExtractExif must say so.

func guard1163Wrap(kind string, tiff []byte) []byte {
	switch kind {
	case "tif":
		return tiff
	case "jpg":
		app := append([]byte("Exif\x00\x00"), tiff...)
		b := []byte{0xFF, 0xD8, 0xFF, 0xE1}
		b = binary.BigEndian.AppendUint16(b, uint16(len(app)+2))
		return append(append(b, app...), 0xFF, 0xD9)
	case "png":
		return pngWith(pngChunk("eXIf", tiff))
	}
	return nil
}

func TestExif1163_GuardRefusesCraftedBlocksInEveryWrapping(t *testing.T) {
	blocks := map[string][]byte{
		"ptr-short":   heif1158TIFFPtr(3, 1),
		"ptr-long2":   heif1158TIFFPtr(4, 2),
		"cycle-int16": heif1158TIFFCycleInt16(),
		"amplify":     heif1158TIFFAmplify(2700, 30_000),
	}
	for name, tiff := range blocks {
		for _, kind := range []string{"tif", "jpg", "png"} {
			t.Run(name+"."+kind, func(t *testing.T) {
				b := guard1163Wrap(kind, tiff)
				if kind != "png" && exifBlockIsSafe(bytes.NewReader(b)) {
					t.Fatal("exifBlockIsSafe accepted a block the decoder turns into gigabytes or a loop")
				}
				d, err := ExtractExif(heif1158Write(t, "x."+kind, b))
				if err != nil || d == nil || d.ExtractionWarning != exifWarning1163 {
					t.Fatalf("err=%v data=%+v, want the not-examined warning", err, d)
				}
			})
		}
	}
	t.Run("raw Exif header", func(t *testing.T) {
		b := append([]byte("Exif\x00\x00"), heif1158TIFFPtr(3, 1)...)
		if exifBlockIsSafe(bytes.NewReader(b)) {
			t.Fatal("accepted")
		}
	})
}

// Controls: a legitimate block reads exactly as before and carries no warning, in each wrapping.
func TestExif1163_GuardAcceptsALegitimateBlock(t *testing.T) {
	for _, kind := range []string{"tif", "jpg", "png"} {
		d, err := ExtractExif(heif1158Write(t, "ok."+kind, guard1163Wrap(kind, heif1158TIFF())))
		if err != nil || d.Tags["GPSLatitudeDecimal"] != "47.620500" || d.ExtractionWarning != "" {
			t.Errorf("%s: err=%v data=%+v", kind, err, d)
		}
	}
}

// A refused block must not hide the file's other metadata: the warning rides alongside it.
func TestExif1163_RefusedBlockKeepsOtherMetadata(t *testing.T) {
	app := append([]byte("Exif\x00\x00"), heif1158TIFFPtr(3, 1)...)
	b := []byte{0xFF, 0xD8, 0xFF, 0xFE, 0, 8, 'h', 'e', 'l', 'l', 'o', '!', 0xFF, 0xE1}
	b = binary.BigEndian.AppendUint16(b, uint16(len(app)+2))
	b = append(append(b, app...), 0xFF, 0xD9)
	d, err := ExtractExif(heif1158Write(t, "c.jpg", b))
	if err != nil || d.ExtractionWarning == "" || d.Tags["JFIF_Comment"] == "" {
		t.Fatalf("err=%v data=%+v", err, d)
	}
}

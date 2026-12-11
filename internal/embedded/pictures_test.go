// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package embedded

import (
	"encoding/binary"
	"hash/crc32"
	"testing"
)

// #1197 item 5: a picture a limit kept from being read is named only when it holds a block the image
// reader reports from.

func seg(marker byte, body string) []byte {
	out := []byte{0xFF, marker, 0, 0}
	binary.BigEndian.PutUint16(out[2:], uint16(len(body)+2))
	return append(out, body...)
}

// jpegOf is SOI, the segments, a scan header and EOI.
func jpegOf(segs ...[]byte) []byte {
	out := []byte{0xFF, 0xD8}
	for _, s := range segs {
		out = append(out, s...)
	}
	return append(out, 0xFF, 0xDA, 0x00, 0x02, 0x3F, 0x00, 0xFF, 0xD9)
}

func chunk(typ, data string) []byte {
	out := make([]byte, 4, 12+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	out = append(out, typ+data...)
	crc := make([]byte, 4)
	binary.BigEndian.PutUint32(crc, crc32.ChecksumIEEE([]byte(typ+data)))
	return append(out, crc...)
}

func pngOf(chunks ...[]byte) []byte {
	out := []byte("\x89PNG\r\n\x1a\n")
	out = append(out, chunk("IHDR", "\x00\x00\x00\x01\x00\x00\x00\x01\x08\x00\x00\x00\x00")...)
	for _, c := range chunks {
		out = append(out, c...)
	}
	return append(out, chunk("IEND", "")...)
}

func TestPictureHoldsMetadata(t *testing.T) {
	jfif := seg(0xE0, "JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
	exif := seg(0xE1, "Exif\x00\x00II*\x00\x08\x00\x00\x00")
	xmp := seg(0xE1, "http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta/>")
	xmpExt := seg(0xE1, "http://ns.adobe.com/xmp/extension/\x00guid")
	iptc := seg(0xED, "Photoshop 3.0\x008BIM")
	comment := seg(0xFE, "CREATOR: gd-jpeg v1.0")
	icc := seg(0xE2, "ICC_PROFILE\x00\x01\x01")
	for _, tc := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"JPEG with Exif", jpegOf(jfif, exif), true},
		{"JPEG with XMP", jpegOf(jfif, xmp), true},
		{"JPEG with extended XMP", jpegOf(xmpExt), true},
		{"JPEG with IPTC", jpegOf(iptc), true},
		{"JPEG with Exif after an ICC profile", jpegOf(jfif, icc, exif), true},
		{"JPEG with a comment only", jpegOf(jfif, comment), false},
		{"JPEG with an ICC profile only", jpegOf(jfif, icc), false},
		{"JPEG with no segment", jpegOf(), false},
		{"JPEG whose Exif follows the scan", append(jpegOf(jfif)[:len(jpegOf(jfif))-2], append(exif, 0xFF, 0xD9)...), false},
		{"JPEG with an Exif segment right after a scan marker", append([]byte{0xFF, 0xD8, 0xFF, 0xDA}, exif...), false},
		{"JPEG whose length runs past the bytes", jpegOf(jfif, exif)[:len(jfif)+8], false},
		{"JPEG with a length below 2", append([]byte{0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x01}, "Exif\x00\x00"...), false},
		{"JPEG with a stray byte between segments", append(append([]byte{0xFF, 0xD8}, jfif...), append([]byte{0x00}, exif...)...), false},
		{"PNG with tEXt", pngOf(chunk("tEXt", "Author\x00J")), true},
		{"PNG with zTXt", pngOf(chunk("zTXt", "Author\x00\x00x")), true},
		{"PNG with iTXt", pngOf(chunk("iTXt", "XML:com.adobe.xmp\x00\x00\x00\x00\x00<x/>")), true},
		{"PNG with eXIf", pngOf(chunk("eXIf", "II*\x00")), true},
		{"PNG with tEXt after its image data", pngOf(chunk("IDAT", "\x78\x9c"), chunk("tEXt", "a\x00b")), true},
		{"PNG with no text", pngOf(chunk("IDAT", "\x78\x9c"), chunk("pHYs", "\x00\x00\x00\x01\x00\x00\x00\x01\x00")), false},
		{"PNG whose chunk length runs past the bytes", pngOf(chunk("IDAT", "\x78\x9c"))[:20], false},
		{"neither", []byte("GIF89a"), false},
		{"empty", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PictureHoldsMetadata(tc.b); got != tc.want {
				t.Errorf("PictureHoldsMetadata = %v, want %v", got, tc.want)
			}
		})
	}
	// Fill bytes (0xFF repeated) and markers without a length are stepped over.
	filled := append([]byte{0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xD0}, exif...)
	if !PictureHoldsMetadata(filled) {
		t.Error("fill bytes and a restart marker before the Exif segment hid it")
	}
}

func TestMetadataSignaturesAreTheOnesTheWalkLooksFor(t *testing.T) {
	sigs := MetadataSignatures()
	if len(sigs) != 4 {
		t.Fatalf("%d signatures", len(sigs))
	}
	for _, s := range sigs {
		marker := byte(0xE1)
		if string(s) == "Photoshop 3.0\x00" {
			marker = 0xED
		}
		if !PictureHoldsMetadata(jpegOf(seg(marker, string(s)))) {
			t.Errorf("a segment opening with %q is not recognised", s)
		}
	}
}

func FuzzPictureHoldsMetadata(f *testing.F) {
	f.Add(jpegOf(seg(0xE1, "Exif\x00\x00")))
	f.Add(pngOf(chunk("tEXt", "a\x00b")))
	f.Add([]byte{0xFF, 0xD8, 0xFF, 0xFF, 0xFF})
	f.Add([]byte("\x89PNG\r\n\x1a\n\xff\xff\xff\xfftEXt"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = PictureHoldsMetadata(b)
	})
}

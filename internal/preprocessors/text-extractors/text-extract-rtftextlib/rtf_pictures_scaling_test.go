// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import (
	"encoding/binary"
	"encoding/hex"
	"runtime"
	"strings"
	"testing"
)

// TestPictureDecodingIsLinearInInputSize is the structural guard on ExtractPictures: four times the
// pictures allocates about four times the bytes. Every picture is distinct (its Exif block carries its
// own number), so a decoder that rescanned the document per picture could not hide behind identical
// repeats, and the number found is checked at both sizes so the ratio is not taken over nothing.
func TestPictureDecodingIsLinearInInputSize(t *testing.T) {
	doc := func(n int) []byte {
		var b strings.Builder
		for i := 0; i < n; i++ {
			pic := exifJPEG()
			id := make([]byte, 4)
			binary.BigEndian.PutUint32(id, uint32(i))
			pic = append(pic[:len(pic)-2], append(id, 0xFF, 0xD9)...)
			b.WriteString("{\\pict\\jpegblip\\picw8\\pich8 " + hex.EncodeToString(pic) + "}\\par\n")
		}
		return []byte(rtf(b.String()))
	}
	allocated := func(data []byte, want int) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		got := ExtractPictures(data)
		runtime.ReadMemStats(&after)
		if len(got.Found) != want {
			t.Fatalf("found %d pictures, want %d", len(got.Found), want)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := doc(250), doc(1000)
	base, big := allocated(small, 250), allocated(large, 1000)
	ratio := float64(big) / float64(base)
	t.Logf("4x the pictures allocated %.2fx (%d -> %d bytes; input %d -> %d bytes)", ratio, base, big, len(small), len(large))
	if ratio < 4/1.4 || ratio > 4*1.4 {
		t.Errorf("4x the pictures allocated %.2fx; linear decoding allocates about 4x", ratio)
	}
}

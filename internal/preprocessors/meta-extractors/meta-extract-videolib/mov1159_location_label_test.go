// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractvideolib

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #1159: the extractor wrote a label of its own, "Apple QuickTime Location", into Properties when its
// raw text scrape found a coordinate, and the METADATA validator reported that constant as a second GPS
// finding. The scrape only handled the location key because applyAppleKeyValue returned before marking
// it decoded, and only ran on files whose key table fell inside a printable 32 KB window, so the same
// tags gave one finding or two depending on file size and box order.

const (
	mov1159Key   = "com.apple.quicktime.location.ISO6709"
	mov1159Value = "+47.6205-122.3493+056.000/"
	mov1159Label = "Apple QuickTime Location"
)

// mov1159Layout is one file shape. ffmpeg writes the key table under moov/udta/meta, with an ISO
// version/flags word; an iPhone writes it under moov/meta with none.
type mov1159Layout struct {
	name      string
	mdat      int64 // payload bytes declared by the mdat box
	sparse    bool  // payload is a hole instead of printable filler
	moovFirst bool
	qtMeta    bool // moov/meta without version/flags, instead of moov/udta/meta
}

// mov1159Layouts are the four files of the issue, each in both meta placements. The sizes mirror the
// issue's table: a 2.5 KB clip, a 570 KB file, the same with moov first, and a table past the first
// 5 MB scraped (10 MB; sparse, so it costs no memory and no disk blocks).
func mov1159Layouts() []mov1159Layout {
	var out []mov1159Layout
	for _, qt := range []bool{false, true} {
		suffix := "/udta-meta"
		if qt {
			suffix = "/moov-meta"
		}
		out = append(out,
			mov1159Layout{name: "small, moov after mdat" + suffix, mdat: 512, qtMeta: qt},
			mov1159Layout{name: "570KB, moov after mdat" + suffix, mdat: 570_000, qtMeta: qt},
			mov1159Layout{name: "570KB, moov before mdat" + suffix, mdat: 570_000, moovFirst: true, qtMeta: qt},
			mov1159Layout{name: "10MB, moov after mdat" + suffix, mdat: 10 << 20, sparse: true, qtMeta: qt},
		)
	}
	return out
}

func mov1159MoovBox(qtMeta bool) []byte {
	keys := keysTable(mov1159Key, "com.apple.quicktime.make", "encoder")
	ilst := qtBox("ilst", concat(
		dataItem(1, appleDataTypeUTF8, mov1159Value),
		dataItem(2, appleDataTypeUTF8, "Apple"),
		dataItem(3, appleDataTypeUTF8, "Lavf63.1.102"),
	))
	hdlr := qtBox("hdlr", concat(make([]byte, 8), []byte("mdta"), make([]byte, 13)))
	if qtMeta {
		return qtBox("moov", qtBox("meta", concat(hdlr, keys, ilst)))
	}
	iso := append([]byte{0, 0, 0, 0}, concat(hdlr, keys, ilst)...)
	return qtBox("moov", qtBox("udta", qtBox("meta", iso)))
}

// mov1159Build writes the layout to dir and returns its path. Printable filler keeps the scrape's
// "first 1 KB is more than 30% text" gate open, which is what real files with a text-heavy mdat do
// and what made the label appear; a sparse payload leaves it closed.
func mov1159Build(t *testing.T, dir string, l mov1159Layout) string {
	t.Helper()
	moov := mov1159MoovBox(l.qtMeta)
	mdatHeader := make([]byte, 8)
	binary.BigEndian.PutUint32(mdatHeader[0:4], uint32(8+l.mdat)) //nolint:gosec // bounded test sizes
	copy(mdatHeader[4:8], "mdat")

	var buf bytes.Buffer
	buf.Write(qtBox("ftyp", []byte("qt  \x00\x00\x00\x00qt  ")))
	if l.moovFirst {
		buf.Write(moov)
	}
	buf.Write(mdatHeader)
	path := filepath.Join(dir, strings.NewReplacer("/", "_", " ", "_", ",", "").Replace(l.name)+".mov")
	if l.sparse {
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		end := int64(buf.Len()) + l.mdat
		if err := f.Truncate(end); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(moov, end); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	buf.Write(bytes.Repeat([]byte("abcdefgh "), int(l.mdat)/9+1)[:l.mdat])
	if !l.moovFirst {
		buf.Write(moov)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestMov1159LocationIsOneCoordinateAndNoLabel: whatever the size, box order or meta placement, the
// file's location is the coordinate and nothing else. Costs: the largest layout is a 10 MB sparse file
// (no resident memory beyond the walk's own); the whole test runs in well under a second.
func TestMov1159LocationIsOneCoordinateAndNoLabel(t *testing.T) {
	dir := t.TempDir()
	for _, l := range mov1159Layouts() {
		t.Run(l.name, func(t *testing.T) {
			path := mov1159Build(t, dir, l)
			md, err := ExtractVideoMetadataWithContext(context.Background(), path)
			if err != nil {
				t.Fatalf("extract: %v", err)
			}
			if math.Abs(md.GPSLatitude-47.6205) > 1e-6 || math.Abs(md.GPSLongitude+122.3493) > 1e-6 {
				t.Fatalf("coordinate = (%f, %f), want (47.6205, -122.3493): the rest of this test is vacuous without it",
					md.GPSLatitude, md.GPSLongitude)
			}
			if v, ok := md.Properties["GPS_SOURCE"]; ok {
				t.Errorf("Properties[GPS_SOURCE] = %q: the extractor must not write a label of its own", v)
			}
			for k, v := range md.Properties {
				if strings.Contains(v, mov1159Label) {
					t.Errorf("property %q carries the extractor's own label %q", k, v)
				}
			}
			text := md.ToProcessedContent()
			if strings.Contains(text, mov1159Label) {
				t.Errorf("emitted text carries %q:\n%s", mov1159Label, text)
			}
			if n := strings.Count(text, "47.620500, -122.349300"); n != 1 {
				t.Errorf("coordinate text appears %d times, want 1:\n%s", n, text)
			}
		})
	}
}

// TestMov1159LocationKeyIsMarkedDecoded: applyAppleKeyValue marks the location key before its early
// return, so the scrape stands down for it like for every other decoded key.
func TestMov1159LocationKeyIsMarkedDecoded(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{"iso6709", mov1159Key, mov1159Value},
		{"iso6709 lower case", "com.apple.quicktime.location.iso6709", mov1159Value},
		{"empty value", "com.apple.quicktime.make", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			md := &VideoMetadata{Properties: map[string]string{}}
			applyAppleKeyValue(metaKeyEntry{namespace: appleKeyNamespace, name: tc.key}, tc.value, md)
			if !md.decodedAppleKeys[tc.key] {
				t.Errorf("decodedAppleKeys[%q] is not set after applyAppleKeyValue", tc.key)
			}
		})
	}

	// The scrape that would otherwise fire: a coordinate for the same key sits in the raw bytes. It
	// must not replace what the table decoded.
	md := &VideoMetadata{Properties: map[string]string{}}
	applyAppleKeyValue(metaKeyEntry{namespace: appleKeyNamespace, name: mov1159Key}, mov1159Value, md)
	searchAppleMetadataInData(mov1159Key+"\x00\x00\x00\x01\x00\x00\x00\x00+11.1111-022.2222+033.333/", md)
	if math.Abs(md.GPSLatitude-47.6205) > 1e-6 || math.Abs(md.GPSLongitude+122.3493) > 1e-6 {
		t.Errorf("the scrape re-answered the decoded location key: (%f, %f)", md.GPSLatitude, md.GPSLongitude)
	}
	if v, ok := md.Properties["GPS_SOURCE"]; ok {
		t.Errorf("Properties[GPS_SOURCE] = %q", v)
	}

	// And with the key NOT decoded the scrape may still read a coordinate, but records no label.
	md2 := &VideoMetadata{Properties: map[string]string{}}
	searchAppleMetadataInData(mov1159Key+"\x00\x00\x00\x01\x00\x00\x00\x00"+mov1159Value, md2)
	if v, ok := md2.Properties["GPS_SOURCE"]; ok {
		t.Errorf("scrape wrote Properties[GPS_SOURCE] = %q", v)
	}
}

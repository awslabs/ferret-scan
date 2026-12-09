// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractexiflib

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// The crafted TIFF blocks below each make the goexif decoder allocate gigabytes or loop. heifTIFFIsSafe
// must refuse every one before the decoder sees it. Measured on the branch head before this guard was
// hardened (21288d3e, 6 GB address-space cap): ptr-short and ptr-long2 asked for a 12,889,096,192-byte
// block, cycle-int16 ran out of memory at 3.6 GB and amplify at 3.8 GB.

func heif1158TIFFEntry(tag, typ uint16, count uint32, value4 []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, tag)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint32(b, count)
	return append(b, value4...)
}

func heif1158TIFFHdr() []byte { return []byte{'M', 'M', 0, 42, 0, 0, 0, 8} }

// heif1158TIFFPtr: IFD0 holds one GPS pointer of the given type and count; the sub-IFD it names holds
// one RATIONAL field of count 0x20000001, whose 32-bit byte length wraps to 8.
func heif1158TIFFPtr(typ uint16, count uint32) []byte {
	const sub = 64
	b := make([]byte, 128)
	copy(b, heif1158TIFFHdr())
	var val []byte
	if typ == 3 && count == 1 {
		val = []byte{0, sub, 0, 0} // SHORT, inline
	} else {
		val = binary.BigEndian.AppendUint32(nil, 40) // LONG x2: value by offset, first LONG is the pointer
		binary.BigEndian.PutUint32(b[40:], sub)
	}
	ifd := append(binary.BigEndian.AppendUint16(nil, 1), heif1158TIFFEntry(0x8825, typ, count, val)...)
	copy(b[8:], append(ifd, 0, 0, 0, 0))
	sd := append(binary.BigEndian.AppendUint16(nil, 1), heif1158TIFFEntry(0x0002, 5, 0x20000001, []byte{0, 0, 0, 96})...)
	copy(b[sub:], append(sd, 0, 0, 0, 0))
	copy(b[96:], []byte{0, 0, 0, 47, 0, 0, 0, 1})
	return b
}

// heif1158TIFFCycleInt16: IFD A at 8 and IFD B at 64, each with an entry count of 0x8000. Read signed,
// as the decoder reads it, the count is negative, so each IFD's next offset sits right after its count:
// A -> B -> A. Read unsigned, A's next offset lies past 32,768 zero entries and is zero.
func heif1158TIFFCycleInt16() []byte {
	const n = 0x8000
	b := make([]byte, 8+2+12*n+4+16)
	copy(b, heif1158TIFFHdr())
	binary.BigEndian.PutUint16(b[8:], n)
	binary.BigEndian.PutUint32(b[10:], 64)
	binary.BigEndian.PutUint16(b[64:], n)
	binary.BigEndian.PutUint32(b[66:], 8)
	return b
}

// heif1158TIFFAmplify: ntags BYTE fields that all name one vlen-byte value. Each field is in range on
// its own; together they read ntags x vlen bytes.
func heif1158TIFFAmplify(ntags int, vlen uint32) []byte {
	dataOff := uint32(8 + 2 + 12*ntags + 4)
	b := append(heif1158TIFFHdr(), binary.BigEndian.AppendUint16(nil, uint16(ntags))...)
	for i := 0; i < ntags; i++ {
		b = append(b, heif1158TIFFEntry(uint16(0x0100+i%0x400), 1, vlen, binary.BigEndian.AppendUint32(nil, dataOff))...)
	}
	b = append(b, 0, 0, 0, 0)
	return append(b, bytes.Repeat([]byte{'A'}, int(vlen))...)
}

func TestHEIF1158_TIFFGuardRefusesCraftedBlocks(t *testing.T) {
	cases := []struct {
		name string
		tiff []byte
	}{
		{"GPS pointer as SHORT count 1 (inline value)", heif1158TIFFPtr(3, 1)},
		{"GPS pointer as LONG count 2 (value by offset)", heif1158TIFFPtr(4, 2)},
		{"GPS pointer as BYTE count 1", func() []byte {
			b := heif1158TIFFPtr(3, 1)
			binary.BigEndian.PutUint16(b[12:], 1) // type BYTE
			copy(b[18:], []byte{64, 0, 0, 0})     // first byte is the pointer
			return b
		}()},
		{"A<->B cycle behind a signed entry count", heif1158TIFFCycleInt16()},
		{"32767 fields naming one 600,000-byte value", heif1158TIFFAmplify(32767, 600_000)},
		{"2700 fields naming one 32,000-byte value (fits a JPEG APP1)", heif1158TIFFAmplify(2700, 32_000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if heifTIFFIsSafe(tc.tiff) {
				t.Fatal("heifTIFFIsSafe accepted a block the decoder turns into gigabytes or a loop")
			}
			b := heif1158GPS(func(o *heif1158Opts) { o.items[1].payload = heif1158ExifPayload(tc.tiff) })
			tags := map[string]string{}
			x, warning := extractHEIF(bytes.NewReader(b), int64(len(b)), tags)
			if x != nil || !strings.Contains(warning, "IFD structure") {
				t.Errorf("extractHEIF: exif=%v warning=%q", x != nil, warning)
			}
		})
	}
}

// Controls: the same shapes made harmless are accepted, so the guard refuses the hazard and not the
// shape. A SHORT GPS pointer to a well-formed sub-IFD is what some writers emit.
func TestHEIF1158_TIFFGuardAcceptsTheHarmlessTwins(t *testing.T) {
	short := heif1158TIFFPtr(3, 1)
	binary.BigEndian.PutUint32(short[64+2+4:], 1) // the sub-IFD's RATIONAL count back to 1
	cases := map[string][]byte{
		"SHORT GPS pointer to a sane sub-IFD":   short,
		"three fields sharing one 8-byte value": heif1158TIFFAmplify(3, 8),
		"the standard GPS block":                heif1158TIFF(),
	}
	for name, tiff := range cases {
		if !heifTIFFIsSafe(tiff) {
			t.Errorf("%s: refused", name)
		}
	}
	d, err := ExtractExif(heif1158Write(t, "ok.heic", heif1158GPS(nil)))
	if err != nil || d.Tags["GPSLatitudeDecimal"] != "47.620500" || d.ExtractionWarning != "" {
		t.Errorf("control HEIC: err=%v d=%v", err, d)
	}
}

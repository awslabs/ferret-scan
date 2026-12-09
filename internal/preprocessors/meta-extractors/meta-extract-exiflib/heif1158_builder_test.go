// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractexiflib

import (
	"bytes"
	"encoding/binary"
)

// Builders for the #1158 HEIF tests. Nothing here is a committed binary: every input is built in Go.
// At development time the output of heif1158Build was accepted by `exiv2 -pa` (six Exif.GPSInfo tags),
// by pillow-heif (opens, Exif block present) and by an independent Python item reader, so the layout
// below is the layout other readers follow, not one this reader happens to agree with.

func heif1158Box(typ string, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	out := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint32(out[0:4], uint32(8+len(body)))
	copy(out[4:8], typ)
	return append(out, body...)
}

func heif1158Full(typ string, version byte, parts ...[]byte) []byte {
	return heif1158Box(typ, append([][]byte{{version, 0, 0, 0}}, parts...)...)
}

func heif1158U16(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }
func heif1158U32(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }

// heif1158Entry is one TIFF IFD entry. data is the value bytes in the TIFF's own (big-endian) order.
type heif1158Entry struct {
	tag, typ int
	count    int
	data     []byte
}

// heif1158IFD writes an IFD that starts at tiff offset `at`, with out-of-line values after it.
func heif1158IFD(at int, entries []heif1158Entry) []byte {
	out := heif1158U16(len(entries))
	extra := []byte{}
	extraAt := at + 2 + 12*len(entries) + 4
	for _, e := range entries {
		out = append(out, heif1158U16(e.tag)...)
		out = append(out, heif1158U16(e.typ)...)
		out = append(out, heif1158U32(e.count)...)
		if len(e.data) <= 4 {
			v := append([]byte{}, e.data...)
			for len(v) < 4 {
				v = append(v, 0)
			}
			out = append(out, v...)
			continue
		}
		out = append(out, heif1158U32(extraAt+len(extra))...)
		extra = append(extra, e.data...)
	}
	out = append(out, 0, 0, 0, 0) // no next IFD
	return append(out, extra...)
}

func heif1158Rat(pairs ...int) []byte {
	var b []byte
	for _, p := range pairs {
		b = append(b, heif1158U32(p)...)
	}
	return b
}

// heif1158TIFF builds a big-endian TIFF block holding Make, Model, DateTime and the GPS IFD the issue's
// reproduction writes (47 37' 13.80" N, 122 20' 57.48" W, 56 m above sea level).
func heif1158TIFF() []byte {
	str := func(s string) []byte { return append([]byte(s), 0) }
	ifd0 := func(gpsAt int) []heif1158Entry {
		return []heif1158Entry{
			{0x010F, 2, 6, str("Apple")},
			{0x0110, 2, 14, str("iPhone 16 Pro")},
			{0x0132, 2, 20, str("2026:12:05 14:03:11")},
			{0x8825, 4, 1, heif1158U32(gpsAt)},
		}
	}
	gpsAt := 8 + len(heif1158IFD(8, ifd0(0)))
	gps := []heif1158Entry{
		{1, 2, 2, str("N")},
		{2, 5, 3, heif1158Rat(47, 1, 37, 1, 1380, 100)},
		{3, 2, 2, str("W")},
		{4, 5, 3, heif1158Rat(122, 1, 20, 1, 5748, 100)},
		{5, 1, 1, []byte{0}},
		{6, 5, 1, heif1158Rat(560, 10)},
	}
	out := append([]byte("MM\x00*"), heif1158U32(8)...)
	out = append(out, heif1158IFD(8, ifd0(gpsAt))...)
	return append(out, heif1158IFD(gpsAt, gps)...)
}

// heif1158JPEG wraps a TIFF block as the APP1 segment of a minimal JPEG, so the same block can be read
// through the JPEG path for the "same text" comparison.
func heif1158JPEG(tiff []byte) []byte {
	app1 := append([]byte("Exif\x00\x00"), tiff...)
	out := []byte{0xFF, 0xD8, 0xFF, 0xE1}
	out = append(out, heif1158U16(len(app1)+2)...)
	out = append(out, app1...)
	return append(out, 0xFF, 0xD9)
}

// heif1158ExifPayload is an Exif item payload: the 4-byte offset to the TIFF header, the "Exif\0\0"
// that the offset skips, then the block.
func heif1158ExifPayload(tiff []byte) []byte {
	return append(append(heif1158U32(6), "Exif\x00\x00"...), tiff...)
}

type heif1158Item struct {
	id          int
	typ         string
	contentType string
	payload     []byte
	method      int // iloc construction method: 0 file offset, 1 idat
	extents     int // pieces the payload is split into; 0 gives an item with NO extents
}

type heif1158Opts struct {
	major, compat []string // major is one brand; compat the rest
	ilocVersion   int
	infeVersion   int
	baseOffsets   bool // base_offset_size 4 with a non-zero base
	items         []heif1158Item
	filler        []byte // bytes placed in mdat before the first item
	bigMdat       bool   // mdat uses the 16-byte header (size 1, 64-bit length)
	metaLast      bool   // order ftyp, mdat, meta
}

// heif1158Build lays out ftyp, meta (hdlr, pitm, iinf, iloc, idat) and mdat.
func heif1158Build(o heif1158Opts) []byte {
	major := "heic"
	if len(o.major) > 0 {
		major = o.major[0]
	}
	ftyp := heif1158Box("ftyp", []byte(major), heif1158U32(0))
	for _, c := range o.compat {
		ftyp = append(ftyp, c...)
	}
	binary.BigEndian.PutUint32(ftyp[0:4], uint32(len(ftyp)))

	var idat, mdat []byte
	mdat = append(mdat, o.filler...)
	type piece struct{ off, length int }
	pieces := make([][]piece, len(o.items))
	for i, it := range o.items {
		n := it.extents
		for k := 0; k < n; k++ {
			lo, hi := len(it.payload)*k/n, len(it.payload)*(k+1)/n
			if it.method == 1 {
				pieces[i] = append(pieces[i], piece{len(idat), hi - lo})
				idat = append(idat, it.payload[lo:hi]...)
				continue
			}
			mdat = append(mdat, 0xAA, 0xBB, 0xCC) // a gap, so two extents are not adjacent
			pieces[i] = append(pieces[i], piece{len(mdat), hi - lo})
			mdat = append(mdat, it.payload[lo:hi]...)
		}
	}

	layout := func(mdatStart int) []byte {
		var infe []byte
		for _, it := range o.items {
			var b []byte
			ver := o.infeVersion
			if ver == 0 {
				ver = 2
			}
			if ver == 3 {
				b = append(heif1158U32(it.id), 0, 0)
			} else {
				b = append(heif1158U16(it.id), 0, 0)
			}
			b = append(b, it.typ...)
			b = append(b, 0) // item_name
			if it.typ == "mime" {
				b = append(b, it.contentType...)
				b = append(b, 0)
			}
			infe = append(infe, heif1158Full("infe", byte(ver), b)...)
		}
		iinf := heif1158Full("iinf", 0, heif1158U16(len(o.items)), infe)

		base := 0
		baseSize := 0
		if o.baseOffsets {
			base, baseSize = mdatStart-5, 4
		}
		hdr := []byte{0x44, byte(baseSize << 4)} // offset_size 4, length_size 4, base_offset_size, index_size 0
		var locs []byte
		for i, it := range o.items {
			if o.ilocVersion == 2 {
				locs = append(locs, heif1158U32(it.id)...)
			} else {
				locs = append(locs, heif1158U16(it.id)...)
			}
			if o.ilocVersion >= 1 {
				locs = append(locs, heif1158U16(it.method)...)
			}
			locs = append(locs, 0, 0) // data_reference_index
			if baseSize > 0 {
				locs = append(locs, heif1158U32(base)...)
			}
			locs = append(locs, heif1158U16(len(pieces[i]))...)
			for _, p := range pieces[i] {
				off := p.off
				if it.method == 0 {
					off += mdatStart - base
				}
				locs = append(locs, heif1158U32(off)...)
				locs = append(locs, heif1158U32(p.length)...)
			}
		}
		cnt := heif1158U16(len(o.items))
		if o.ilocVersion == 2 {
			cnt = heif1158U32(len(o.items))
		}
		iloc := heif1158Full("iloc", byte(o.ilocVersion), hdr, cnt, locs)

		hdlr := heif1158Full("hdlr", 0, heif1158U32(0), []byte("pict"), make([]byte, 12), []byte{0})
		pitm := heif1158Full("pitm", 0, heif1158U16(1))
		parts := [][]byte{hdlr, pitm, iinf, iloc}
		if len(idat) > 0 {
			parts = append(parts, heif1158Box("idat", idat))
		}
		return heif1158Full("meta", 0, parts...)
	}
	mdatBox := heif1158Box("mdat", mdat)
	hdrLen := 8
	if o.bigMdat {
		hdrLen = 16
		mdatBox = append(heif1158U32(1), "mdat"...)
		mdatBox = binary.BigEndian.AppendUint64(mdatBox, uint64(16+len(mdat)))
		mdatBox = append(mdatBox, mdat...)
	}
	if o.metaLast {
		return append(append(append([]byte{}, ftyp...), mdatBox...), layout(len(ftyp)+hdrLen)...)
	}
	mdatStart := len(ftyp) + len(layout(0)) + hdrLen
	out := append(append([]byte{}, ftyp...), layout(mdatStart)...)
	return append(out, mdatBox...)
}

// heif1158GPS is the standard fixture: one Exif item holding the GPS TIFF block.
func heif1158GPS(mut func(*heif1158Opts)) []byte {
	o := heif1158Opts{
		compat: []string{"mif1", "heic"},
		items: []heif1158Item{
			{id: 1, typ: "hvc1", payload: []byte("not-an-image"), extents: 1},
			{id: 2, typ: "Exif", payload: heif1158ExifPayload(heif1158TIFF()), extents: 1},
		},
		filler: bytes.Repeat([]byte{0x11}, 17),
	}
	if mut != nil {
		mut(&o)
	}
	return heif1158Build(o)
}

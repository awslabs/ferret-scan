// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractexiflib

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/rwcarlsen/goexif/exif"

	"github.com/awslabs/ferret-scan/v2/internal/xmpmeta"
)

// HEIF, HEIC and AVIF reader (#1158).
//
// In an ISO base media image file (ISO/IEC 14496-12 and 23008-12) the EXIF block is not a box of its
// own: it is an ITEM. The `meta` box lists the item in `iinf` (item_type "Exif"), `iloc` says where its
// bytes are, and the bytes are a 4-byte big-endian offset to a TIFF header followed by the same TIFF
// stream a JPEG carries in its APP1 segment. XMP is a `mime` item whose content type is
// application/rdf+xml. Nothing above this file located either, so a HEIC photo (the iPhone's default
// format) was skipped as an unsupported type and its GPS was never read.
//
// The item table is the only authority here. The image data of a HEIF file is HEVC or AV1, which is
// compressed, so the byte scans the JPEG path runs over the first megabyte (IPTC, XMP, Photoshop
// resources, the JFIF comment) would report noise from it; ExtractExif does not run them for a HEIF
// container. Everything this reader cannot follow is DISCLOSED in the returned warning rather than
// dropped: a file with no Exif and no XMP item is fully examined and says nothing, while a table that
// is truncated, over a cap or uses a layout this reader does not implement means the file was not.

const (
	// heifMaxTopBoxes bounds the top-level box walk. A real file has ftyp, meta, mdat and perhaps a
	// handful more; the walk only needs to reach `meta`.
	heifMaxTopBoxes = 256
	// heifMaxChildBoxes bounds the boxes read inside `meta` and inside `iinf`.
	heifMaxChildBoxes = 1024
	// heifMaxMetaBytes bounds the `meta` payload held in memory. A phone photo's is a few KB; a burst
	// or a grid with thousands of tile items is a few hundred KB.
	heifMaxMetaBytes = 4 << 20
	// heifMaxItems bounds the iinf and iloc entries walked. Both counts are declared by the file.
	heifMaxItems = 4096
	// heifMaxExtents bounds the extents of one item. A real Exif item has one.
	heifMaxExtents = 64
	// heifMaxExifBytes bounds an Exif item. A camera's is 2 to 64 KB (the TIFF block carries a
	// thumbnail at most); the JPEG APP1 segment that holds the same block is capped at 64 KB.
	heifMaxExifBytes = 1 << 20
	// heifMaxXMPBytes bounds one XMP item; it is the parser's own bound so the two agree.
	heifMaxXMPBytes = xmpmeta.MaxPacketBytes
	// heifMaxXMPItems bounds the XMP items read. A file carries one.
	heifMaxXMPItems = 8
	// heifWarnPrefix opens every warning. The wording follows the other media extractors
	// ("<kind> metadata may be incomplete: ...") and carries counts and offsets only, never a value
	// from the file.
	heifWarnPrefix = "image metadata may be incomplete: "
)

// heifBrands are the ftyp brands (major or compatible) that mark a HEIF-family file.
var heifBrands = map[string]bool{
	"heic": true, "heix": true, "hevc": true, "hevx": true, "heim": true, "heis": true,
	"hevm": true, "hevs": true, "mif1": true, "msf1": true, "avif": true, "avis": true,
}

// IsHEIF reports whether b, the start of a file, is an ISO base media file whose ftyp box names a
// HEIF-family brand as its major or one of its compatible brands. It dispatches on the bytes, not the
// extension: a HEIC saved as .jpg is a HEIC, and a JPEG saved as .heic is not.
func IsHEIF(b []byte) bool {
	if len(b) < 16 || string(b[4:8]) != "ftyp" {
		return false
	}
	size := uint64(binary.BigEndian.Uint32(b[0:4]))
	if size == 1 || (size != 0 && size < 16) {
		return false // a 64-bit ftyp does not occur, and one under 16 bytes has no major brand
	}
	end := uint64(len(b))
	if size != 0 && size < end {
		end = size
	}
	if heifBrands[string(b[8:12])] {
		return true
	}
	for p := uint64(16); p+4 <= end; p += 4 {
		if heifBrands[string(b[p:p+4])] {
			return true
		}
	}
	return false
}

// heifItems is what the item table yielded.
type heifItems struct {
	exif    []byte   // the first Exif item's payload
	xmp     [][]byte // mime/application/rdf+xml item payloads
	warning string   // first reason the file was not fully examined, payload-free
}

func (h *heifItems) warn(format string, args ...any) {
	if h.warning == "" {
		h.warning = heifWarnPrefix + fmt.Sprintf(format, args...)
	}
}

type heifBox struct {
	typ  string
	body []byte
}

// heifBoxes splits b into sibling boxes. A box that overruns b is clamped to b, which is how a
// truncated `meta` still yields what it holds, and it is disclosed.
func heifBoxes(b []byte, h *heifItems, where string) []heifBox {
	var out []heifBox
	for len(b) > 0 {
		if len(out) >= heifMaxChildBoxes {
			h.warn("%s holds more than %d boxes and only the first were read", where, heifMaxChildBoxes)
			return out
		}
		if len(b) < 8 {
			h.warn("%s ends with %d bytes that are not a box", where, len(b))
			return out
		}
		size := uint64(binary.BigEndian.Uint32(b[0:4]))
		hlen := uint64(8)
		switch size {
		case 0:
			size = uint64(len(b))
		case 1:
			if len(b) < 16 {
				h.warn("%s ends inside a 64-bit box header", where)
				return out
			}
			size = binary.BigEndian.Uint64(b[8:16])
			hlen = 16
		}
		if size < hlen {
			h.warn("%s holds a box smaller than its own header", where)
			return out
		}
		if size > uint64(len(b)) {
			h.warn("%s holds a box that declares more bytes than remain", where)
			size = uint64(len(b))
		}
		out = append(out, heifBox{typ: string(b[4:8]), body: b[hlen:size]})
		b = b[size:]
	}
	return out
}

// heifFindMeta walks the top-level boxes to the first `meta` and returns its payload (after the box
// header), or nil.
func heifFindMeta(r io.ReaderAt, size int64, h *heifItems) []byte {
	off := int64(0)
	for n := 0; n < heifMaxTopBoxes; n++ {
		if off >= size {
			return nil // a clean end with no meta: nothing to read, nothing lost
		}
		var hdr [16]byte
		if size-off < 8 {
			h.warn("the file ends with %d bytes that are not a box", size-off)
			return nil
		}
		if _, err := r.ReadAt(hdr[:8], off); err != nil {
			h.warn("the box at offset %d could not be read", off)
			return nil
		}
		boxSize := uint64(binary.BigEndian.Uint32(hdr[0:4]))
		hlen := uint64(8)
		switch boxSize {
		case 0:
			boxSize = uint64(size - off)
		case 1:
			if size-off < 16 {
				h.warn("the file ends inside the 64-bit box header at offset %d", off)
				return nil
			}
			if _, err := r.ReadAt(hdr[8:16], off+8); err != nil {
				h.warn("the box at offset %d could not be read", off)
				return nil
			}
			boxSize = binary.BigEndian.Uint64(hdr[8:16])
			hlen = 16
		}
		if boxSize < hlen {
			h.warn("the box at offset %d is smaller than its own header", off)
			return nil
		}
		remaining := uint64(size - off)
		if string(hdr[4:8]) == "meta" {
			avail := remaining - hlen
			n := boxSize - hlen
			if boxSize > remaining {
				h.warn("the meta box at offset %d declares more bytes than the file holds", off)
				n = avail
			}
			if n > heifMaxMetaBytes {
				h.warn("the meta box is %d bytes and only the first %d were parsed", n, heifMaxMetaBytes)
				n = heifMaxMetaBytes
			}
			buf := make([]byte, n)
			if _, err := r.ReadAt(buf, off+int64(hlen)); err != nil {
				h.warn("the meta box at offset %d could not be read in full", off)
				return nil
			}
			return buf
		}
		if boxSize > remaining {
			h.warn("the box at offset %d declares more bytes than the file holds, and no meta box precedes it", off)
			return nil
		}
		off += int64(boxSize)
	}
	h.warn("the box walk stopped after %d top-level boxes without reaching a meta box", heifMaxTopBoxes)
	return nil
}

type heifItem struct {
	id          uint32
	typ         string
	contentType string
}

// heifCString reads a NUL-terminated string from b.
func heifCString(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

// heifParseIinf lists the items of an iinf box that this reader can classify.
func heifParseIinf(body []byte, h *heifItems) []heifItem {
	if len(body) < 6 {
		h.warn("the iinf box is too short to hold its header")
		return nil
	}
	version := body[0]
	count := uint64(binary.BigEndian.Uint16(body[4:6]))
	rest := body[6:]
	if version != 0 {
		if len(body) < 8 {
			h.warn("the iinf box is too short to hold its header")
			return nil
		}
		count = uint64(binary.BigEndian.Uint32(body[4:8]))
		rest = body[8:]
	}
	var items []heifItem
	seen := uint64(0)
	for _, bx := range heifBoxes(rest, h, "the iinf box") {
		if bx.typ != "infe" {
			continue
		}
		seen++
		if seen > heifMaxItems {
			h.warn("the iinf box holds more than %d items and only the first were read", heifMaxItems)
			break
		}
		if it, ok := heifParseInfe(bx.body, h); ok {
			items = append(items, it)
		}
	}
	if seen < count {
		h.warn("the iinf box declares %d items but holds %d", count, seen)
	}
	return items
}

// heifParseInfe reads one item info entry. Versions 0 and 1 carry no item_type, so they cannot be an
// Exif item (the specification gives Exif items in version 2 and later) and are skipped.
func heifParseInfe(b []byte, h *heifItems) (heifItem, bool) {
	if len(b) < 4 {
		h.warn("an item info entry is too short to hold its header")
		return heifItem{}, false
	}
	version := b[0]
	var it heifItem
	var rest []byte
	switch version {
	case 0, 1:
		return heifItem{}, false
	case 2:
		if len(b) < 12 {
			h.warn("an item info entry is shorter than its fixed fields")
			return heifItem{}, false
		}
		it.id = uint32(binary.BigEndian.Uint16(b[4:6]))
		it.typ = string(b[8:12])
		rest = b[12:]
	case 3:
		if len(b) < 14 {
			h.warn("an item info entry is shorter than its fixed fields")
			return heifItem{}, false
		}
		it.id = binary.BigEndian.Uint32(b[4:8])
		it.typ = string(b[10:14])
		rest = b[14:]
	default:
		h.warn("an item info entry uses version %d, which is not read", version)
		return heifItem{}, false
	}
	if it.typ == "mime" {
		_, after, ok := heifCString(rest) // item_name
		if ok {
			if ct, _, ok := heifCString(after); ok {
				it.contentType = ct
			}
		}
	}
	return it, true
}

type heifExtent struct{ off, length uint64 }

type heifLoc struct {
	method  uint16
	dataRef uint16
	base    uint64
	extents []heifExtent
	over    bool // more extents than heifMaxExtents
}

// heifReader reads big-endian integers from a byte slice and remembers a short read.
type heifReader struct {
	b   []byte
	bad bool
}

func (r *heifReader) uint(n int) uint64 {
	if n == 0 {
		return 0
	}
	if r.bad || len(r.b) < n {
		r.bad = true
		return 0
	}
	var v uint64
	for _, c := range r.b[:n] {
		v = v<<8 | uint64(c)
	}
	r.b = r.b[n:]
	return v
}

func (r *heifReader) skip(n int) {
	if r.bad || len(r.b) < n {
		r.bad = true
		return
	}
	r.b = r.b[n:]
}

// heifParseIloc reads the iloc box (versions 0, 1 and 2) and returns the locations of the wanted items.
func heifParseIloc(body []byte, want map[uint32]bool, h *heifItems) map[uint32]*heifLoc {
	if len(body) < 8 {
		h.warn("the iloc box is too short to hold its header")
		return nil
	}
	version := body[0]
	if version > 2 {
		h.warn("the iloc box uses version %d, which is not read", version)
		return nil
	}
	offSize, lenSize := int(body[4]>>4), int(body[4]&15)
	baseSize, idxSize := int(body[5]>>4), int(body[5]&15)
	if version == 0 {
		idxSize = 0
	}
	for _, s := range []int{offSize, lenSize, baseSize, idxSize} {
		if s != 0 && s != 4 && s != 8 {
			h.warn("the iloc box declares a field width of %d bytes, which is not read", s)
			return nil
		}
	}
	r := &heifReader{b: body[6:]}
	var count uint64
	if version < 2 {
		count = r.uint(2)
	} else {
		count = r.uint(4)
	}
	declared := count
	if count > heifMaxItems {
		count = heifMaxItems
	}
	locs := map[uint32]*heifLoc{}
	for i := uint64(0); i < count; i++ {
		var id uint32
		if version < 2 {
			id = uint32(r.uint(2))
		} else {
			id = uint32(r.uint(4))
		}
		loc := &heifLoc{}
		if version >= 1 {
			loc.method = uint16(r.uint(2)) & 0xF
		}
		loc.dataRef = uint16(r.uint(2))
		loc.base = r.uint(baseSize)
		extCount := r.uint(2)
		for e := uint64(0); e < extCount && !r.bad; e++ {
			if e >= heifMaxExtents {
				// Past the cap the rest are skipped in one step. Walking them one by one costs up to
				// 65535 iterations per item, and with all three field widths zero an extent consumes no
				// bytes, so the declared count alone would set the running time (found by the fuzz target).
				if want[id] {
					loc.over = true
				}
				if es := uint64(offSize + lenSize + idxSize); es > 0 {
					if rest := extCount - e; rest > uint64(len(r.b))/es {
						r.bad = true
					} else {
						r.skip(int(rest * es))
					}
				}
				break
			}
			r.skip(idxSize)
			ex := heifExtent{off: r.uint(offSize), length: r.uint(lenSize)}
			if want[id] {
				loc.extents = append(loc.extents, ex)
			}
		}
		if r.bad {
			h.warn("the iloc box is shorter than the %d items it declares", declared)
			return locs
		}
		if want[id] && locs[id] == nil {
			locs[id] = loc
		}
	}
	if declared > heifMaxItems {
		h.warn("the iloc box declares %d items and only the first %d were read", declared, heifMaxItems)
	}
	return locs
}

// heifItemData returns the bytes of one item. limit is the largest payload accepted; clamp says
// whether a longer item is read up to the limit (XMP) or refused (Exif, where a cut TIFF block is
// useless).
func heifItemData(r io.ReaderAt, fsize int64, idat []byte, loc *heifLoc, limit uint64, clamp bool, what string, h *heifItems) []byte {
	switch {
	case loc == nil:
		h.warn("the %s item has no entry in the iloc box", what)
		return nil
	case loc.dataRef != 0:
		h.warn("the %s item is stored outside the file", what)
		return nil
	case loc.method != 0 && loc.method != 1:
		h.warn("the %s item uses construction method %d, which is not read", what, loc.method)
		return nil
	case loc.over:
		h.warn("the %s item has more than %d extents", what, heifMaxExtents)
		return nil
	case len(loc.extents) == 0:
		h.warn("the %s item has no extents", what)
		return nil
	}
	var total uint64
	for _, e := range loc.extents {
		if e.length > math.MaxInt64 || total+e.length < total {
			h.warn("the %s item declares an impossible length", what)
			return nil
		}
		total += e.length
	}
	if total == 0 {
		h.warn("the %s item has length zero", what)
		return nil
	}
	if total > limit {
		if !clamp {
			h.warn("the %s item is %d bytes, over the %d-byte limit", what, total, limit)
			return nil
		}
		h.warn("the %s item is %d bytes and only the first %d were parsed", what, total, limit)
		total = limit
	}
	out := make([]byte, 0, total)
	for _, e := range loc.extents {
		if uint64(len(out)) >= total {
			break
		}
		start := loc.base + e.off
		if start < loc.base || start > math.MaxInt64 {
			h.warn("the %s item has an offset that overflows", what)
			return nil
		}
		n := e.length
		if rem := total - uint64(len(out)); n > rem {
			n = rem
		}
		if loc.method == 1 {
			if start > uint64(len(idat)) || n > uint64(len(idat))-start {
				h.warn("the %s item lies outside the idat box", what)
				return nil
			}
			out = append(out, idat[start:start+n]...)
			continue
		}
		if start > uint64(fsize) || n > uint64(fsize)-start {
			h.warn("the %s item lies past the end of the file", what)
			return nil
		}
		buf := make([]byte, n)
		if _, err := r.ReadAt(buf, int64(start)); err != nil {
			h.warn("the %s item could not be read in full", what)
			return nil
		}
		out = append(out, buf...)
	}
	return out
}

// readHEIFItems walks a HEIF file's item table and returns its Exif and XMP payloads.
func readHEIFItems(r io.ReaderAt, size int64) heifItems {
	var h heifItems
	meta := heifFindMeta(r, size, &h)
	if meta == nil {
		return h
	}
	if len(meta) < 4 {
		h.warn("the meta box is too short to hold its header")
		return h
	}
	var iinf, iloc, idat []byte
	var haveIinf, haveIloc bool
	for _, bx := range heifBoxes(meta[4:], &h, "the meta box") {
		switch bx.typ {
		case "iinf":
			if !haveIinf {
				iinf, haveIinf = bx.body, true
			}
		case "iloc":
			if !haveIloc {
				iloc, haveIloc = bx.body, true
			}
		case "idat":
			if idat == nil {
				idat = bx.body
			}
		}
	}
	if !haveIinf {
		return h // no item table: nothing is described, nothing is lost
	}
	var exifIDs []uint32
	var xmpIDs []uint32
	want := map[uint32]bool{}
	for _, it := range heifParseIinf(iinf, &h) {
		switch {
		case it.typ == "Exif":
			exifIDs = append(exifIDs, it.id)
			want[it.id] = true
		case it.typ == "mime" && strings.EqualFold(it.contentType, "application/rdf+xml"):
			xmpIDs = append(xmpIDs, it.id)
			want[it.id] = true
		}
	}
	if len(want) == 0 {
		return h
	}
	if !haveIloc {
		h.warn("the meta box lists an Exif or XMP item but holds no iloc box")
		return h
	}
	locs := heifParseIloc(iloc, want, &h)
	if len(exifIDs) > 1 {
		h.warn("the file holds %d Exif items and only the first was read", len(exifIDs))
	}
	if len(exifIDs) > 0 {
		h.exif = heifItemData(r, size, idat, locs[exifIDs[0]], heifMaxExifBytes, false, "Exif", &h)
	}
	if len(xmpIDs) > heifMaxXMPItems {
		h.warn("the file holds %d XMP items and only the first %d were read", len(xmpIDs), heifMaxXMPItems)
		xmpIDs = xmpIDs[:heifMaxXMPItems]
	}
	for _, id := range xmpIDs {
		if p := heifItemData(r, size, idat, locs[id], heifMaxXMPBytes, true, "XMP", &h); p != nil {
			h.xmp = append(h.xmp, p)
		}
	}
	return h
}

// heifDecodeExif decodes the TIFF block inside an Exif item payload with the decoder the JPEG and PNG
// paths use. The payload is a 4-byte big-endian offset to the TIFF header, then that many bytes
// (normally "Exif\0\0"), then the block. A decoder panic is a decode failure, not a crash.
func heifDecodeExif(payload []byte, h *heifItems) (x *exif.Exif) {
	if len(payload) < 4 {
		h.warn("the Exif item is too short to hold its header")
		return nil
	}
	skip := uint64(binary.BigEndian.Uint32(payload[:4]))
	if skip > uint64(len(payload)-4) {
		h.warn("the Exif item's TIFF header offset lies outside the item")
		return nil
	}
	tiff := payload[4+skip:]
	if !heifTIFFIsSafe(tiff) {
		h.warn("the Exif item's IFD structure loops, runs past the item or declares more values than it holds")
		return nil
	}
	defer func() {
		if recover() != nil {
			h.warn("the Exif item could not be decoded")
			x = nil
		}
	}()
	x, err := exif.Decode(bytes.NewReader(tiff))
	if err != nil {
		h.warn("the Exif item could not be decoded")
		return nil
	}
	return x
}

// heifMaxIFDs bounds the top-level IFD chain of an Exif item. A camera writes two (the image and its
// thumbnail).
const heifMaxIFDs = 16

// heifMaxSubIFDs bounds the distinct sub-IFDs (Exif, GPS, Interoperability) vetted. The decoder reads
// at most three; a block naming more than this is not a camera's.
const heifMaxSubIFDs = 16

// heifTIFFTypeSize is the byte size of each TIFF field type the decoder reads.
var heifTIFFTypeSize = map[uint16]uint64{1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}

// heifTIFFIsSafe reports whether a TIFF block can be handed to the decoder. The decoder (goexif)
// misbehaves on several inputs the file's writer controls, so the block is walked here first, the way
// the decoder walks it, and refused when any of these holds:
//
//   - The IFD chain loops. The decoder follows each next-IFD offset until it reads zero and stops early
//     only when an IFD points at ITSELF, so two IFDs that point at each other loop forever (measured on
//     main: a 58-byte JPEG keeps the scanner busy past a 20-second timeout). The entry count is read as
//     a SIGNED 16-bit value, as the decoder reads it: a negative count means no entries and a next-IFD
//     offset right after the count, which is how a cycle hides behind a count of 0x8000.
//   - A field's byte length exceeds the block. The decoder computes type size times count in 32 bits,
//     so a count of 0x20000001 RATIONALs wraps to 8 bytes, passes its own check and is then allocated
//     as 0x20000001 values: gigabytes from a few bytes.
//   - The out-of-line value bytes of all the fields walked add up to more than the block. Each value is
//     copied, so 32,767 fields naming one in-range 600 KB value read 19 GB in total; a well-formed block
//     cannot hold more out-of-line value bytes than its own size.
//
// Every IFD the decoder reads is walked: the top-level chain, and every sub-IFD named by an Exif, GPS
// or Interoperability pointer. The decoder follows a pointer of ANY integer type with a count of one or
// more and reads its first value (inline when the field fits in four bytes, else at the offset field),
// so a pointer is resolved here the same way. Arithmetic is in 64 bits on 32-bit inputs, so it cannot
// overflow.
func heifTIFFIsSafe(tiff []byte) bool {
	if len(tiff) < 8 {
		return true // too short to hold an IFD; the decoder refuses it on its own
	}
	var order binary.ByteOrder
	switch string(tiff[:2]) {
	case "II":
		order = binary.LittleEndian
	case "MM":
		order = binary.BigEndian
	default:
		return true // not a TIFF header; the decoder refuses it on its own
	}
	size := uint64(len(tiff))
	var valueBytes uint64 // cumulative out-of-line value bytes across every IFD walked

	// pointer resolves a sub-IFD pointer field's first value as the decoder does, or reports false
	// when the decoder would not follow it (not an integer type, or a value it cannot read).
	pointer := func(e uint64, typ uint16, count uint32) (uint64, bool) {
		ts := heifTIFFTypeSize[typ]
		at := e + 8 // inline value
		if ts*uint64(count) > 4 {
			at = uint64(order.Uint32(tiff[e+8 : e+12]))
		}
		if at+ts > size {
			return 0, false // the decoder's short read fails the decode
		}
		switch typ {
		case 1:
			return uint64(tiff[at]), true
		case 3:
			return uint64(order.Uint16(tiff[at : at+2])), true
		case 4:
			return uint64(order.Uint32(tiff[at : at+4])), true
		case 6:
			v := int8(tiff[at])
			return uint64(int64(v)), v >= 0
		case 8:
			v := int16(order.Uint16(tiff[at : at+2]))
			return uint64(int64(v)), v >= 0
		case 9:
			v := int32(order.Uint32(tiff[at : at+4]))
			return uint64(int64(v)), v >= 0
		}
		return 0, false
	}

	// dir checks one IFD's fields and returns its next-IFD offset and the sub-IFD offsets it names.
	dir := func(off uint64) (next uint64, subs []uint64, ok bool) {
		if off+2 > size {
			return 0, nil, false
		}
		n := int64(int16(order.Uint16(tiff[off : off+2])))
		if n < 0 {
			n = 0 // the decoder's loop runs no times for a negative count
		}
		end := off + 2 + 12*uint64(n)
		if end+4 > size {
			return 0, nil, false
		}
		for e := off + 2; e < end; e += 12 {
			tag, typ, count := order.Uint16(tiff[e:e+2]), order.Uint16(tiff[e+2:e+4]), order.Uint32(tiff[e+4:e+8])
			length := heifTIFFTypeSize[typ] * uint64(count)
			if length > size {
				return 0, nil, false
			}
			if length > 4 {
				if valueBytes += length; valueBytes > size {
					return 0, nil, false
				}
			}
			if (tag == 0x8769 || tag == 0x8825 || tag == 0xA005) && count >= 1 {
				if p, follow := pointer(e, typ, count); follow {
					subs = append(subs, p)
				}
			}
		}
		return uint64(order.Uint32(tiff[end : end+4])), subs, true
	}

	seen := map[uint64]bool{}
	var pending []uint64
	off := uint64(order.Uint32(tiff[4:8]))
	for n := 0; off != 0; n++ {
		if n >= heifMaxIFDs || seen[off] {
			return false
		}
		seen[off] = true
		next, subs, ok := dir(off)
		if !ok {
			return false
		}
		pending = append(pending, subs...)
		off = next
	}
	// Every sub-IFD named anywhere is walked once; the ones they name in turn are walked too (the
	// Interoperability pointer lives in the Exif sub-IFD).
	for walked := 0; len(pending) > 0; {
		s := pending[0]
		pending = pending[1:]
		if seen[s] {
			continue
		}
		seen[s] = true
		if s+2 > size {
			continue // a sub-IFD past the block is the decoder's read error, not a hazard
		}
		if walked++; walked > heifMaxSubIFDs {
			return false
		}
		_, subs, ok := dir(s)
		if !ok {
			return false
		}
		pending = append(pending, subs...)
	}
	return true
}

// heifXMPTags records an XMP item's values as XMP_<Name>, the labels the JPEG path gives them
// (XMP_CreatorTool, XMP_Creator), with the property's first letter capitalised so dc:creator and
// the JPEG path's XMP_Creator agree. A repeated property is suffixed rather than overwritten.
func heifXMPTags(packet []byte, tags map[string]string, h *heifItems) {
	fields, cutShort := xmpmeta.Fields(packet)
	if cutShort {
		h.warn("an XMP item contributed only its first %d values or %d bytes", xmpmeta.MaxFields, xmpmeta.MaxPacketBytes)
	}
	for _, f := range fields {
		name := f.Name
		if name != "" {
			name = strings.ToUpper(name[:1]) + name[1:]
		}
		key := "XMP_" + name
		if existing, taken := tags[key]; taken {
			if existing == f.Value {
				continue
			}
			for i := 2; ; i++ {
				alt := fmt.Sprintf("%s_%d", key, i)
				if _, dup := tags[alt]; !dup {
					key = alt
					break
				}
			}
		}
		tags[key] = f.Value
	}
}

// extractHEIF reads the Exif and XMP items of a HEIF file into tags. It returns the decoded Exif (for
// the GPS and altitude formatting ExtractExif shares with the other formats) and a payload-free
// warning when the file was not fully examined.
func extractHEIF(r io.ReaderAt, size int64, tags map[string]string) (*exif.Exif, string) {
	h := readHEIFItems(r, size)
	var x *exif.Exif
	if h.exif != nil {
		x = heifDecodeExif(h.exif, &h)
	}
	for _, p := range h.xmp {
		heifXMPTags(p, tags, &h)
	}
	return x, h.warning
}

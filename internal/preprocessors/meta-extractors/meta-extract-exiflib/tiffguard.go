// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractexiflib

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
)

// The bounded TIFF pre-check below was written for HEIF in #1158 and lifted here for #1163 so that
// every format whose Exif reaches goexif's exif.Decode (JPEG, PNG eXIf, TIFF, WebP, HEIF) is vetted
// first. A crafted block drives the decoder to multi-gigabyte allocations or an endless IFD loop.

// tiffMaxBlock bounds the TIFF stream read for vetting. exif.Decode buffers a TIFF file whole anyway;
// shortcut: a TIFF larger than this is reported as not fully examined, raise it if real scans exceed it.
const tiffMaxBlock = 1 << 30

// exifWarning1163 is the payload-free disclosure for a block the guard refused.
const exifWarning1163 = "the Exif block's IFD structure loops, runs past the block or declares more values than it holds, so it was not decoded"

// exifBlockIsSafe locates the TIFF block exactly where exif.Decode would (a TIFF file, a raw "Exif\0\0"
// block, or the first JPEG APP1 section) and vets it with tiffIsSafe. It returns true when there is no
// block to vet, because the decoder then fails on its own without allocating.
func exifBlockIsSafe(r io.Reader) bool {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return true
	}
	var block []byte
	switch string(header) {
	case "II*\x00", "MM\x00*", "Exif":
		if string(header) == "Exif" {
			var rest [2]byte
			if _, err := io.ReadFull(r, rest[:]); err != nil || rest != [2]byte{0, 0} {
				return true
			}
		}
		buf, err := io.ReadAll(io.LimitReader(r, tiffMaxBlock+1))
		if err != nil {
			return true
		}
		if len(buf) > tiffMaxBlock {
			return false
		}
		if string(header) == "Exif" {
			block = buf
		} else {
			block = append(header, buf...)
		}
	default:
		data, ok := firstAPP1(io.MultiReader(bytes.NewReader(header), r))
		if !ok || len(data) < 6 || string(data[:6]) != "Exif\x00\x00" {
			return true
		}
		block = data[6:]
	}
	return tiffIsSafe(block)
}

// firstAPP1 returns the data of the first 0xFF 0xE1 marker found anywhere in the stream, the way
// goexif's newAppSec does (it does not walk JPEG segments).
func firstAPP1(r io.Reader) ([]byte, bool) {
	br := bufio.NewReader(r)
	dataLen := 0
	for dataLen == 0 {
		if _, err := br.ReadBytes(0xFF); err != nil {
			return nil, false
		}
		c, err := br.ReadByte()
		if err != nil {
			return nil, false
		}
		if c != 0xE1 {
			continue
		}
		var l [2]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return nil, false
		}
		dataLen = int(binary.BigEndian.Uint16(l[:])) - 2
	}
	if dataLen < 0 {
		return nil, false
	}
	data := make([]byte, dataLen)
	if _, err := io.ReadFull(br, data); err != nil {
		return nil, false
	}
	return data, true
}

// tiffMaxIFDs bounds the top-level IFD chain of an Exif item. A camera writes two (the image and its
// thumbnail).
const tiffMaxIFDs = 16

// tiffMaxSubIFDs bounds the distinct sub-IFDs (Exif, GPS, Interoperability) vetted. The decoder reads
// at most three; a block naming more than this is not a camera's.
const tiffMaxSubIFDs = 16

// tiffTypeSize is the byte size of each TIFF field type the decoder reads.
var tiffTypeSize = map[uint16]uint64{1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}

// tiffIsSafe reports whether a TIFF block can be handed to the decoder. The decoder (goexif)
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
func tiffIsSafe(tiff []byte) bool {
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
		ts := tiffTypeSize[typ]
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
			length := tiffTypeSize[typ] * uint64(count)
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
		if n >= tiffMaxIFDs || seen[off] {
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
		if walked++; walked > tiffMaxSubIFDs {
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

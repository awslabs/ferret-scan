// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package embedded

import "bytes"

// A picture a container stores is read by the image metadata reader, which reports from a JPEG's
// Exif, XMP and IPTC blocks and from a PNG's text and eXIf chunks. When a limit keeps a picture from
// being read, the container says so only if the picture holds one of those blocks (#1197): a scanned
// document of a thousand pages whose pictures carry no metadata loses nothing the reader would have
// reported, and a note on every such file would be noise.

var (
	jpegSOI      = []byte{0xFF, 0xD8, 0xFF}
	pngSignature = []byte("\x89PNG\r\n\x1a\n")

	exifSignature        = []byte("Exif\x00\x00")
	xmpSignature         = []byte("http://ns.adobe.com/xap/1.0/\x00")
	xmpExtendedSignature = []byte("http://ns.adobe.com/xmp/extension/\x00")
	iptcSignature        = []byte("Photoshop 3.0\x00")
)

// IsJPEG reports whether b starts with a JPEG start-of-image marker followed by another marker.
func IsJPEG(b []byte) bool { return bytes.HasPrefix(b, jpegSOI) }

// IsPNG reports whether b starts with the PNG signature.
func IsPNG(b []byte) bool { return bytes.HasPrefix(b, pngSignature) }

// PictureHoldsMetadata reports whether a JPEG or PNG file holds a block the image reader reports
// from: in a JPEG an Exif or XMP APP1 segment or an IPTC APP13 segment, in a PNG a tEXt, zTXt, iTXt
// or eXIf chunk. Anything else is false.
//
// The walk is linear in the bytes it reads and stops at the first length that does not fit. A JPEG is
// read up to its first scan, which is where a writer puts these segments; a picture cut short still
// answers from the part that is there, so a caller may pass a prefix.
func PictureHoldsMetadata(b []byte) bool {
	switch {
	case IsJPEG(b):
		return jpegHoldsMetadata(b)
	case IsPNG(b):
		return pngHoldsMetadata(b)
	}
	return false
}

func jpegHoldsMetadata(b []byte) bool {
	i := 2
	for i+4 <= len(b) {
		if b[i] != 0xFF {
			return false
		}
		marker := b[i+1]
		switch {
		case marker == 0xFF:
			i++ // a fill byte before the marker
			continue
		case marker == 0x01 || (marker >= 0xD0 && marker <= 0xD8):
			i += 2 // a marker that carries no length
			continue
		case marker == 0xDA || marker == 0xD9:
			return false // start of scan, or end of image
		}
		length := int(b[i+2])<<8 | int(b[i+3])
		if length < 2 || length > len(b)-i-2 {
			return false
		}
		body := b[i+4 : i+2+length]
		switch marker {
		case 0xE1:
			if bytes.HasPrefix(body, exifSignature) || bytes.HasPrefix(body, xmpSignature) ||
				bytes.HasPrefix(body, xmpExtendedSignature) {
				return true
			}
		case 0xED:
			if bytes.HasPrefix(body, iptcSignature) {
				return true
			}
		}
		i += 2 + length
	}
	return false
}

func pngHoldsMetadata(b []byte) bool {
	i := len(pngSignature)
	for i+8 <= len(b) {
		length := int(uint32(b[i])<<24 | uint32(b[i+1])<<16 | uint32(b[i+2])<<8 | uint32(b[i+3]))
		switch string(b[i+4 : i+8]) {
		case "tEXt", "zTXt", "iTXt", "eXIf":
			return true
		case "IEND":
			return false
		}
		// A chunk is its length, type, data and CRC. A length past the bytes ends the walk.
		if length < 0 || length > len(b)-i-12 {
			return false
		}
		i += 12 + length
	}
	return false
}

// MetadataSignatures returns the byte strings that open a JPEG metadata segment's body, for a caller
// that has to decide from raw container bytes it could not parse. Each is preceded in a JPEG by an
// APP1 (0xFF 0xE1) or APP13 (0xFF 0xED) marker and a two-byte length.
func MetadataSignatures() [][]byte {
	return [][]byte{exifSignature, xmpSignature, xmpExtendedSignature, iptcSignature}
}

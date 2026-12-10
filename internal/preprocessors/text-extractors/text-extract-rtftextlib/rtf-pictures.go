// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import (
	"strconv"

	"github.com/awslabs/ferret-scan/v2/internal/embedded"
)

// An RTF document stores a picture in a \pict group: picture properties, then the picture file itself
// as hexadecimal or as \binN followed by N raw bytes. A \jpegblip or \pngblip picture is a JPEG or PNG
// file byte for byte, Exif block and text chunks included, which the image metadata reader takes as an
// embedded part. ExtractText skips the group (its bytes are not prose); ExtractPictures is the reader
// that decodes it (#1197).
//
// A metafile or device-dependent bitmap (\wmetafile, \emfblip, \pmmetafile, \macpict, \dibitmap,
// \wbitmap) is skipped without a note: no reader in this tool takes one.

const (
	// maxPictureBytes bounds one picture, the 50 MB the Office reader puts on one embedded part. A
	// picture over it keeps maxPictureBytes+1 bytes, so a caller sees it is over the cap and can still
	// ask PictureHoldsMetadata of its first bytes.
	maxPictureBytes = 50 * 1024 * 1024
	// maxPictures bounds how many pictures are decoded, the Office reader's part-count limit. Past it
	// a picture is decoded only far enough to tell whether it holds metadata.
	maxPictures = 4096
	// beyondPrefixBytes is how much of a picture past maxPictures is decoded for that test.
	beyondPrefixBytes = 256 * 1024
)

// Picture is one JPEG or PNG picture of an RTF document.
type Picture struct {
	// Name names the picture from the document's structure: "pict3.jpg" is the third \pict group in
	// document order, with the extension of the file it holds.
	Name string
	// Data is the picture file, at most maxPictureBytes+1 bytes.
	Data []byte
}

// Pictures is what ExtractPictures found.
type Pictures struct {
	// Found holds the first maxPictures JPEG and PNG pictures, in document order.
	Found []Picture
	// Total counts every JPEG and PNG picture in the document.
	Total int
	// BeyondWithMetadata counts the pictures past maxPictures that hold a metadata block.
	BeyondWithMetadata int
}

// ExtractPictures decodes the JPEG and PNG pictures of an RTF document. It reads the document once and
// is linear in its length; a document that is not RTF has none.
//
// kept: no production caller yet. Handing these pictures to the image reader needs a preprocessor
// with the router registered for .rtf, and the RTF redactor has to refuse, or rewrite, a picture whose
// finding it cannot find in the prose: its residue check looks for the value's text, which a picture
// stored as hexadecimal never holds, so it would write a copy with the picture intact (#1197).
func ExtractPictures(data []byte) Pictures {
	return extractPictures(data, officeLimits)
}

// pictureLimits are the limits ExtractPictures decodes under.
type pictureLimits struct {
	count  int // pictures decoded in full
	bytes  int // bytes kept of one picture, less one
	beyond int // bytes decoded of a picture past count
}

// officeLimits are the Office reader's: see maxPictures and maxPictureBytes.
var officeLimits = pictureLimits{count: maxPictures, bytes: maxPictureBytes, beyond: beyondPrefixBytes}

func extractPictures(data []byte, lim pictureLimits) Pictures {
	if len(data) > maxRTFBytes || !looksLikeRTF(data) {
		return Pictures{}
	}
	d := pictureDecoder{s: string(data), lim: lim}
	d.run()
	return d.out
}

// pictureDecoder is the state of one ExtractPictures walk.
type pictureDecoder struct {
	s   string
	lim pictureLimits
	out Pictures

	depth   int
	ordinal int  // \pict groups seen, of any kind
	in      bool // inside a \pict group
	pictAt  int  // depth of the \pict group
	skipAt  int  // depth of a destination nested in it whose content is not picture data, or -1
	blip    bool // the group declared \jpegblip or \pngblip
	other   bool // the group declared a metafile or bitmap type
	limit   int  // bytes kept of this picture
	buf     []byte
	half    int // a pending high nibble, or -1
}

func (d *pictureDecoder) run() {
	s := d.s
	for i := 0; i < len(s); {
		switch c := s[i]; c {
		case '{':
			d.depth++
			i++
		case '}':
			if d.in && d.skipAt == d.depth {
				d.skipAt = -1
			}
			if d.in && d.depth == d.pictAt {
				d.finish()
			}
			if d.depth > 0 {
				d.depth--
			}
			i++
		case '\\':
			word, param, hasParam, next := readControl(s, i)
			i = next
			if word == "bin" {
				i = d.binary(i, param, hasParam)
				continue
			}
			if !d.in {
				if word == "pict" {
					d.start()
				}
				continue
			}
			d.control(word, s, next)
		default:
			if d.in && d.skipAt < 0 {
				d.hex(c)
			}
			i++
		}
	}
	if d.in {
		d.finish() // a document cut inside a picture keeps what was decoded
	}
}

func (d *pictureDecoder) start() {
	d.ordinal++
	d.in, d.pictAt, d.skipAt = true, d.depth, -1
	d.blip, d.other = false, false
	d.buf, d.half = d.buf[:0], -1
	d.limit = d.lim.bytes + 1
	if d.out.Total >= d.lim.count {
		d.limit = d.lim.beyond
	}
}

// control handles a control word inside a \pict group.
func (d *pictureDecoder) control(word, s string, next int) {
	if d.skipAt >= 0 {
		return
	}
	switch word {
	case "jpegblip", "pngblip":
		d.blip = true
	case "emfblip", "wmetafile", "pmmetafile", "macpict", "dibitmap", "wbitmap":
		d.other = true
	case "picprop", "blipuid":
		// Destinations holding shape properties and a hexadecimal picture id, not picture bytes.
		d.skipAt = d.depth
	case "":
		// \* marks the group it opens as an ignorable destination: its content is not picture data.
		if isIgnorableMarker(s, next-1) {
			d.skipAt = d.depth
		}
	}
}

// hex adds one hexadecimal digit of picture data. Whitespace and anything else is not data.
func (d *pictureDecoder) hex(c byte) {
	var v int
	switch {
	case c >= '0' && c <= '9':
		v = int(c - '0')
	case c >= 'a' && c <= 'f':
		v = int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		v = int(c-'A') + 10
	default:
		return
	}
	if d.half < 0 {
		d.half = v
		return
	}
	if !d.other && len(d.buf) < d.limit {
		d.buf = append(d.buf, byte(d.half<<4|v))
	}
	d.half = -1
}

// keep adds raw picture bytes, up to the picture's limit.
func (d *pictureDecoder) keep(b string) {
	if d.other {
		return
	}
	if room := d.limit - len(d.buf); len(b) > room {
		b = b[:room]
	}
	d.buf = append(d.buf, b...)
}

// binary steps over the N bytes of \binN starting at i, keeping them when they are picture data.
func (d *pictureDecoder) binary(i int, param string, hasParam bool) int {
	n := 0
	if hasParam {
		if v, err := strconv.Atoi(param); err == nil && v > 0 {
			n = v
		}
	}
	if n > len(d.s)-i {
		n = len(d.s) - i
	}
	if d.in && d.skipAt < 0 {
		d.keep(d.s[i : i+n])
	}
	return i + n
}

// finish ends the current \pict group and keeps its picture when it is a JPEG or PNG file.
func (d *pictureDecoder) finish() {
	d.in = false
	if d.other || !d.blip || !(embedded.IsJPEG(d.buf) || embedded.IsPNG(d.buf)) {
		return
	}
	d.out.Total++
	if d.out.Total > d.lim.count {
		if embedded.PictureHoldsMetadata(d.buf) {
			d.out.BeyondWithMetadata++
		}
		return
	}
	ext := ".png"
	if embedded.IsJPEG(d.buf) {
		ext = ".jpg"
	}
	d.out.Found = append(d.out.Found, Picture{
		Name: "pict" + strconv.Itoa(d.ordinal) + ext,
		Data: append([]byte(nil), d.buf...),
	})
}

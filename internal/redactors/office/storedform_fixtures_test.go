// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office_test

// Builders for the stored-form matrix (#1251): pictures, audio, legacy compound files, PDFs and Office
// packages that hold a value in the form a real producer writes it. Standard library only, and every
// value is synthetic: the position is a public landmark, the names and numbers are made up.

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"strings"
	"testing"
	"unicode/utf16"
)

// ---- EXIF and TIFF ----

type ifdEntry struct {
	tag, typ uint16
	count    uint32
	value    []byte // the 4-byte value field, or the out-of-line data when longer
}

// tiffBlock lays out a little-endian TIFF stream: IFD0, then an optional GPS IFD, then every value
// that does not fit in 4 bytes. extra0 are additional IFD0 entries (Artist and the like).
func tiffBlock(extra0 []ifdEntry, gps []ifdEntry, pixel []byte, imageTags []ifdEntry) []byte {
	type ifd struct{ entries []ifdEntry }
	ifd0 := append(append([]ifdEntry{}, imageTags...), extra0...)
	if gps != nil {
		ifd0 = append(ifd0, ifdEntry{tag: 0x8825, typ: 4, count: 1}) // GPSInfo pointer, patched below
	}
	sortEntries(ifd0)
	sortEntries(gps)

	ifdSize := func(n int) int { return 2 + n*12 + 4 }
	off0 := 8
	offGPS := off0 + ifdSize(len(ifd0))
	dataAt := offGPS
	if gps != nil {
		dataAt += ifdSize(len(gps))
	}
	var data bytes.Buffer
	place := func(v []byte) uint32 {
		at := dataAt + data.Len()
		data.Write(v)
		if data.Len()%2 == 1 {
			data.WriteByte(0)
		}
		return uint32(at)
	}
	pixelAt := uint32(0)
	if pixel != nil {
		pixelAt = place(pixel)
	}
	write := func(buf *bytes.Buffer, es []ifdEntry) {
		_ = binary.Write(buf, binary.LittleEndian, uint16(len(es)))
		for _, e := range es {
			_ = binary.Write(buf, binary.LittleEndian, e.tag)
			_ = binary.Write(buf, binary.LittleEndian, e.typ)
			_ = binary.Write(buf, binary.LittleEndian, e.count)
			switch {
			case e.tag == 0x8825:
				_ = binary.Write(buf, binary.LittleEndian, uint32(offGPS))
			case e.tag == 273 && pixel != nil: // StripOffsets
				_ = binary.Write(buf, binary.LittleEndian, pixelAt)
			case len(e.value) <= 4:
				v := make([]byte, 4)
				copy(v, e.value)
				buf.Write(v)
			default:
				_ = binary.Write(buf, binary.LittleEndian, place(e.value))
			}
		}
		_ = binary.Write(buf, binary.LittleEndian, uint32(0))
	}
	var out bytes.Buffer
	out.WriteString("II*\x00")
	_ = binary.Write(&out, binary.LittleEndian, uint32(off0))
	write(&out, ifd0)
	if gps != nil {
		write(&out, gps)
	}
	out.Write(data.Bytes())
	return out.Bytes()
}

func sortEntries(es []ifdEntry) {
	for i := 1; i < len(es); i++ {
		for j := i; j > 0 && es[j].tag < es[j-1].tag; j-- {
			es[j], es[j-1] = es[j-1], es[j]
		}
	}
}

func rationals(pairs ...uint32) []byte {
	b := make([]byte, 4*len(pairs))
	for i, p := range pairs {
		binary.LittleEndian.PutUint32(b[4*i:], p)
	}
	return b
}

func asciiEntry(tag uint16, s string) ifdEntry {
	v := append([]byte(s), 0)
	return ifdEntry{tag: tag, typ: 2, count: uint32(len(v)), value: v}
}

// gpsEntries is 47 deg 37' 13.80" N, 122 deg 20' 57.48" W, which the reader prints as
// 47.620500, -122.349300, and, when withAltitude, 182 m above sea level.
func gpsEntries(withAltitude bool) []ifdEntry {
	es := []ifdEntry{
		{tag: 1, typ: 2, count: 2, value: []byte("N\x00")},
		{tag: 2, typ: 5, count: 3, value: rationals(47, 1, 37, 1, 1380, 100)},
		{tag: 3, typ: 2, count: 2, value: []byte("W\x00")},
		{tag: 4, typ: 5, count: 3, value: rationals(122, 1, 20, 1, 5748, 100)},
	}
	if withAltitude {
		es = append(es, ifdEntry{tag: 5, typ: 1, count: 1, value: []byte{0}},
			ifdEntry{tag: 6, typ: 5, count: 1, value: rationals(18200, 100)})
	}
	return es
}

// exifBlock is a TIFF stream as EXIF stores it: IFD0 with the given entries and a GPS IFD.
func exifBlock(ifd0 []ifdEntry, gps []ifdEntry) []byte {
	return tiffBlock(ifd0, gps, nil, nil)
}

// ---- JPEG ----

// tinyJPEG is an 8 x 8 grey baseline JPEG with no metadata, the one the issue's generator uses.
var tinyJPEG = mustHex("ffd8ffe000104a46494600010100000100010000ffdb004300140e0f120f0d14121012171514181e32211e1c1c" +
	"1e3d2c2e243249404c4b47404645505a736250556d5645466488656d777b8182814e608d978c7d96737e817cff" +
	"c0000b080008000801011100ffc40014000100000000000000000000000000000000ffc4001410010000000000" +
	"0000000000000000000000ffda0008010100003f003fffd9")

func mustHex(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := range b {
		_, _ = fmt.Sscanf(s[2*i:2*i+2], "%02x", &b[i])
	}
	return b
}

func jpegSegment(marker byte, body []byte) []byte {
	out := []byte{0xFF, marker, 0, 0}
	binary.BigEndian.PutUint16(out[2:], uint16(len(body)+2))
	return append(out, body...)
}

// jpegWith inserts segments after the JFIF APP0 of tinyJPEG.
func jpegWith(segments ...[]byte) []byte {
	out := append([]byte{}, tinyJPEG[:20]...)
	for _, s := range segments {
		out = append(out, s...)
	}
	return append(out, tinyJPEG[20:]...)
}

func exifAPP1(block []byte) []byte {
	return jpegSegment(0xE1, append([]byte("Exif\x00\x00"), block...))
}

func xmpPacket(fields string) string {
	return `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">` +
		`<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" ` +
		`xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">` + fields +
		`</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`
}

func xmpAPP1(packet string) []byte {
	return jpegSegment(0xE1, append([]byte("http://ns.adobe.com/xap/1.0/\x00"), packet...))
}

// ---- TIFF ----

// tinyTIFF is a 1 x 1 grey TIFF whose IFD0 points at a GPS IFD.
func tinyTIFF(gps []ifdEntry) []byte {
	short := func(tag uint16, v uint16) ifdEntry {
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, v)
		return ifdEntry{tag: tag, typ: 3, count: 1, value: b}
	}
	long := func(tag uint16, v uint32) ifdEntry {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, v)
		return ifdEntry{tag: tag, typ: 4, count: 1, value: b}
	}
	image := []ifdEntry{short(256, 1), short(257, 1), short(258, 8), short(259, 1), short(262, 1),
		long(273, 0), short(278, 1), long(279, 1)}
	return tiffBlock(nil, gps, []byte{0x80}, image)
}

// ---- PNG ----

func pngChunk(kind string, data []byte) []byte {
	out := make([]byte, 8, 12+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	copy(out[4:], kind)
	out = append(out, data...)
	crc := crc32.ChecksumIEEE(append([]byte(kind), data...))
	return binary.BigEndian.AppendUint32(out, crc)
}

func deflate(b []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// pngWith is a 1 x 1 grey PNG carrying the given chunks before its pixels.
func pngWith(chunks ...[]byte) []byte {
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], 1)
	binary.BigEndian.PutUint32(ihdr[4:], 1)
	ihdr[8] = 8
	out := append([]byte("\x89PNG\r\n\x1a\n"), pngChunk("IHDR", ihdr)...)
	for _, c := range chunks {
		out = append(out, c...)
	}
	out = append(out, pngChunk("IDAT", deflate([]byte{0, 0x80}))...)
	return append(out, pngChunk("IEND", nil)...)
}

func pngText(key string, latin1 []byte) []byte {
	return pngChunk("tEXt", append(append([]byte(key), 0), latin1...))
}

func pngZText(key, text string) []byte {
	return pngChunk("zTXt", append(append([]byte(key), 0, 0), deflate([]byte(text))...))
}

func pngIText(key, text string, compressed bool) []byte {
	b := append([]byte(key), 0)
	if compressed {
		b = append(b, 1, 0)
	} else {
		b = append(b, 0, 0)
	}
	b = append(b, 0, 0) // empty language tag and translated keyword
	if compressed {
		return pngChunk("iTXt", append(b, deflate([]byte(text))...))
	}
	return pngChunk("iTXt", append(b, text...))
}

// latin1 encodes s, which must hold only code points below 256, one byte per character.
func latin1(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		out = append(out, byte(r))
	}
	return out
}

// ---- GIF, BMP, WebP ----

// tinyGIFWithXMP is a 1 x 1 GIF89a carrying an XMP application extension, written the way Adobe
// writes it: the packet's bytes as they are, followed by the 258-byte "magic trailer".
func tinyGIFWithXMP(packet string) []byte {
	var b bytes.Buffer
	b.WriteString("GIF89a")
	b.Write([]byte{1, 0, 1, 0, 0x80, 0, 0}) // 1x1, global colour table of 2
	b.Write([]byte{0, 0, 0, 0xff, 0xff, 0xff})
	b.Write([]byte{0x21, 0xFF, 11})
	b.WriteString("XMP DataXMP")
	b.WriteString(packet)
	b.WriteByte(1)
	for i := 0xFF; i >= 0; i-- {
		b.WriteByte(byte(i))
	}
	b.WriteByte(0)
	b.Write([]byte{0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0}) // image descriptor
	b.Write([]byte{2, 2, 0x44, 0x01, 0})             // LZW data
	b.WriteByte(0x3B)
	return b.Bytes()
}

// tinyBMPWithXMP is a 1 x 1 24-bit BMP with an XMP packet after its pixels, which is where tools
// that add metadata to a BMP put it.
func tinyBMPWithXMP(packet string) []byte {
	var b bytes.Buffer
	b.WriteString("BM")
	_ = binary.Write(&b, binary.LittleEndian, uint32(58))
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))
	_ = binary.Write(&b, binary.LittleEndian, uint32(54))
	_ = binary.Write(&b, binary.LittleEndian, uint32(40))
	_ = binary.Write(&b, binary.LittleEndian, int32(1))
	_ = binary.Write(&b, binary.LittleEndian, int32(1))
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))
	_ = binary.Write(&b, binary.LittleEndian, uint16(24))
	b.Write(make([]byte, 24))
	b.Write([]byte{0x80, 0x80, 0x80, 0})
	b.WriteString(packet)
	return b.Bytes()
}

// webpWith is a 1 x 1 lossless WebP in the extended layout, with an EXIF chunk and an XMP chunk
// when given.
func webpWith(exif []byte, xmp string) []byte {
	vp8l := mustHex("2f00000010071011118888fe07")
	riffChunk := func(kind string, data []byte) []byte {
		out := append([]byte(kind), 0, 0, 0, 0)
		binary.LittleEndian.PutUint32(out[4:], uint32(len(data)))
		out = append(out, data...)
		if len(data)%2 == 1 {
			out = append(out, 0)
		}
		return out
	}
	flags := byte(0)
	if exif != nil {
		flags |= 0x08
	}
	if xmp != "" {
		flags |= 0x04
	}
	vp8x := []byte{flags, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	body := append([]byte("WEBP"), riffChunk("VP8X", vp8x)...)
	body = append(body, riffChunk("VP8L", vp8l)...)
	if exif != nil {
		body = append(body, riffChunk("EXIF", exif)...)
	}
	if xmp != "" {
		body = append(body, riffChunk("XMP ", []byte(xmp))...)
	}
	out := append([]byte("RIFF"), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(out[4:], uint32(len(body)))
	return append(out, body...)
}

// ---- Audio ----

func synchsafe(n int) []byte {
	return []byte{byte(n >> 21 & 0x7f), byte(n >> 14 & 0x7f), byte(n >> 7 & 0x7f), byte(n & 0x7f)}
}

// id3Frame is an ID3v2.3 frame: encoding byte, then the text as given.
func id3Frame(id string, encoding byte, text []byte) []byte {
	body := append([]byte{encoding}, text...)
	out := append([]byte(id), 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(out[4:], uint32(len(body)))
	return append(out, body...)
}

func utf16LEWithBOM(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func utf16LE(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// mp3With is an ID3v2.3 tag holding frames, followed by one silent MPEG-1 layer III frame.
func mp3With(frames ...[]byte) []byte {
	var body []byte
	for _, f := range frames {
		body = append(body, f...)
	}
	out := append([]byte("ID3\x03\x00\x00"), synchsafe(len(body))...)
	out = append(out, body...)
	frame := make([]byte, 417)
	copy(frame, []byte{0xFF, 0xFB, 0x90, 0x64})
	return append(out, frame...)
}

// wavWith is a short PCM WAV with a LIST/INFO chunk holding the given fields.
func wavWith(fields map[string][]byte, order []string) []byte {
	chunk := func(id string, data []byte) []byte {
		out := append([]byte(id), 0, 0, 0, 0)
		binary.LittleEndian.PutUint32(out[4:], uint32(len(data)))
		out = append(out, data...)
		if len(data)%2 == 1 {
			out = append(out, 0)
		}
		return out
	}
	fmtc := make([]byte, 16)
	binary.LittleEndian.PutUint16(fmtc[0:], 1)
	binary.LittleEndian.PutUint16(fmtc[2:], 1)
	binary.LittleEndian.PutUint32(fmtc[4:], 8000)
	binary.LittleEndian.PutUint32(fmtc[8:], 8000)
	binary.LittleEndian.PutUint16(fmtc[12:], 1)
	binary.LittleEndian.PutUint16(fmtc[14:], 8)
	info := []byte("INFO")
	for _, k := range order {
		info = append(info, chunk(k, append(fields[k], 0))...)
	}
	body := append([]byte("WAVE"), chunk("fmt ", fmtc)...)
	body = append(body, chunk("LIST", info)...)
	body = append(body, chunk("data", make([]byte, 16))...)
	out := append([]byte("RIFF"), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(out[4:], uint32(len(body)))
	return append(out, body...)
}

// flacWith is a FLAC stream with a STREAMINFO block and a VORBIS_COMMENT block.
func flacWith(comments ...string) []byte {
	streaminfo := make([]byte, 34)
	binary.BigEndian.PutUint16(streaminfo[0:], 4096)
	binary.BigEndian.PutUint16(streaminfo[2:], 4096)
	// 44100 Hz, 1 channel, 16 bits, 0 samples: 20 bits rate, 3 bits channels-1, 5 bits bps-1.
	v := uint64(44100)<<44 | uint64(0)<<41 | uint64(15)<<36
	binary.BigEndian.PutUint64(streaminfo[10:], v)
	var vc bytes.Buffer
	_ = binary.Write(&vc, binary.LittleEndian, uint32(len("ferret")))
	vc.WriteString("ferret")
	_ = binary.Write(&vc, binary.LittleEndian, uint32(len(comments)))
	for _, c := range comments {
		_ = binary.Write(&vc, binary.LittleEndian, uint32(len(c)))
		vc.WriteString(c)
	}
	block := func(kind byte, last bool, data []byte) []byte {
		h := kind
		if last {
			h |= 0x80
		}
		return append([]byte{h, byte(len(data) >> 16), byte(len(data) >> 8), byte(len(data))}, data...)
	}
	out := append([]byte("fLaC"), block(0, false, streaminfo)...)
	return append(out, block(4, true, vc.Bytes())...)
}

// m4aWith is an MP4 audio file whose moov/udta/meta/ilst holds the given atoms (name -> UTF-8 text).
func m4aWith(atoms [][2]string) []byte {
	box := func(kind string, payload ...[]byte) []byte {
		var body []byte
		for _, p := range payload {
			body = append(body, p...)
		}
		out := make([]byte, 4, 8+len(body))
		binary.BigEndian.PutUint32(out, uint32(8+len(body)))
		out = append(out, kind...)
		return append(out, body...)
	}
	var items []byte
	for _, a := range atoms {
		data := box("data", []byte{0, 0, 0, 1, 0, 0, 0, 0}, []byte(a[1]))
		items = append(items, box(a[0], data)...)
	}
	hdlr := box("hdlr", make([]byte, 8), []byte("mdir"), make([]byte, 13))
	meta := box("meta", []byte{0, 0, 0, 0}, hdlr, box("ilst", items))
	mvhdBody := make([]byte, 100)
	binary.BigEndian.PutUint32(mvhdBody[12:], 1000) // timescale
	mvhd := box("mvhd", mvhdBody)
	moov := box("moov", mvhd, box("udta", meta))
	ftyp := box("ftyp", []byte("M4A \x00\x00\x00\x00M4A mp42isom"))
	return append(ftyp, moov...)
}

// ---- Legacy compound files (.doc, .xls, .ppt) ----

type cfbStream struct {
	name string
	data []byte
}

// compoundFile builds a version 3 compound file (512-byte sectors, no mini stream: every stream is
// padded to at least 4096 bytes). When scatter is set the first stream's sectors are written in an
// interleaved order, so its bytes are not contiguous in the file although the FAT chains them in
// order, the way a document edited in place ends up.
func compoundFile(streams []cfbStream, scatter bool) []byte {
	const sector = 512
	const free, end, fatSect = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
	type placed struct {
		start uint32
		size  int
	}
	var sectors [][]byte // data sectors, starting at sector index 2 (0 = FAT, 1 = directory)
	fat := []uint32{fatSect, end}
	var places []placed
	for si, s := range streams {
		data := s.data
		if len(data) < 4096 {
			data = append(append([]byte{}, data...), make([]byte, 4096-len(data))...)
		}
		n := (len(data) + sector - 1) / sector
		chunks := make([][]byte, n)
		for i := range chunks {
			c := make([]byte, sector)
			copy(c, data[i*sector:min(len(data), (i+1)*sector)])
			chunks[i] = c
		}
		order := make([]int, n)
		for i := range order {
			order[i] = i
		}
		if scatter && si == 0 {
			// Logical sector i is stored at physical slot order[i]: reverse pairs.
			for i := 0; i+1 < n; i += 2 {
				order[i], order[i+1] = i+1, i
			}
		}
		base := len(sectors) + 2
		slots := make([][]byte, n)
		for logical, physical := range order {
			slots[physical] = chunks[logical]
		}
		sectors = append(sectors, slots...)
		for len(fat) < base+n {
			fat = append(fat, free)
		}
		for logical := 0; logical < n; logical++ {
			phys := uint32(base + order[logical])
			if logical+1 < n {
				fat[phys] = uint32(base + order[logical+1])
			} else {
				fat[phys] = end
			}
		}
		// The padded length: a stream declared under 4096 bytes would be looked for in the mini stream.
		places = append(places, placed{start: uint32(base + order[0]), size: len(data)})
	}
	for len(fat) < 128 {
		fat = append(fat, free)
	}
	dirent := func(name string, typ byte, start uint32, size uint64, left, right, child uint32) []byte {
		out := make([]byte, 128)
		if name != "" {
			n := append(utf16LE(name), 0, 0)
			copy(out, n)
			binary.LittleEndian.PutUint16(out[64:], uint16(len(n)))
			out[67] = 1
		}
		out[66] = typ
		binary.LittleEndian.PutUint32(out[68:], left)
		binary.LittleEndian.PutUint32(out[72:], right)
		binary.LittleEndian.PutUint32(out[76:], child)
		binary.LittleEndian.PutUint32(out[116:], start)
		binary.LittleEndian.PutUint64(out[120:], size)
		return out
	}
	// Root's child is entry 1; the others hang off its right sibling pointer, a valid (if
	// unbalanced) red-black tree for a reader that walks it.
	dir := dirent("Root Entry", 5, end, 0, free, free, 1)
	for i, p := range places {
		right := uint32(free)
		if i+2 <= len(places) {
			right = uint32(i + 2)
		}
		dir = append(dir, dirent(streams[i].name, 2, p.start, uint64(p.size), free, right, free)...)
	}
	for len(dir)%sector != 0 {
		dir = append(dir, dirent("", 0, free, 0, free, free, free)...)
	}
	if len(dir) > sector {
		panic("compoundFile: more than three streams")
	}
	var h bytes.Buffer
	h.Write(mustHex("d0cf11e0a1b11ae1"))
	h.Write(make([]byte, 16))
	_ = binary.Write(&h, binary.LittleEndian, []uint16{0x3E, 3, 0xFFFE, 9, 6})
	h.Write(make([]byte, 6))
	_ = binary.Write(&h, binary.LittleEndian, []uint32{0, 1, 1, 0, 4096, end, 0, end, 0})
	_ = binary.Write(&h, binary.LittleEndian, uint32(0)) // DIFAT[0] = sector 0
	for i := 1; i < 109; i++ {
		_ = binary.Write(&h, binary.LittleEndian, uint32(free))
	}
	out := h.Bytes()[:512]
	fatBytes := make([]byte, 512)
	for i, v := range fat[:128] {
		binary.LittleEndian.PutUint32(fatBytes[4*i:], v)
	}
	out = append(out, fatBytes...)
	out = append(out, dir...)
	for _, s := range sectors {
		out = append(out, s...)
	}
	return out
}

// wordStream is a WordDocument stream with the FIB magic and the text, UTF-16LE when wide.
func wordStream(text string, wide bool) []byte {
	var body []byte
	if wide {
		body = utf16LE(text)
	} else {
		body = latin1(text)
	}
	return append(append(mustHex("eca5c100"), make([]byte, 28)...), body...)
}

// summaryInformation is a SummaryInformation property set holding one Author (PIDSI_AUTHOR, 4)
// string, as code page 1252 (VT_LPSTR) unless wide, then VT_LPWSTR.
func summaryInformation(author string, wide bool) []byte {
	fmtid := mustHex("e0859ff2f94f6810ab9108002b27b3d9")
	var prop bytes.Buffer
	if wide {
		s := append(utf16LE(author), 0, 0)
		_ = binary.Write(&prop, binary.LittleEndian, uint32(31)) // VT_LPWSTR
		_ = binary.Write(&prop, binary.LittleEndian, uint32(len(s)/2))
		prop.Write(s)
	} else {
		s := append(latin1(author), 0)
		_ = binary.Write(&prop, binary.LittleEndian, uint32(30)) // VT_LPSTR
		_ = binary.Write(&prop, binary.LittleEndian, uint32(len(s)))
		prop.Write(s)
	}
	for prop.Len()%4 != 0 {
		prop.WriteByte(0)
	}
	var cp bytes.Buffer
	_ = binary.Write(&cp, binary.LittleEndian, uint32(2)) // VT_I2
	_ = binary.Write(&cp, binary.LittleEndian, uint16(1252))
	cp.Write([]byte{0, 0})
	// Section: size, count, then (id, offset) pairs, then the values.
	headerLen := 8 + 2*8
	var sec bytes.Buffer
	_ = binary.Write(&sec, binary.LittleEndian, uint32(headerLen+cp.Len()+prop.Len()))
	_ = binary.Write(&sec, binary.LittleEndian, uint32(2))
	_ = binary.Write(&sec, binary.LittleEndian, []uint32{1, uint32(headerLen), 4, uint32(headerLen + cp.Len())})
	sec.Write(cp.Bytes())
	sec.Write(prop.Bytes())
	var ps bytes.Buffer
	_ = binary.Write(&ps, binary.LittleEndian, []uint16{0xFFFE, 0, 0x0A00, 2})
	ps.Write(make([]byte, 16)) // CLSID
	_ = binary.Write(&ps, binary.LittleEndian, uint32(1))
	ps.Write(fmtid)
	_ = binary.Write(&ps, binary.LittleEndian, uint32(48))
	ps.Write(sec.Bytes())
	return ps.Bytes()
}

// ---- PDF ----

// tinyPDF is a one-page PDF whose text is in a content stream, deflated when packed.
func tinyPDF(text string, packed bool) []byte {
	content := []byte("BT /F1 12 Tf 20 100 Td (" + text + ") Tj ET")
	head := fmt.Sprintf("<< /Length %d >>", len(content))
	if packed {
		content = deflate(content)
		head = fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>", len(content))
	}
	objs := [][]byte{
		[]byte("<< /Type /Catalog /Pages 2 0 R >>"),
		[]byte("<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
		[]byte("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 500 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"),
		append(append([]byte(head+"\nstream\n"), content...), []byte("\nendstream")...),
		[]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
	}
	out := []byte("%PDF-1.4\n")
	var offs []int
	for i, o := range objs {
		offs = append(offs, len(out))
		out = append(out, fmt.Sprintf("%d 0 obj\n", i+1)...)
		out = append(out, o...)
		out = append(out, "\nendobj\n"...)
	}
	x := len(out)
	out = append(out, fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)...)
	for _, o := range offs {
		out = append(out, fmt.Sprintf("%010d 00000 n \n", o)...)
	}
	return append(out, fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x)...)
}

// ---- Office packages ----

const xmlDecl = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`

const fillerText = "Quarterly facilities report. No issues were found."

type member struct {
	name string
	data []byte
}

func zipOf(t testing.TB, members []member) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		method := zip.Deflate
		if m.name == "mimetype" {
			method = zip.Store
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: m.name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func contentTypes(mainPart, mainType, extra string) []byte {
	return []byte(xmlDecl + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/` + mainPart + `" ContentType="` + mainType + `"/>` + extra + `</Types>`)
}

func rootRels(target string) []byte {
	return []byte(xmlDecl + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="` +
		target + `"/></Relationships>`)
}

// docxWith is a Word package whose body holds bodyXML (runs inside one paragraph) and the parts.
func docxWith(t testing.TB, bodyRuns string, parts ...member) []byte {
	if bodyRuns == "" {
		bodyRuns = `<w:r><w:t>` + fillerText + `</w:t></w:r>`
	}
	members := []member{
		{"[Content_Types].xml", contentTypes("word/document.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml", "")},
		{"_rels/.rels", rootRels("word/document.xml")},
		{"word/document.xml", []byte(xmlDecl + `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p>` +
			bodyRuns + `</w:p></w:body></w:document>`)},
	}
	return zipOf(t, append(members, parts...))
}

func xlsxWith(t testing.TB, parts ...member) []byte {
	ns := "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
	rel := "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	members := []member{
		{"[Content_Types].xml", contentTypes("xl/workbook.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
			`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`)},
		{"_rels/.rels", rootRels("xl/workbook.xml")},
		{"xl/workbook.xml", []byte(xmlDecl + `<workbook xmlns="` + ns + `" xmlns:r="` + rel + `"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>`)},
		{"xl/_rels/workbook.xml.rels", []byte(xmlDecl + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="` +
			rel + `/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`)},
		{"xl/worksheets/sheet1.xml", []byte(xmlDecl + `<worksheet xmlns="` + ns + `"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>` +
			fillerText + `</t></is></c></row></sheetData></worksheet>`)},
	}
	return zipOf(t, append(members, parts...))
}

// pptxWith is a PowerPoint package whose one slide holds the given runs in one paragraph.
func pptxWith(t testing.TB, slideRuns string, parts ...member) []byte {
	p := "http://schemas.openxmlformats.org/presentationml/2006/main"
	a := "http://schemas.openxmlformats.org/drawingml/2006/main"
	rel := "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	if slideRuns == "" {
		slideRuns = `<a:r><a:t>` + fillerText + `</a:t></a:r>`
	}
	members := []member{
		{"[Content_Types].xml", contentTypes("ppt/presentation.xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
			`<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`)},
		{"_rels/.rels", rootRels("ppt/presentation.xml")},
		{"ppt/presentation.xml", []byte(xmlDecl + `<p:presentation xmlns:p="` + p + `" xmlns:r="` + rel + `"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>`)},
		{"ppt/_rels/presentation.xml.rels", []byte(xmlDecl + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="` +
			rel + `/slide" Target="slides/slide1.xml"/></Relationships>`)},
		{"ppt/slides/slide1.xml", []byte(xmlDecl + `<p:sld xmlns:p="` + p + `" xmlns:a="` + a + `"><p:cSld><p:spTree><p:sp><p:txBody><a:p>` +
			slideRuns + `</a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>`)},
	}
	return zipOf(t, append(members, parts...))
}

// odfWith is an OpenDocument package of the given kind (text, spreadsheet, presentation) holding
// the parts.
func odfWith(t testing.TB, kind string, parts ...member) []byte {
	return odfWithText(t, kind, fillerText, parts...)
}

// odfWithText is odfWith with the given text in the document's one paragraph or cell.
func odfWithText(t testing.TB, kind, text string, parts ...member) []byte {
	o := "urn:oasis:names:tc:opendocument:xmlns:"
	var body string
	switch kind {
	case "text":
		body = `<office:text><text:p>` + text + `</text:p></office:text>`
	case "spreadsheet":
		body = `<office:spreadsheet><table:table table:name="Sheet1"><table:table-row><table:table-cell office:value-type="string"><text:p>` +
			text + `</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet>`
	default:
		body = `<office:presentation><draw:page draw:name="page1"><draw:frame><draw:text-box><text:p>` + text +
			`</text:p></draw:text-box></draw:frame></draw:page></office:presentation>`
	}
	mime := "application/vnd.oasis.opendocument." + kind
	var entries strings.Builder
	for _, p := range parts {
		entries.WriteString(`<manifest:file-entry manifest:full-path="` + p.name + `" manifest:media-type="application/octet-stream"/>`)
	}
	members := []member{
		{"mimetype", []byte(mime)},
		{"META-INF/manifest.xml", []byte(`<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="` + o + `manifest:1.0" manifest:version="1.2">` +
			`<manifest:file-entry manifest:full-path="/" manifest:media-type="` + mime + `"/>` +
			`<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>` + entries.String() + `</manifest:manifest>`)},
		{"content.xml", []byte(`<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="` + o + `office:1.0" xmlns:text="` + o +
			`text:1.0" xmlns:table="` + o + `table:1.0" xmlns:draw="` + o + `drawing:1.0" office:version="1.2"><office:body>` + body +
			`</office:body></office:document-content>`)},
	}
	return zipOf(t, append(members, parts...))
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Fixtures for the #1197 picture reader, built in memory: the 8 x 8 grey JPEG of mkembedded.py (the
// script in #1195) with an Exif block holding an Artist and a GPS position, and small PDFs that store
// it as image XObjects. The name is fictitious and the position is a public landmark.

var testJPEG = mustHex("ffd8ffe000104a46494600010100000100010000ffdb004300140e0f120f0d14121012171514181e32211e1c1c" +
	"1e3d2c2e243249404c4b47404645505a736250556d5645466488656d777b8182814e608d978c7d96737e817cff" +
	"c0000b080008000801011100ffc40014000100000000000000000000000000000000ffc4001410010000000000" +
	"0000000000000000000000ffda0008010100003f003fffd9")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// exifAPP1 is mkembedded.py's exif(): an APP1 segment holding Artist and the GPS IFD.
func exifAPP1(artist string) []byte {
	le := binary.LittleEndian
	entry := func(tag, typ uint16, count uint32, value []byte) []byte {
		b := make([]byte, 8, 12)
		le.PutUint16(b[0:], tag)
		le.PutUint16(b[2:], typ)
		le.PutUint32(b[4:], count)
		v := append(append([]byte{}, value...), make([]byte, 4)...)[:4]
		return append(b, v...)
	}
	u32 := func(v uint32) []byte { b := make([]byte, 4); le.PutUint32(b, v); return b }
	u16 := func(v uint16) []byte { b := make([]byte, 2); le.PutUint16(b, v); return b }
	name := append([]byte(artist), 0)
	if len(name)%2 == 1 {
		name = append(name, 0)
	}
	nameAt := uint32(8 + 2 + 2*12 + 4)
	gpsAt := nameAt + uint32(len(name))
	latAt := gpsAt + 2 + 4*12 + 4
	tiff := []byte("II*\x00")
	tiff = append(tiff, u32(8)...)
	tiff = append(tiff, u16(2)...)
	tiff = append(tiff, entry(0x013B, 2, uint32(len(artist)+1), u32(nameAt))...)
	tiff = append(tiff, entry(0x8825, 4, 1, u32(gpsAt))...)
	tiff = append(tiff, u32(0)...)
	tiff = append(tiff, name...)
	tiff = append(tiff, u16(4)...)
	tiff = append(tiff, entry(1, 2, 2, []byte("N\x00"))...)
	tiff = append(tiff, entry(2, 5, 3, u32(latAt))...)
	tiff = append(tiff, entry(3, 2, 2, []byte("W\x00"))...)
	tiff = append(tiff, entry(4, 5, 3, u32(latAt+24))...)
	tiff = append(tiff, u32(0)...)
	for _, v := range []uint32{47, 1, 37, 1, 1380, 100, 122, 1, 20, 1, 5748, 100} {
		tiff = append(tiff, u32(v)...)
	}
	return app1([]byte("Exif\x00\x00"), tiff)
}

// app1 is an APP1 segment whose body is signature followed by payload.
func app1(signature, payload []byte) []byte {
	return segment(0xE1, append(append([]byte{}, signature...), payload...))
}

func segment(marker byte, body []byte) []byte {
	out := []byte{0xFF, marker, 0, 0}
	binary.BigEndian.PutUint16(out[2:], uint16(len(body)+2))
	return append(out, body...)
}

// jpegWith returns the test JPEG with segs inserted after its JFIF header, as mkembedded.py does.
func jpegWith(segs ...[]byte) []byte {
	out := append([]byte{}, testJPEG[:20]...)
	for _, s := range segs {
		out = append(out, s...)
	}
	return append(out, testJPEG[20:]...)
}

// photo is the picture of the issue: an Exif block with an Artist and a GPS position.
func photo() []byte { return jpegWith(exifAPP1("Jordan Whitfield")) }

// pdfDoc builds a PDF object by object. add returns the object number.
type pdfDoc struct{ objs [][]byte }

func (d *pdfDoc) add(body []byte) int {
	d.objs = append(d.objs, body)
	return len(d.objs)
}

// reserve adds a placeholder to fill with set, for an object that refers to a later one.
func (d *pdfDoc) reserve() int { return d.add(nil) }

func (d *pdfDoc) set(n int, body []byte) { d.objs[n-1] = body }

func streamObject(dict string, data []byte) []byte {
	out := []byte(fmt.Sprintf("<< %s /Length %d >>\nstream\n", dict, len(data)))
	out = append(out, data...)
	return append(out, "\nendstream"...)
}

// imageObject is an image XObject of the 8 x 8 picture with filter, a PDF name or array.
func imageObject(filter string, data []byte) []byte {
	return streamObject("/Type /XObject /Subtype /Image /Width 8 /Height 8 /ColorSpace /DeviceGray "+
		"/BitsPerComponent 8 /Filter "+filter, data)
}

// sortedNames returns the names of refs in sorted order, so a fixture's bytes are the same every run.
func sortedNames(refs map[string]int) []string {
	names := make([]string, 0, len(refs))
	for n := range refs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// xobjects renders an /XObject dictionary.
func xobjects(refs map[string]int) string {
	names := sortedNames(refs)
	var b strings.Builder
	b.WriteString("/XObject <<")
	for _, n := range names {
		fmt.Fprintf(&b, " /%s %d 0 R", n, refs[n])
	}
	b.WriteString(" >>")
	return b.String()
}

// formObject is a Form XObject drawing the XObjects of refs.
func formObject(refs map[string]int) []byte {
	var draw strings.Builder
	for _, n := range sortedNames(refs) {
		fmt.Fprintf(&draw, "/%s Do ", n)
	}
	return streamObject("/Type /XObject /Subtype /Form /BBox [0 0 8 8] /Resources << "+xobjects(refs)+" >>",
		[]byte(draw.String()))
}

// pdfPage is one page: the XObjects its resources name, and extra content (an inline image, say).
type pdfPage struct {
	xobjects map[string]int
	content  string
}

// build writes the document with one page per entry of pages, the pages' objects added last.
func (d *pdfDoc) build(pages ...pdfPage) []byte {
	const text = "Quarterly facilities report. No issues were found."
	catalog := d.reserve()
	tree := d.reserve()
	font := d.add([]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"))
	var kids []string
	for _, p := range pages {
		var draw strings.Builder
		fmt.Fprintf(&draw, "BT /F1 12 Tf 72 720 Td (%s) Tj ET\n", text)
		for _, n := range sortedNames(p.xobjects) {
			fmt.Fprintf(&draw, "q 57 0 0 57 72 640 cm /%s Do Q\n", n)
		}
		draw.WriteString(p.content)
		contents := d.add(streamObject("", []byte(draw.String())))
		res := fmt.Sprintf("<< /Font << /F1 %d 0 R >> %s >>", font, xobjects(p.xobjects))
		page := d.add([]byte(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] /Contents %d 0 R /Resources %s >>",
			tree, contents, res)))
		kids = append(kids, fmt.Sprintf("%d 0 R", page))
	}
	d.set(catalog, []byte(fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", tree)))
	d.set(tree, []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(kids))))

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(d.objs))
	for i, body := range d.objs {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n", i+1)
		out.Write(body)
		out.WriteString("\nendobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(d.objs)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(d.objs)+1, catalog, xref)
	return out.Bytes()
}

// inPDF is in.pdf of mkembedded.py: one page drawing the picture as /Im1.
func inPDF() []byte {
	d := &pdfDoc{}
	im := d.add(imageObject("/DCTDecode", photo()))
	return d.build(pdfPage{xobjects: map[string]int{"Im1": im}})
}

func deflate(b []byte) []byte {
	var out bytes.Buffer
	w := zlib.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

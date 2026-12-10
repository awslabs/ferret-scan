// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// The #1197 cases, in their own file as cases_1118.go is: a picture stored in a PDF that this reader
// does not take, and the \bin form of an RTF picture. The fixtures are built here byte by byte, as mkembedded.py (#1195) builds
// them, so nothing opaque is committed. The name the picture carries is assembled at init so no
// source line holds it, and the position is a public landmark.

// grey8x8JPEG is the 8 x 8 grey JPEG of mkembedded.py.
const grey8x8JPEG = "ffd8ffe000104a46494600010100000100010000ffdb004300140e0f120f0d14121012171514181e32211e1c1c" +
	"1e3d2c2e243249404c4b47404645505a736250556d5645466488656d777b8182814e608d978c7d96737e817cff" +
	"c0000b080008000801011100ffc40014000100000000000000000000000000000000ffc4001410010000000000" +
	"0000000000000000000000ffda0008010100003f003fffd9"

// photo1197 is mkembedded.py's photo.jpg: the JPEG with an Exif block after its JFIF header holding
// an Artist and a GPS IFD (latitude 47 37 13.80 N, longitude 122 20 57.48 W).
func photo1197(artist string) []byte {
	jpeg, err := hex.DecodeString(grey8x8JPEG)
	if err != nil {
		panic(err)
	}
	le := binary.LittleEndian
	u16 := func(v uint16) []byte { b := make([]byte, 2); le.PutUint16(b, v); return b }
	u32 := func(v uint32) []byte { b := make([]byte, 4); le.PutUint32(b, v); return b }
	entry := func(tag, typ uint16, count uint32, value []byte) []byte {
		b := append(u16(tag), u16(typ)...)
		b = append(b, u32(count)...)
		return append(b, append(append([]byte{}, value...), 0, 0, 0, 0)[:4]...)
	}
	name := append([]byte(artist), 0)
	if len(name)%2 == 1 {
		name = append(name, 0)
	}
	nameAt := uint32(8 + 2 + 2*12 + 4)
	gpsAt := nameAt + uint32(len(name))
	latAt := gpsAt + 2 + 4*12 + 4
	tiff := append([]byte("II*\x00"), u32(8)...)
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
	body := append([]byte("Exif\x00\x00"), tiff...)
	app1 := []byte{0xFF, 0xE1, byte((len(body) + 2) >> 8), byte(len(body) + 2)}
	out := append([]byte{}, jpeg[:20]...)
	out = append(out, app1...)
	out = append(out, body...)
	return append(out, jpeg[20:]...)
}

// pdf1197 is mkembedded.py's in.pdf: one page of text drawing one image XObject, /Im1, whose stream
// is picture under the given /Filter.
func pdf1197(filter string, picture []byte) []byte {
	content := []byte("BT /F1 12 Tf 72 720 Td (Quarterly facilities report. No issues were found.) Tj ET\n" +
		"q 57 0 0 57 72 640 cm /Im1 Do Q")
	stream := func(dict string, data []byte) []byte {
		out := []byte(fmt.Sprintf("<< %s/Length %d >>\nstream\n", dict, len(data)))
		return append(append(out, data...), "\nendstream"...)
	}
	objects := [][]byte{
		[]byte("<< /Type /Catalog /Pages 2 0 R >>"),
		[]byte("<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
		[]byte("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R " +
			"/Resources << /Font << /F1 5 0 R >> /XObject << /Im1 6 0 R >> >> >>"),
		stream("", content),
		[]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
		stream("/Type /XObject /Subtype /Image /Width 8 /Height 8 /ColorSpace /DeviceGray "+
			"/BitsPerComponent 8 /Filter "+filter+" ", picture),
	}
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objects))
	for i, body := range objects {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n", i+1)
		out.Write(body)
		out.WriteString("\nendobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return out.Bytes()
}

func deflate1197(b []byte) []byte {
	var out bytes.Buffer
	w := zlib.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

// rtfBin1197 is an RTF document with a picture stored as \bin after a paragraph long enough to keep
// the binary bytes out of the router's text sniff, followed by a paragraph that carries value. The
// picture's bytes hold braces, a \par and the value's shape.
func rtfBin1197(value string) []byte {
	pad := strings.Repeat("The quarterly facilities report lists no open issues. ", 12)
	blob := "\x89PNG\r\n\x1a\n}}}{\\par Leaked " + value + " }"
	return []byte("{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\f0 " + pad + "\\par\n" +
		fmt.Sprintf("{\\pict\\pngblip\\picw1\\pich1\\bin%d %s}\\par\n", len(blob), blob) +
		"Employee SSN " + value + " on file.\\par}\n")
}

func init() {
	artist := strings.Join([]string{"Jordan", "Whitfield"}, " ")
	photo := photo1197(artist)
	value := strings.Join([]string{"452", "11", "9384"}, "-")
	FileCases = append(FileCases,
		FileCase{
			Name: "file_pdf_picture_second_filter",
			Description: "#1197: in.pdf of mkembedded.py (#1195) with its picture, a JPEG holding an Exif Artist " +
				"and a GPS position, behind a second filter, [/FlateDecode /DCTDecode]. Out of scope: the stream " +
				"is not a JPEG file, so it is not read and carries no note. The same picture under /DCTDecode " +
				"alone is read and reports GPS and AUTHOR_INFO attributed to the picture; that case is not a " +
				"FileCase because a PDF cannot be redacted and TestGoldenFileRedactionSink requires every case " +
				"with findings to redact (see TestInPDFReportsWhatInDOCXReports in meta-extract-pdflib).",
			Checks:              []string{"METADATA", "PERSON_NAME"},
			Filename:            "photo_report_flate.pdf",
			Content:             pdf1197("[/FlateDecode /DCTDecode]", deflate1197(photo)),
			EnablePreprocessors: true,
		},
		FileCase{
			Name: "file_rtf_bin_picture_bytes",
			Description: "#1197: an RTF picture stored as \\bin whose bytes hold braces, a \\par and an SSN shape. " +
				"The blob is stepped over by its length inside the skipped \\pict, so only the SSN of the " +
				"paragraph after it is reported; before, a '}' among the bytes closed the group and the rest " +
				"of the picture was read as prose, reporting the value inside it as an SSN of the document.",
			Checks:              []string{"SSN"},
			Filename:            "bin_picture.rtf",
			Content:             rtfBin1197(value),
			EnablePreprocessors: true,
		},
	)
}

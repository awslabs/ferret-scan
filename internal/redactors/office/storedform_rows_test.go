// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office_test

import (
	"testing"
)

// The values every row stores. Synthetic: the position is a public landmark, the rest is made up.
const (
	sfGPS        = "47.620500, -122.349300"
	sfSSN        = "536-48-2173"
	sfName       = "Marisol Okonkwo-Brandt"
	sfNote       = "Payroll record for the facilities team. Social Security Number " + sfSSN + " is on file."
	sfAccentName = "Marisol Peña-Okonkwo"
	// sfPackedNote is long and repetitive enough that deflate codes it with Huffman tables, so the
	// value is in no byte of the compressed stream. A short note is stored as literals by zlib, and a
	// byte search would find it.
	sfPackedNote = "Facilities report, quarter four. Facilities report, quarter four. Facilities report, " +
		"quarter four. Facilities report, quarter four. Facilities report, quarter four. " + sfNote
)

// storedFormRow is one field of one part kind: how the part stores a value the scan reports, and
// what redaction must do with a container that holds the part.
type storedFormRow struct {
	name string // test name
	ext  string // the part's extension
	// field says which field holds the value and how its stored form compares with the reported text.
	field string
	// differs is true when the reported text is in none of the part's byte views (the bytes, the bytes
	// with character references resolved, the XML text with runs joined): the rows #1251 is about.
	differs bool
	// part builds the part's bytes.
	part func(t testing.TB) []byte
	// attachment places the part under embeddings/ rather than media/, and keeps it out of the
	// OpenDocument containers, which keep only pictures in a folder of their own.
	attachment bool
	// value is a reported value the part holds, searched for in a scan of the redacted copy.
	value string
	// refused lists the strategies under which no redactor can rewrite the part, so the container must
	// be refused rather than written. Every other strategy must write a copy that rescans clean.
	refused []string
}

var allStrategies = []string{"simple", "format_preserving", "synthetic"}

// storedFormRows is the matrix. Every extension in embedded.AdmittedExts has at least one row
// (TestEveryAdmittedPartKindHasAStoredFormRow), so admitting a kind means saying how it stores what
// the scan reports from it.
func storedFormRows() []storedFormRow {
	return []storedFormRow{
		// ---- JPEG: image_metadata (EXIF, XMP, IPTC, JPEG comment) ----
		{name: "jpg_gps_position", ext: ".jpg", differs: true,
			field: "EXIF GPS position: binary fractions of degrees, minutes and seconds, reported as decimal degrees",
			part:  func(t testing.TB) []byte { return jpegWith(exifAPP1(exifBlock(nil, gpsEntries(false)))) },
			value: sfGPS},
		{name: "jpg_gps_altitude", ext: ".jpg", differs: true,
			field: "EXIF GPS position with altitude: the altitude fraction is reported as '%.2f meters Above Sea Level'",
			part:  func(t testing.TB) []byte { return jpegWith(exifAPP1(exifBlock(nil, gpsEntries(true)))) },
			value: sfGPS},
		{name: "jpeg_gps_position", ext: ".jpeg", differs: true,
			field: "EXIF GPS position, the .jpeg spelling of the extension",
			part:  func(t testing.TB) []byte { return jpegWith(exifAPP1(exifBlock(nil, gpsEntries(false)))) },
			value: sfGPS},
		{name: "jpg_exif_artist", ext: ".jpg",
			field: "control: EXIF Artist, ASCII stored as reported",
			part: func(t testing.TB) []byte {
				return jpegWith(exifAPP1(exifBlock([]ifdEntry{asciiEntry(0x013B, sfName)}, nil)))
			},
			value: sfName},
		{name: "jpg_xmp_creator", ext: ".jpg",
			field: "control: XMP dc:creator in an APP1 packet, stored as reported",
			part: func(t testing.TB) []byte {
				return jpegWith(xmpAPP1(xmpPacket(`<dc:creator>` + sfName + `</dc:creator>`)))
			},
			value: sfName},

		// ---- PNG: image_metadata (eXIf, tEXt, zTXt, iTXt) ----
		{name: "png_exif_gps", ext: ".png", differs: true,
			field: "eXIf chunk GPS position, reported as decimal degrees",
			part:  func(t testing.TB) []byte { return pngWith(pngChunk("eXIf", exifBlock(nil, gpsEntries(false)))) },
			value: sfGPS},
		{name: "png_ztxt", ext: ".png", differs: true,
			field: "zTXt chunk: the text is deflated",
			part:  func(t testing.TB) []byte { return pngWith(pngZText("Comment", sfPackedNote)) },
			value: sfSSN},
		{name: "png_itxt_compressed", ext: ".png", differs: true,
			field: "iTXt chunk with the compression flag set: the text is deflated",
			part:  func(t testing.TB) []byte { return pngWith(pngIText("Description", sfPackedNote, true)) },
			value: sfSSN},
		{name: "png_text_latin1", ext: ".png", differs: true,
			field: "tEXt chunk: Latin-1, reported as UTF-8, so a name with an accent is spelled differently",
			part: func(t testing.TB) []byte {
				return pngWith(pngText("Author", latin1("Prepared by "+sfAccentName)))
			},
			value: sfAccentName},
		{name: "png_text_percent", ext: ".png", differs: true,
			field: "tEXt chunk holding percent-encoded text, which the reader decodes",
			part: func(t testing.TB) []byte {
				return pngWith(pngText("mxfile", []byte("Employee%20SSN%20536%2D48%2D2173")))
			},
			value: sfSSN},
		{name: "png_xmp_percent", ext: ".png", differs: true,
			field: "XMP packet in an iTXt chunk holding a percent escape: the reader decodes it, so the reported line " +
				"is spelled differently from the packet",
			part: func(t testing.TB) []byte {
				// One line, as Photoshop writes a packet into a PNG, so the finding is the whole packet; the
				// tool name under the old xap: prefix, so the only finding is the one this row is about.
				return pngWith(pngIText("XML:com.adobe.xmp", xmpPacket(`<xap:CreatorTool xmlns:xap="http://ns.adobe.com/xap/1.0/">`+
					`Adobe Photoshop CC 2019 (Macintosh)</xap:CreatorTool><dc:source>file:///Users/marisol/My%20Pictures/site.psd`+
					`</dc:source>`), false))
			},
			value: "My Pictures"},
		{name: "png_itxt_plain", ext: ".png",
			field: "control: uncompressed iTXt, UTF-8 stored as reported",
			part:  func(t testing.TB) []byte { return pngWith(pngIText("Description", sfNote, false)) },
			value: sfSSN},

		// ---- TIFF: image_metadata; no redactor rewrites a TIFF ----
		{name: "tif_gps_position", ext: ".tif", differs: true,
			field:   "TIFF GPS position, reported as decimal degrees; no redactor rewrites a TIFF",
			part:    func(t testing.TB) []byte { return tinyTIFF(gpsEntries(false)) },
			value:   sfGPS,
			refused: allStrategies},
		{name: "tiff_gps_position", ext: ".tiff", differs: true,
			field:   "TIFF GPS position, the .tiff spelling",
			part:    func(t testing.TB) []byte { return tinyTIFF(gpsEntries(false)) },
			value:   sfGPS,
			refused: allStrategies},

		// ---- GIF, BMP, WebP: image_metadata; no redactor rewrites them ----
		{name: "gif_xmp", ext: ".gif",
			field:   "control: XMP application extension, stored as reported (the reader reads no GIF comment)",
			part:    func(t testing.TB) []byte { return tinyGIFWithXMP(xmpPacket(`<dc:creator>` + sfName + `</dc:creator>`)) },
			value:   sfName,
			refused: allStrategies},
		{name: "bmp_xmp", ext: ".bmp",
			field:   "control: an XMP packet after the pixels, stored as reported (a BMP has no metadata of its own)",
			part:    func(t testing.TB) []byte { return tinyBMPWithXMP(xmpPacket(`<dc:creator>` + sfName + `</dc:creator>`)) },
			value:   sfName,
			refused: allStrategies},
		{name: "webp_xmp", ext: ".webp",
			field:   "control: XMP chunk, stored as reported",
			part:    func(t testing.TB) []byte { return webpWith(nil, xmpPacket(`<dc:creator>`+sfName+`</dc:creator>`)) },
			value:   sfName,
			refused: allStrategies},

		// ---- Audio: audio_metadata ----
		{name: "mp3_id3_latin1", ext: ".mp3",
			field:   "control: ID3v2.3 TPE1 frame, ISO-8859-1, stored as reported; the audio redactor declares no synthetic",
			part:    func(t testing.TB) []byte { return mp3With(id3Frame("TPE1", 0, []byte(sfName))) },
			value:   sfName,
			refused: []string{"synthetic"}},
		{name: "wav_info", ext: ".wav",
			field: "control: RIFF LIST/INFO IART, stored as reported",
			part: func(t testing.TB) []byte {
				return wavWith(map[string][]byte{"IART": []byte(sfName)}, []string{"IART"})
			},
			value:   sfName,
			refused: []string{"synthetic"}},
		{name: "flac_vorbis", ext: ".flac",
			field:   "control: Vorbis comment ARTIST, UTF-8 stored as reported",
			part:    func(t testing.TB) []byte { return flacWith("ARTIST=" + sfName) },
			value:   sfName,
			refused: []string{"synthetic"}},
		{name: "m4a_ilst", ext: ".m4a",
			field:   "control: MP4 ilst \u00a9ART atom, UTF-8 stored as reported",
			part:    func(t testing.TB) []byte { return m4aWith([][2]string{{"\xa9ART", sfName}}) },
			value:   sfName,
			refused: []string{"synthetic"}},

		// ---- Legacy compound files: office_metadata (legacy OLE reader) ----
		{name: "doc_body_utf16", ext: ".doc", attachment: true, differs: true,
			field: "WordDocument text stored as UTF-16LE, reported as UTF-8",
			part: func(t testing.TB) []byte {
				return compoundFile([]cfbStream{{"WordDocument", wordStream(sfNote, true)}}, false)
			},
			value:   sfSSN,
			refused: []string{"synthetic"}},
		{name: "doc_body_8bit", ext: ".doc", attachment: true,
			field: "control: WordDocument text stored one byte per character",
			part: func(t testing.TB) []byte {
				return compoundFile([]cfbStream{{"WordDocument", wordStream(sfNote, false)}}, false)
			},
			value:   sfSSN,
			refused: []string{"synthetic"}},
		{name: "doc_author_cp1252", ext: ".doc", attachment: true,
			field: "control: SummaryInformation Author in code page 1252; the reader passes the byte through undecoded, " +
				"so the reported text holds the byte the part holds",
			part: func(t testing.TB) []byte {
				return compoundFile([]cfbStream{{"WordDocument", wordStream(fillerText, false)},
					{"\x05SummaryInformation", summaryInformation(sfAccentName, false)}}, false)
			},
			value:   "Marisol Pe\xf1a-Okonkwo",
			refused: []string{"synthetic"}},
		{name: "doc_author_utf16", ext: ".doc", attachment: true, differs: true,
			field: "SummaryInformation Author as VT_LPWSTR, UTF-16LE on disk",
			part: func(t testing.TB) []byte {
				return compoundFile([]cfbStream{{"WordDocument", wordStream(fillerText, false)},
					{"\x05SummaryInformation", summaryInformation(sfName, true)}}, false)
			},
			value:   sfName,
			refused: []string{"synthetic"}},
		{name: "doc_split_sectors", ext: ".doc", attachment: true, differs: true,
			field: "WordDocument text whose value straddles two 512-byte sectors stored out of order: contiguous in the stream, not in the file",
			part: func(t testing.TB) []byte {
				text := stringsRepeat("x", 474) + " " + sfSSN + " is on file."
				return compoundFile([]cfbStream{{"WordDocument", wordStream(text, false)}}, true)
			},
			value:   sfSSN,
			refused: []string{"synthetic"}},
		{name: "xls_text_utf16", ext: ".xls", attachment: true, differs: true,
			field: "Workbook stream text stored as UTF-16LE",
			part: func(t testing.TB) []byte {
				return compoundFile([]cfbStream{{"Workbook", append(make([]byte, 32), utf16LE(sfNote)...)}}, false)
			},
			value:   sfSSN,
			refused: []string{"synthetic"}},
		{name: "ppt_text_utf16", ext: ".ppt", attachment: true, differs: true,
			field: "PowerPoint Document stream text stored as UTF-16LE",
			part: func(t testing.TB) []byte {
				return compoundFile([]cfbStream{{"PowerPoint Document", append(make([]byte, 32), utf16LE(sfNote)...)}}, false)
			},
			value:   sfSSN,
			refused: []string{"synthetic"}},

		// ---- Kinds outside embedded.AdmittedExts that the scan also reads (the read side admits a part by
		// what the router can process, so these are scanned when a producer attaches them) ----
		{name: "txt_utf16", ext: ".txt", attachment: true, differs: true,
			field: "plain text in UTF-16LE with a byte-order mark, decoded by the plain-text reader",
			part:  func(t testing.TB) []byte { return utf16LEWithBOM(sfNote) },
			value: sfSSN},
		{name: "csv_utf16", ext: ".csv", attachment: true, differs: true,
			field: "CSV in UTF-16LE with a byte-order mark",
			part:  func(t testing.TB) []byte { return utf16LEWithBOM("name,ssn\r\nM," + sfSSN + "\r\n") },
			value: sfSSN},
		{name: "rtf_hex_escapes", ext: ".rtf", attachment: true, differs: true,
			field: "RTF text whose digits are written as \\'hh escapes, decoded by the RTF reader",
			part: func(t testing.TB) []byte {
				return []byte(`{\rtf1\ansi\deff0 {\fonttbl {\f0 Helvetica;}}\f0 Payroll record. Social Security Number ` +
					`\'35\'33\'36-48-2173 is on file.\par }`)
			},
			value: sfSSN},
		{name: "rtf_unicode_escape", ext: ".rtf", attachment: true, differs: true,
			field: "RTF text with a \\uN escape for an accented letter",
			part: func(t testing.TB) []byte {
				return []byte(`{\rtf1\ansi\deff0 {\fonttbl {\f0 Helvetica;}}\f0 Prepared by Marisol Pe\u241?a-Okonkwo for the team.\par }`)
			},
			value: sfAccentName},
		{name: "odt_body", ext: ".odt", attachment: true,
			field: "control: an attached OpenDocument text whose body holds the value as written",
			part:  func(t testing.TB) []byte { return odfWithText(t, "text", sfNote) },
			value: sfSSN},

		// ---- PDF: always handed to its redactor, which refuses ----
		{name: "pdf_packed", ext: ".pdf", attachment: true, differs: true,
			field:   "control: a PDF whose text stream is deflated; always dispatched, and no redactor rewrites a PDF",
			part:    func(t testing.TB) []byte { return tinyPDF(sfPackedNote, true) },
			value:   sfSSN,
			refused: allStrategies},

		// ---- OOXML documents as parts: Text Extractor + office_metadata, recursing ----
		{name: "docx_nested_pdf", ext: ".docx", attachment: true, differs: true,
			field: "a deflated PDF attached to an attached .docx: the PDF's text is in the inner document's text",
			part: func(t testing.TB) []byte {
				return docxWith(t, "", member{"word/embeddings/attach.pdf",
					tinyPDF(sfPackedNote, true)})
			},
			value:   sfSSN,
			refused: allStrategies},
		{name: "docx_nested_gps", ext: ".docx", attachment: true, differs: true,
			field: "a geotagged JPEG inside an attached .docx",
			part: func(t testing.TB) []byte {
				return docxWith(t, "", member{"word/media/image1.jpg", jpegWith(exifAPP1(exifBlock(nil, gpsEntries(false))))})
			},
			value: sfGPS},
		{name: "docx_nested_utf16_doc", ext: ".docx", attachment: true, differs: true,
			field: "a UTF-16LE legacy .doc inside an attached .docx",
			part: func(t testing.TB) []byte {
				return docxWith(t, "", member{"word/embeddings/attached.doc",
					compoundFile([]cfbStream{{"WordDocument", wordStream(sfNote, true)}}, false)})
			},
			value:   sfSSN,
			refused: []string{"synthetic"}},
		{name: "xlsx_nested_gps", ext: ".xlsx", attachment: true, differs: true,
			field: "a geotagged JPEG inside an attached .xlsx",
			part: func(t testing.TB) []byte {
				return xlsxWith(t, member{"xl/media/image1.jpg", jpegWith(exifAPP1(exifBlock(nil, gpsEntries(false))))})
			},
			value: sfGPS},
		{name: "pptx_runs_joined_with_space", ext: ".pptx", attachment: true, differs: true,
			field: "an attached .pptx whose name is split across two runs, which the reader joins with a space",
			part: func(t testing.TB) []byte {
				return pptxWith(t, `<a:r><a:t>Prepared by Marisol</a:t></a:r><a:r><a:t>Okonkwo-Brandt for the team.</a:t></a:r>`)
			},
			value: sfName},
		{name: "docx_body_plain", ext: ".docx", attachment: true,
			field: "control: an attached .docx whose body holds the value in one run",
			part: func(t testing.TB) []byte {
				return docxWith(t, `<w:r><w:t>`+sfNote+`</w:t></w:r>`)
			},
			value: sfSSN},
	}
}

func stringsRepeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

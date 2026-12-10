// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractrtftextlib

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/embedded"
)

// #1197: an RTF \pict group stores a picture as hexadecimal or as \binN raw bytes.

// tinyJPEG is the 8 x 8 grey JPEG of mkembedded.py (#1195), with an Exif block holding an Artist.
var tinyJPEG = func() []byte {
	b, err := hex.DecodeString("ffd8ffe000104a46494600010100000100010000ffdb004300140e0f120f0d14121012171514181e32211e1c1c" +
		"1e3d2c2e243249404c4b47404645505a736250556d5645466488656d777b8182814e608d978c7d96737e817cff" +
		"c0000b080008000801011100ffc40014000100000000000000000000000000000000ffc4001410010000000000" +
		"0000000000000000000000ffda0008010100003f003fffd9")
	if err != nil {
		panic(err)
	}
	return b
}()

func exifJPEG() []byte {
	tiff := []byte("II*\x00\x08\x00\x00\x00\x01\x00\x3b\x01\x02\x00\x07\x00\x00\x00\x1a\x00\x00\x00\x00\x00\x00\x00Jordan\x00")
	body := append([]byte("Exif\x00\x00"), tiff...)
	seg := []byte{0xFF, 0xE1, 0, 0}
	binary.BigEndian.PutUint16(seg[2:], uint16(len(body)+2))
	out := append([]byte{}, tinyJPEG[:20]...)
	out = append(out, append(seg, body...)...)
	return append(out, tinyJPEG[20:]...)
}

// pngWithText is a 1 x 1 PNG whose tEXt chunk holds an Author, and whose bytes hold braces.
func pngWithText() []byte {
	chunk := func(typ string, data []byte) []byte {
		out := make([]byte, 4, 12+len(data))
		binary.BigEndian.PutUint32(out, uint32(len(data)))
		out = append(out, typ...)
		out = append(out, data...)
		crc := make([]byte, 4)
		binary.BigEndian.PutUint32(crc, crc32.ChecksumIEEE(append([]byte(typ), data...)))
		return append(out, crc...)
	}
	out := []byte("\x89PNG\r\n\x1a\n")
	out = append(out, chunk("IHDR", []byte{0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0})...)
	out = append(out, chunk("tEXt", []byte("Author\x00Jordan Whitfield }{\\par"))...)
	out = append(out, chunk("IDAT", []byte{0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01})...)
	return append(out, chunk("IEND", nil)...)
}

// hexLines writes b as hexadecimal broken into lines, the way producers write a \pict.
func hexLines(b []byte) string {
	h := hex.EncodeToString(b)
	var out strings.Builder
	for len(h) > 64 {
		out.WriteString(h[:64] + "\r\n")
		h = h[64:]
	}
	out.WriteString(h)
	return out.String()
}

func pictures(t *testing.T, doc string) Pictures {
	t.Helper()
	return ExtractPictures([]byte(doc))
}

func TestPictReadsHexAndBinPictures(t *testing.T) {
	jpeg, png := exifJPEG(), pngWithText()
	for _, tc := range []struct {
		name string
		doc  string
		want []Picture
	}{
		{"in.rtf of mkembedded.py", rtf("Quarterly facilities report.\\par\n{\\pict\\jpegblip\\picw8\\pich8\\picwgoal1134\\pichgoal1134\n" +
			hex.EncodeToString(jpeg) + "}\\par"), []Picture{{"pict1.jpg", jpeg}}},
		{"hexadecimal over many lines", rtf("{\\pict\\pngblip " + hexLines(png) + "}"), []Picture{{"pict1.png", png}}},
		{"\\bin", rtf(fmt.Sprintf("{\\pict\\pngblip\\picw1\\pich1\\bin%d %s}", len(png), png)), []Picture{{"pict1.png", png}}},
		{"\\bin in a group of its own, as LibreOffice writes it",
			rtf(fmt.Sprintf("{\\pict\\picscalex89\\pngblip\\picw709\\pich70 {\\bin%d %s}}", len(png), png)),
			[]Picture{{"pict1.png", png}}},
		{"Word's pair: a JPEG in \\shppict and a metafile in \\nonshppict",
			rtf("{\\*\\shppict{\\pict{\\*\\picprop{\\sp{\\sn wzName}{\\sv Picture 1}}}\\jpegblip\\bliptag-1 {\\*\\blipuid 0123456789abcdef0123456789abcdef}" +
				hex.EncodeToString(jpeg) + "}}{\\nonshppict{\\pict\\wmetafile8\\picw8\\pich8 0100090000035d00}}"),
			[]Picture{{"pict1.jpg", jpeg}}},
		{"a picture id and shape properties written without \\* are not picture data",
			rtf("{\\pict\\jpegblip{\\blipuid 0123456789abcdef0123456789abcdef}{\\picprop{\\sp{\\sn a}{\\sv 0011}}}" + hex.EncodeToString(jpeg) + "}"),
			[]Picture{{"pict1.jpg", jpeg}}},
		{"an ignorable destination's content is not picture data",
			rtf("{\\pict\\jpegblip{\\*\\unknowndest 0123456789abcdef}" + hex.EncodeToString(jpeg) + "}"),
			[]Picture{{"pict1.jpg", jpeg}}},
		{"the ordinal counts every \\pict", rtf("{\\pict\\emfblip 0100}{\\pict\\jpegblip " + hex.EncodeToString(jpeg) + "}"),
			[]Picture{{"pict2.jpg", jpeg}}},
		{"an odd trailing nibble is dropped", rtf("{\\pict\\jpegblip " + hex.EncodeToString(jpeg) + "f}"),
			[]Picture{{"pict1.jpg", jpeg}}},
		{"a document cut inside the picture keeps what was decoded",
			"{\\rtf1 {\\pict\\jpegblip " + hex.EncodeToString(jpeg), []Picture{{"pict1.jpg", jpeg}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pictures(t, tc.doc)
			if len(got.Found) != len(tc.want) || got.Total != len(tc.want) {
				t.Fatalf("found %d pictures (total %d), want %d", len(got.Found), got.Total, len(tc.want))
			}
			for i, w := range tc.want {
				if got.Found[i].Name != w.Name || !bytes.Equal(got.Found[i].Data, w.Data) {
					t.Errorf("picture %d: %q, %d bytes; want %q, %d bytes", i, got.Found[i].Name, len(got.Found[i].Data), w.Name, len(w.Data))
				}
			}
		})
	}
}

func TestPictSkipsMetafilesAndPicturesThatAreNotJPEGOrPNG(t *testing.T) {
	jpegHex := hex.EncodeToString(exifJPEG())
	for name, doc := range map[string]string{
		"\\wmetafile":                      "{\\pict\\wmetafile8\\picw8\\pich8 " + jpegHex + "}",
		"\\emfblip":                        "{\\pict\\emfblip " + jpegHex + "}",
		"\\pmmetafile":                     "{\\pict\\pmmetafile1 " + jpegHex + "}",
		"\\macpict":                        "{\\pict\\macpict " + jpegHex + "}",
		"\\dibitmap":                       "{\\pict\\dibitmap0 " + jpegHex + "}",
		"\\wbitmap":                        "{\\pict\\wbitmap0 " + jpegHex + "}",
		"no picture type":                  "{\\pict " + jpegHex + "}",
		"\\jpegblip holding no JPEG":       "{\\pict\\jpegblip 0011223344556677}",
		"a picture id is not picture data": "{\\pict\\jpegblip{\\*\\blipuid " + jpegHex + "}}",
		// A group that declares a metafile type is skipped wherever the word sits.
		"a metafile type after the data": "{\\pict\\jpegblip " + jpegHex + "\\emfblip}",
	} {
		t.Run(name, func(t *testing.T) {
			if got := pictures(t, rtf(doc)); len(got.Found) != 0 || got.Total != 0 {
				t.Errorf("found %+v; want nothing and no count", got)
			}
		})
	}
	if got := ExtractPictures([]byte("not rtf {\\pict\\jpegblip " + jpegHex + "}")); len(got.Found) != 0 {
		t.Errorf("a file that is not RTF yielded %d pictures", len(got.Found))
	}
}

func TestPictLimits(t *testing.T) {
	jpeg := exifJPEG()
	doc := func(n int, data []byte) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString("{\\pict\\jpegblip " + hex.EncodeToString(data) + "}")
		}
		return rtf(b.String())
	}
	t.Run("count", func(t *testing.T) {
		got := extractPictures([]byte(doc(7, jpeg)), pictureLimits{count: 5, bytes: maxPictureBytes, beyond: beyondPrefixBytes})
		if len(got.Found) != 5 || got.Total != 7 || got.BeyondWithMetadata != 2 {
			t.Errorf("found %d, total %d, beyond with metadata %d; want 5, 7, 2", len(got.Found), got.Total, got.BeyondWithMetadata)
		}
		plain := extractPictures([]byte(doc(7, tinyJPEG)), pictureLimits{count: 5, bytes: maxPictureBytes, beyond: beyondPrefixBytes})
		if plain.Total != 7 || plain.BeyondWithMetadata != 0 {
			t.Errorf("total %d, beyond with metadata %d; want 7 and 0 for pictures without metadata", plain.Total, plain.BeyondWithMetadata)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		lim := pictureLimits{count: 5, bytes: 40, beyond: beyondPrefixBytes}
		for name, d := range map[string]string{
			"hexadecimal": doc(1, jpeg),
			"\\bin":       rtf(fmt.Sprintf("{\\pict\\jpegblip\\bin%d %s}", len(jpeg), jpeg)),
		} {
			got := extractPictures([]byte(d), lim)
			if len(got.Found) != 1 || len(got.Found[0].Data) != 41 || !bytes.Equal(got.Found[0].Data, jpeg[:41]) {
				t.Errorf("%s: found %+v; want one picture cut at 41 bytes, one over the limit", name, got)
			}
		}
	})
	t.Run("the default limits are the Office reader's", func(t *testing.T) {
		if officeLimits.count != 4096 || officeLimits.bytes != 50*1024*1024 {
			t.Errorf("officeLimits = %+v", officeLimits)
		}
	})
}

// TestABinBlobInASkippedPictureIsNotProse is the text extractor's side of #1197. A \pict holding a
// \bin blob whose bytes contain braces and backslashes was read byte by byte inside the skipped group,
// so a '}' among them closed the group and the rest of the picture became prose: measured on main
// 58aebb1a, the SSN-shaped bytes inside the blob were reported as an SSN on line 2 of the document.
func TestABinBlobInASkippedPictureIsNotProse(t *testing.T) {
	blob := string(pngWithText()) + "}}}{\\par Leaked 452-11-9384 }"
	got := extract(t, rtf(fmt.Sprintf("Before the picture.\\par {\\pict\\pngblip\\bin%d %s}\\par After the picture.\\par", len(blob), blob)))
	if strings.Contains(got, "Leaked") || strings.Contains(got, "452-11-9384") || strings.Contains(got, "Jordan") {
		t.Errorf("bytes of the picture reached the prose: %q", got)
	}
	if !strings.Contains(got, "Before the picture.") || !strings.Contains(got, "After the picture.") {
		t.Errorf("the prose around the picture was lost: %q", got)
	}
	// The same blob in a skipped destination that is not a picture.
	got = extract(t, rtf(fmt.Sprintf("Before.\\par {\\*\\datafield \\bin%d %s} After.\\par", len(blob), blob)))
	if strings.Contains(got, "Leaked") || !strings.Contains(got, "After.") {
		t.Errorf("a \\bin blob in a skipped destination: %q", got)
	}
}

// TestABinLengthPastTheFileIsDisclosedNotAPanic: \bin9223372036854775807 overflowed i+n, the index went
// negative and the reader panicked; the router recovered and the whole file read "contents do not
// match the .rtf format", the SSN before the blob unreported (measured on main 58aebb1a).
func TestABinLengthPastTheFileIsDisclosedNotAPanic(t *testing.T) {
	for _, n := range []string{"9223372036854775807", "99999999999999999999", "100"} {
		doc := rtf("Employee SSN 452-11-9384 on file.\\par {\\bin" + n + " x} After.\\par")
		tc, err := ExtractFromBytes("t.rtf", []byte(doc))
		if err != nil {
			t.Fatalf("\\bin%s: %v", n, err)
		}
		if !strings.Contains(tc.Text, "452-11-9384") {
			t.Errorf("\\bin%s: the prose before the blob was lost: %q", n, tc.Text)
		}
		if n != "99999999999999999999" && !strings.Contains(tc.ExtractionWarning, "declared more bytes than the file contains") {
			t.Errorf("\\bin%s: warning %q", n, tc.ExtractionWarning)
		}
		if got := ExtractPictures([]byte(doc)); len(got.Found) != 0 {
			t.Errorf("\\bin%s: %d pictures", n, len(got.Found))
		}
	}
}

func FuzzRTFPictures(f *testing.F) {
	jpeg, png := exifJPEG(), pngWithText()
	f.Add([]byte(rtf("{\\pict\\jpegblip " + hex.EncodeToString(jpeg) + "}")))
	f.Add([]byte(rtf(fmt.Sprintf("{\\pict\\pngblip\\bin%d %s}", len(png), png))))
	f.Add([]byte(rtf(fmt.Sprintf("{\\pict\\pngblip {\\bin%d %s}}", len(png), png))))
	f.Add([]byte(rtf("{\\*\\shppict{\\pict{\\*\\picprop{\\sp{\\sn a}{\\sv b}}}\\jpegblip{\\*\\blipuid 00ff}" + hex.EncodeToString(jpeg) + "}}")))
	f.Add([]byte(rtf("{\\pict\\wmetafile8 0100}{\\pict\\emfblip ffd8ff}")))
	f.Add([]byte("{\\rtf1 {\\bin9223372036854775807 x}{\\pict\\jpegblip ffd8"))
	f.Fuzz(func(t *testing.T, b []byte) {
		got := extractPictures(b, pictureLimits{count: 4, bytes: 1 << 16, beyond: 1 << 10})
		if len(got.Found) > 4 || got.Total < len(got.Found) || got.BeyondWithMetadata > got.Total-len(got.Found) {
			t.Fatalf("found %d, total %d, beyond %d", len(got.Found), got.Total, got.BeyondWithMetadata)
		}
		names := map[string]bool{}
		for _, p := range got.Found {
			if len(p.Data) > 1<<16+1 || !(embedded.IsJPEG(p.Data) || embedded.IsPNG(p.Data)) || names[p.Name] {
				t.Fatalf("picture %q of %d bytes", p.Name, len(p.Data))
			}
			names[p.Name] = true
		}
		// The text reader over the same bytes: no panic, and nothing of a \bin blob as prose is
		// checked by the tests above.
		_, _ = ExtractFromBytes("f.rtf", b)
	})
}

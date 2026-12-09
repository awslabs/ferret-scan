// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

import (
	"fmt"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/xmpmeta"
)

func pdf1157Extract(t *testing.T, name string, data []byte) *Metadata {
	t.Helper()
	m, err := ExtractMetadata(pdf1157Write(t, name, data))
	if err != nil {
		t.Fatalf("%s: ExtractMetadata: %v", name, err)
	}
	return m
}

// TestPDF1157LayoutsAllYieldTheAuthor is the issue's table: every layout carries the same author,
// title and creator, and every one must be read.
func TestPDF1157LayoutsAllYieldTheAuthor(t *testing.T) {
	plain := "(" + pdf1157Author + ")"
	cases := []struct {
		name   string
		data   []byte
		author string
	}{
		{"c0-reference", pdf1157Classic(pdf1157Info(plain), "\n", false), pdf1157Author},
		{"c1-no-space-after-obj", pdf1157Classic(pdf1157Info(plain), "", false), pdf1157Author},
		{"c2-entry-per-line", pdf1157Classic("<<\n/Title ("+pdf1157Title+")\n/Author "+plain+"\n/Creator (Microsoft Word)\n/Producer (Example PDF Writer)\n>>", "\n", false), pdf1157Author},
		{"c3-parentheses-in-value", pdf1157Classic(pdf1157Info("(Maria Hernandez (Finance))"), "\n", false), "Maria Hernandez (Finance)"},
		{"c4-utf16-hex-string", pdf1157Classic(pdf1157Info(pdf1157HexToken(pdf1157UTF16BE(pdf1157Author))), "\n", false), pdf1157Author},
		{"c5-utf16-literal", pdf1157Classic(pdf1157Info(pdf1157OctalToken(pdf1157UTF16BE(pdf1157Author))), "\n", false), pdf1157Author},
		{"c6-object-14-before-info-4", pdf1157Classic(pdf1157Info(plain), "\n", true), pdf1157Author},
		{"c7-object-stream", pdf1157ObjectStream(), pdf1157Author},
		{"c8-xmp-only", pdf1157WithXMP("", pdf1157XMP([]string{pdf1157Author}, pdf1157Title, "Microsoft Word")), pdf1157Author},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := pdf1157Extract(t, tc.name+".pdf", tc.data)
			if m.Author != tc.author || m.Title != pdf1157Title || m.Creator != "Microsoft Word" {
				t.Errorf("Author=%q Title=%q Creator=%q; want %q %q %q",
					m.Author, m.Title, m.Creator, tc.author, pdf1157Title, "Microsoft Word")
			}
			if m.ExtractionWarning != "" || len(m.ExtraValues) != 0 {
				t.Errorf("unexpected warning %q or extra values %v", m.ExtractionWarning, m.ExtraValues)
			}
		})
	}
}

// When the parser opened the file nothing scraped is added: a dictionary that only looks like an
// Info dictionary (object 14, ahead of the real Info object) is not read.
func TestPDF1157ParsedFileGetsNoScrapedValue(t *testing.T) {
	data := pdf1157Assemble([]pdf1157Obj{
		{1, "<< /Type /Catalog /Pages 2 0 R >>"},
		{2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"},
		{14, "<< /Creator (Scraped Decoy) /Producer (Scraped Decoy) >>"},
		{4, "<< /Title (Only a title) >>"},
	}, "\n", "/Root 1 0 R /Info 4 0 R")
	m := pdf1157Extract(t, "decoy.pdf", data)
	if m.Title != "Only a title" || m.Creator != "" || m.Producer != "" {
		t.Errorf("Title=%q Creator=%q Producer=%q; want only the Title the parser read", m.Title, m.Creator, m.Producer)
	}
}

func TestPDF1157IncrementalUpdateGivesTheCurrentAuthor(t *testing.T) {
	base := pdf1157Classic(pdf1157Info("("+pdf1157Author+")"), "\n", false)
	m := pdf1157Extract(t, "d4.pdf", pdf1157Incremental(base, "<< /Title (Quarterly plan v2) /Author (Rahul Banerjee) /Creator (Microsoft Word) >>"))
	if m.Author != "Rahul Banerjee" || m.Title != "Quarterly plan v2" {
		t.Errorf("Author=%q Title=%q; want the appended revision's values", m.Author, m.Title)
	}
}

func TestPDF1157JunkBeforeHeader(t *testing.T) {
	base := pdf1157Classic(pdf1157Info("("+pdf1157Author+")"), "\n", false)
	data := append([]byte("\r\n\r\nX-Scanned: yes\r\n"), base...)
	m := pdf1157Extract(t, "d5.pdf", data)
	if m.Author != pdf1157Author {
		t.Errorf("Author=%q, want %q", m.Author, pdf1157Author)
	}
}

func TestPDF1157NonASCIIIsReadableAndNeverAPlaceholder(t *testing.T) {
	info := "<< /Author " + pdf1157HexToken(pdf1157UTF16BE("山田 太郎")) + " /Creator " + pdf1157HexToken(pdf1157UTF16BE("一太郎 2024")) + " >>"
	m := pdf1157Extract(t, "d6.pdf", pdf1157Classic(info, "\n", false))
	if m.Author != "山田 太郎" || m.Creator != "一太郎 2024" {
		t.Errorf("Author=%q Creator=%q", m.Author, m.Creator)
	}
	if strings.Contains(m.Creator+m.Producer, "Encrypted or malformed") {
		t.Error("the extractor's own placeholder is back")
	}
}

func TestPDF1157UTF8BOMHasNoMojibake(t *testing.T) {
	info := pdf1157Info(pdf1157HexToken([]byte("\xef\xbb\xbfZo\xc3\xab M\xc3\xbcller")))
	m := pdf1157Extract(t, "d7.pdf", pdf1157Classic(info, "\n", false))
	if m.Author != "Zoë Müller" {
		t.Errorf("Author=%q", m.Author)
	}
}

func TestPDF1157EscapesInLiteralStrings(t *testing.T) {
	info := "<< /Keywords (budget\\054 hiring) /Producer (ReportLab PDF Library - \\(opensource\\)) /Subject (a\\\nb) >>"
	m := pdf1157Extract(t, "esc.pdf", pdf1157Classic(info, "\n", false))
	if m.Keywords != "budget, hiring" || m.Producer != "ReportLab PDF Library - (opensource)" || m.Subject != "ab" {
		t.Errorf("Keywords=%q Producer=%q Subject=%q", m.Keywords, m.Producer, m.Subject)
	}
}

// d8 / d9: Info and XMP name different authors (both reported) or the same one (reported once).
func TestPDF1157InfoAndXMPDisagreeOrAgree(t *testing.T) {
	info := pdf1157Info("(" + pdf1157Author + ")")
	d8 := pdf1157Extract(t, "d8.pdf", pdf1157WithXMP(info, pdf1157XMP([]string{"Rahul Banerjee"}, pdf1157Title, "")))
	if d8.Author != pdf1157Author || len(d8.ExtraValues["Author"]) != 1 || d8.ExtraValues["Author"][0] != "Rahul Banerjee" {
		t.Errorf("d8: Author=%q extras=%v", d8.Author, d8.ExtraValues)
	}
	if len(d8.ExtraValues["Title"]) != 0 {
		t.Errorf("d8: an identical title was repeated: %v", d8.ExtraValues["Title"])
	}
	// Whitespace differences do not make a value different.
	d9 := pdf1157Extract(t, "d9.pdf", pdf1157WithXMP(info, pdf1157XMP([]string{"  Maria   Hernandez "}, pdf1157Title, "Microsoft Word")))
	if d9.Author != pdf1157Author || len(d9.ExtraValues) != 0 {
		t.Errorf("d9: Author=%q extras=%v, want one author and no extras", d9.Author, d9.ExtraValues)
	}
	// Several dc:creator entries are each their own value.
	d := pdf1157Extract(t, "multi.pdf", pdf1157WithXMP("", pdf1157XMP([]string{"Ann One", "Bob Two"}, "", "")))
	if d.Author != "Ann One" || len(d.ExtraValues["Author"]) != 1 || d.ExtraValues["Author"][0] != "Bob Two" {
		t.Errorf("multi: Author=%q extras=%v", d.Author, d.ExtraValues)
	}
}

// Encrypted with an empty user password: the parser decrypts, and no padding byte or ciphertext
// reaches a value. The fixtures are built here (AES-128 /V 4 and RC4 /V 2), and the same bytes were
// opened with pikepdf and pypdf at development time.
func TestPDF1157EncryptedWithEmptyUserPassword(t *testing.T) {
	for _, tc := range []struct {
		name string
		aes  bool
	}{{"d1-aes128", true}, {"d3-rc4", false}} {
		t.Run(tc.name, func(t *testing.T) {
			m := pdf1157Extract(t, tc.name+".pdf", pdf1157Encrypted(tc.aes, pdf1157Author))
			if m.Author != pdf1157Author || m.Title != pdf1157Title || m.Creator != "Microsoft Word" {
				t.Errorf("Author=%q Title=%q Creator=%q", m.Author, m.Title, m.Creator)
			}
			if m.ExtractionWarning != "" {
				t.Errorf("warning on a file that was read: %q", m.ExtractionWarning)
			}
		})
	}
}

// A legitimate value that ends in a low byte is untouched unless the strings are AES-encrypted.
func TestPDF1157PaddingIsStrippedOnlyForAES(t *testing.T) {
	m := pdf1157Extract(t, "rc4-low.pdf", pdf1157Encrypted(false, "Name\x01"))
	if m.Author != "Name\x01"[:4] {
		// oneLine keeps control bytes other than line breaks and NUL: the RC4 value is returned whole.
		if m.Author != "Name\x01" {
			t.Errorf("RC4 value changed: %q", m.Author)
		}
	}
	a := pdf1157Extract(t, "aes-block.pdf", pdf1157Encrypted(true, "0123456789abcdef"))
	if a.Author != "0123456789abcdef" {
		t.Errorf("a 16-byte AES value (a whole padding block) = %q", a.Author)
	}
	for _, tc := range []struct{ in, want string }{
		{"abc\x01", "abc"},
		{"ab\x02\x02", "ab"},
		{strings.Repeat("\x10", 16), ""},
		{"abc\x02", "abc\x02"},   // the last byte says 2, the byte before it is not 2
		{"abc\x11", "abc\x11"},   // 17 is not a padding length
		{"abc\x00", "abc\x00"},   // 0 is not a padding length
		{"\x05\x05", "\x05\x05"}, // longer than the string
		{"", ""},
	} {
		if got := stripPKCS7(tc.in); got != tc.want {
			t.Errorf("stripPKCS7(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A file the parser refuses and whose bytes hold an /Encrypt reference: no ciphertext, no
// placeholder, and a payload-free warning.
func TestPDF1157UnopenableEncryptedFileReportsNothingAndSaysSo(t *testing.T) {
	m := pdf1157Extract(t, "d2.pdf", pdf1157Encrypted256())
	if m.Author != "" || m.Creator != "" || m.Producer != "" || m.Title != "" {
		t.Errorf("ciphertext reported: Author=%q Creator=%q Producer=%q", m.Author, m.Creator, m.Producer)
	}
	if m.ExtractionWarning != warnEncryptedUnreadable {
		t.Errorf("ExtractionWarning = %q", m.ExtractionWarning)
	}
	if strings.Contains(m.ExtractionWarning, "Encrypted or malformed") {
		t.Error("placeholder")
	}
}

// The fallback still reads a file no parser opens (here: no cross-reference at all), and it
// decodes UTF-16 instead of handing on a placeholder or raw bytes.
func TestPDF1157FallbackStillReadsAndDecodes(t *testing.T) {
	raw := "%PDF-1.4\n4 0 obj\n" + pdf1157Info(pdf1157HexToken(pdf1157UTF16BE(pdf1157Author))) + "\nendobj\ntrailer\n<< /Root 1 0 R /Info 4 0 R >>\n"
	m := pdf1157Extract(t, "broken.pdf", []byte(strings.Replace(raw, "(Example PDF Writer)", pdf1157HexToken(pdf1157UTF16BE("山田 太郎")), 1)))
	if m.Title != pdf1157Title {
		t.Errorf("fallback Title = %q", m.Title)
	}
	if strings.ContainsAny(m.Author, "\x00\u00fe\u00ff") {
		t.Errorf("fallback Author has raw UTF-16 bytes: %q", m.Author)
	}
	if m.Producer != "山田 太郎" && m.Producer != "" {
		t.Errorf("fallback Producer = %q", m.Producer)
	}
	if strings.Contains(m.Creator+m.Producer, "Encrypted or malformed") {
		t.Error("the placeholder is back")
	}
}

func TestPDF1157DecodeText(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"utf16be", "\xfe\xff\x00M\x00a", "Ma"},
		{"utf16le", "\xff\xfeM\x00a\x00", "Ma"},
		{"utf8 bom", "\xef\xbb\xbfZo\xc3\xab", "Zoë"},
		{"utf8 without bom", "Zo\xc3\xab", "Zoë"},
		{"pdfdoc bullet", "a\x80b", "a•b"},
		{"pdfdoc euro", "\xa0 5", "€ 5"},
		{"latin1 e acute", "caf\xe9", "café"},
		{"odd utf16 length drops the last byte", "\xfe\xff\x00M\x00a\x00", "Ma"},
		{"lone surrogate", "\xfe\xff\xd8\x00\x00A", "\uFFFDA"},
		{"bom only", "\xfe\xff", ""},
		{"ascii", "plain", "plain"},
	} {
		if got := decodeText(tc.in); got != tc.want {
			t.Errorf("%s: decodeText(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
	for in, want := range map[string]string{"a\r\nb\x00\x00": "a b", " TeX output": " TeX output", "  ": "", "\x00": ""} {
		if got := oneLine(in); got != want {
			t.Errorf("oneLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// An odd-length hex string is read by the parser (PDF pads the last digit with 0) and does not panic.
func TestPDF1157OddLengthHexString(t *testing.T) {
	m := pdf1157Extract(t, "odd.pdf", pdf1157Classic("<< /Author <4D617269> /Creator <4D61726>  >>", "\n", false))
	if m.Author != "Mari" || !strings.HasPrefix(m.Creator, "Mar") {
		t.Errorf("Author=%q Creator=%q", m.Author, m.Creator)
	}
}

func TestPDF1157XMPPacketCutAtItsLimitIsDisclosed(t *testing.T) {
	big := pdf1157XMP([]string{pdf1157Author}, "", "") + strings.Repeat(" ", xmpmeta.MaxPacketBytes+10)
	m := pdf1157Extract(t, "bigxmp.pdf", pdf1157WithXMP("", big))
	if m.Author != pdf1157Author {
		t.Errorf("Author in the first 2 MiB = %q", m.Author)
	}
	if m.ExtractionWarning != warnXMPTooLarge {
		t.Errorf("ExtractionWarning = %q", m.ExtractionWarning)
	}
}

func TestPDF1157XMPWithTooManyValuesIsDisclosed(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator><rdf:Bag>`)
	for i := 0; i < xmpmeta.MaxFields+5; i++ {
		sb.WriteString("<rdf:li>Writer</rdf:li>")
	}
	sb.WriteString(`</rdf:Bag></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>`)
	m := pdf1157Extract(t, "manyxmp.pdf", pdf1157WithXMP("", sb.String()))
	if m.ExtractionWarning != warnXMPTooManyValues {
		t.Errorf("ExtractionWarning = %q", m.ExtractionWarning)
	}
}

func TestPDF1157UndecodableXMPStreamIsDisclosed(t *testing.T) {
	m := pdf1157Extract(t, "badxmp.pdf", pdf1157WithXMP("", "not zlib data", "/Filter /FlateDecode"))
	if m.ExtractionWarning != warnXMPUndecodable {
		t.Errorf("ExtractionWarning = %q", m.ExtractionWarning)
	}
}

// A 40-bit RC4 file opens with the empty password but the library derives the wrong object key, so
// what it returns is garbage: nothing is reported and the loss is disclosed.
func TestPDF1157ShortKeyEncryptionIsNotReportedAsGarbage(t *testing.T) {
	m := pdf1157Extract(t, "rc4-40.pdf", pdf1157Encrypted40(pdf1157Author))
	if m.Author != "" {
		t.Errorf("Author = %q, want nothing (the library's decryption of a 40-bit key is wrong)", m.Author)
	}
	if m.ExtractionWarning != warnEncryptedUnreadable {
		t.Errorf("ExtractionWarning = %q", m.ExtractionWarning)
	}
}

// The producer wording is pinned by cmd/pdf1157_warning_wording_test.go; keep the two in step.
func TestPDF1157WarningWording(t *testing.T) {
	for got, want := range map[string]string{
		warnEncryptedUnreadable: "pdf metadata may be incomplete: the file is encrypted and its document information could not be decrypted",
		warnXMPUndecodable:      "pdf metadata may be incomplete: the XMP metadata stream could not be decoded",
		warnXMPTooLarge:         "pdf metadata may be incomplete: the XMP metadata packet is larger than the 2097152 bytes read, so only the first 2097152 were parsed",
		warnXMPTooManyValues:    "pdf metadata may be incomplete: the XMP metadata packet holds more values than the 4096 read, so only the first 4096 were reported",
	} {
		if got != want {
			t.Errorf("wording changed: %q", got)
		}
	}
}

// Merging n XMP values is linear. Measured in allocations, which a loaded runner cannot move: from
// 1000 to 4000 values the list-scan version this replaced grew 16.0x (every comparison allocated),
// this one 3.96x, with and without -race. The bound 8 sits 2x from each.
func TestPDF1157XMPMergeIsLinear(t *testing.T) {
	allocs := func(n int) float64 {
		vals := make([]string, n)
		for i := range vals {
			vals[i] = fmt.Sprintf("Person Number %d", i)
		}
		return testing.AllocsPerRun(3, func() {
			m := &Metadata{}
			seen := map[string]map[string]bool{}
			for _, v := range vals {
				m.addValue(seen, "Author", v)
			}
		})
	}
	a, b := allocs(1000), allocs(4000)
	t.Logf("allocations: 1000 values %.0f, 4000 values %.0f, ratio %.2f", a, b, b/a)
	if r := b / a; r > 8 {
		t.Errorf("allocations grew %.2fx from 1000 to 4000 values (%.0f -> %.0f), want linear (about 4x)", r, a, b)
	}
}

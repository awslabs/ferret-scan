// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

import (
	"bytes"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"

	"github.com/awslabs/ferret-scan/v2/internal/xmpmeta"
)

// infoStatus says how the document information was obtained, which decides whether the
// byte-scanning fallback may run (#1157).
type infoStatus int

const (
	// infoParsed: a PDF parser opened the file and its trailer's Info dictionary and catalog
	// metadata stream are the values. No regular expression over raw bytes decides anything.
	infoParsed infoStatus = iota
	// infoFallback: the parser could not open the file; the regular-expression path ran.
	infoFallback
	// infoEncryptedUnreadable: the file is encrypted and the parser could not decrypt it with the
	// empty user password. Every string in its Info dictionary is ciphertext, so none is reported.
	infoEncryptedUnreadable
)

// pdfHeaderSearchWindow is how far into the file a gateway may have prepended bytes before %PDF-.
const pdfHeaderSearchWindow = 1024

var encryptRefPattern = regexp.MustCompile(`/Encrypt\s*(?:\d+\s+\d+\s+R|<<)`)

// Payload-free disclosure wording. Pinned by cmd/pdf1157_warning_wording_test.go.
const (
	warnEncryptedUnreadable = "pdf metadata may be incomplete: the file is encrypted and its document information could not be decrypted"
	warnXMPUndecodable      = "pdf metadata may be incomplete: the XMP metadata stream could not be decoded"
	warnXMPTooLarge         = "pdf metadata may be incomplete: the XMP metadata packet is larger than the 2097152 bytes read, so only the first 2097152 were parsed"
	warnXMPTooManyValues    = "pdf metadata may be incomplete: the XMP metadata packet holds more values than the 4096 read, so only the first 4096 were reported"
)

// readDocumentInfo fills the document information of m: the trailer's Info dictionary and the
// catalog's XMP packet, read through a PDF parser so the layout of the bytes does not matter. When
// the parser cannot open the file the old byte-scanning path runs instead (except for an encrypted
// file, whose scraped strings would be ciphertext).
func readDocumentInfo(data []byte, m *Metadata) infoStatus {
	start := pdfStart(data)
	if start >= 0 {
		enc := readEncryption(data)
		if info, r, ok := parseInfo(data[start:], enc); ok {
			if enc.shortKey {
				m.ExtractionWarning = joinWarning(m.ExtractionWarning, warnEncryptedUnreadable)
				return infoEncryptedUnreadable
			}
			info.apply(m)
			readXMP(r, m)
			return infoParsed
		}
	}
	if encryptRefPattern.Match(data) {
		m.ExtractionWarning = joinWarning(m.ExtractionWarning, warnEncryptedUnreadable)
		return infoEncryptedUnreadable
	}
	extractInfoDictionaryByRegexp(data, m)
	return infoFallback
}

// pdfStart returns the offset of the %PDF- header when it is at 0 or within the first 1 KB (bytes a
// gateway prepended), or -1.
func pdfStart(data []byte) int {
	n := len(data)
	if n > pdfHeaderSearchWindow {
		n = pdfHeaderSearchWindow
	}
	return bytes.Index(data[:n], []byte("%PDF-"))
}

func joinWarning(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// docInfo is what the Info dictionary yielded, held apart from Metadata until the whole read has
// succeeded, so a library panic half way never leaves a partial result behind.
type docInfo struct {
	text  map[string]string // Title Author Subject Keywords Creator Producer
	props map[string]string // CreationDate ModificationDate Trapped GTS_*
	dates map[string]string // raw CreationDate / ModDate strings
}

var infoTextKeys = []string{"Title", "Author", "Subject", "Keywords", "Creator", "Producer"}

func (d *docInfo) apply(m *Metadata) {
	m.Title, m.Author, m.Subject = d.text["Title"], d.text["Author"], d.text["Subject"]
	m.Keywords, m.Creator, m.Producer = d.text["Keywords"], d.text["Creator"], d.text["Producer"]
	if s := d.dates["CreationDate"]; s != "" {
		if t, err := parsePDFDate(s); err == nil {
			m.CreatedDate = t
		}
		m.Properties["CreationDate"] = s
	}
	if s := d.dates["ModDate"]; s != "" {
		if t, err := parsePDFDate(s); err == nil {
			m.ModDate = t
		}
		m.Properties["ModificationDate"] = s
	}
	for k, v := range d.props {
		m.Properties[k] = v
	}
}

// parseInfo opens data (which starts at %PDF-) with the empty user password and reads the trailer's
// Info dictionary. ok is false when the parser refuses or panics on the file.
func parseInfo(data []byte, enc encryption) (info *docInfo, r *pdf.Reader, ok bool) {
	defer func() {
		if rec := recover(); rec != nil {
			info, r, ok = nil, nil, false
		}
	}()
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, nil, false
	}
	trailer := r.Trailer()
	info = &docInfo{text: map[string]string{}, props: map[string]string{}, dates: map[string]string{}}
	dict := trailer.Key("Info")
	if dict.Kind() != pdf.Dict {
		return info, r, true
	}
	aes := enc.aes
	for _, k := range infoTextKeys {
		if s, present := stringValue(dict.Key(k), aes); present {
			info.text[k] = oneLine(decodeText(s))
		}
	}
	for _, k := range []string{"CreationDate", "ModDate"} {
		if s, present := stringValue(dict.Key(k), aes); present {
			info.dates[k] = oneLine(decodeText(s))
		}
	}
	for _, k := range []string{"Trapped", "GTS_PDFXVersion", "GTS_PDFXConformance"} {
		if s, present := stringValue(dict.Key(k), aes); present {
			info.props[k] = oneLine(decodeText(s))
		}
	}
	return info, r, true
}

// stringValue reads a string or name value as bytes. For an AES-encrypted file it removes the
// PKCS#7 padding the library leaves on a decrypted string.
func stringValue(v pdf.Value, aes bool) (string, bool) {
	switch v.Kind() {
	case pdf.Name:
		n := v.Name()
		return n, n != ""
	case pdf.String:
		raw := v.RawString()
		if aes {
			raw = stripPKCS7(raw)
		}
		return raw, raw != ""
	}
	return "", false
}

var (
	encryptRefCapture = regexp.MustCompile(`/Encrypt\s*(?:(\d+)\s+(\d+)\s+R|<<)`)
	encryptV          = regexp.MustCompile(`/V\s+(\d+)\b`)
	encryptLength     = regexp.MustCompile(`/Length\s+(\d+)\b`)
	encryptAESV2      = regexp.MustCompile(`/CFM\s*/AESV2\b`)
)

// encryption is what the /Encrypt dictionary says about how strings were encrypted.
type encryption struct {
	// aes: /V 4 with a crypt filter whose /CFM is /AESV2 (the only AES form the parser opens). The
	// parser leaves the PKCS#7 padding on a string it decrypts.
	aes bool
	// shortKey: a 40..120-bit RC4 key (/V 1, or /V 2 or 3 with /Length below 128, or absent).
	// The parser derives every object key as 16 bytes, where the standard handler uses the first
	// n+5 for a short key, so what it returns for such a file is garbage (measured on a public
	// pdf.js test file, bug900822: pypdf reads "ME", the parser returned 3 unreadable bytes).
	shortKey bool
}

// readEncryption reads /V, /Length and /CFM from the /Encrypt dictionary's bytes, bounded to 4 KB.
// The library's own view of the dictionary cannot be used: it decrypts the dictionary's strings as if
// they were document strings and panics on an empty /OE (measured on a file pikepdf wrote). Nothing
// here chooses an Info value.
func readEncryption(data []byte) encryption {
	m := encryptRefCapture.FindSubmatchIndex(data)
	if m == nil {
		return encryption{}
	}
	var window []byte
	if m[2] < 0 { // direct dictionary
		window = data[m[1]:]
	} else {
		num, gen := string(data[m[2]:m[3]]), string(data[m[4]:m[5]])
		objs := regexp.MustCompile(`(?:^|[\s])`+num+`\s+`+gen+`\s+obj\b`).FindAllIndex(data, -1)
		if len(objs) == 0 {
			return encryption{}
		}
		window = data[objs[len(objs)-1][1]:]
	}
	if len(window) > 4096 {
		window = window[:4096]
	}
	if i := bytes.Index(window, []byte("endobj")); i >= 0 {
		window = window[:i]
	}
	v := 0
	if vm := encryptV.FindSubmatch(window); vm != nil {
		v, _ = strconv.Atoi(string(vm[1]))
	}
	bits := 40
	if lm := encryptLength.FindSubmatch(window); lm != nil {
		bits, _ = strconv.Atoi(string(lm[1]))
	}
	return encryption{
		aes:      v == 4 && encryptAESV2.Match(window),
		shortKey: v == 1 || ((v == 2 || v == 3) && bits < 128),
	}
}

// stripPKCS7 removes AES padding: the last byte n is 1..16 and the last n bytes all equal n.
// Anything else is returned unchanged.
func stripPKCS7(s string) string {
	if s == "" {
		return s
	}
	n := int(s[len(s)-1])
	if n < 1 || n > 16 || n > len(s) {
		return s
	}
	for i := len(s) - n; i < len(s); i++ {
		if int(s[i]) != n {
			return s
		}
	}
	return s[:len(s)-n]
}

// decodeText decodes a PDF text string: UTF-16BE (FE FF), UTF-16LE (FF FE) or UTF-8 (EF BB BF) by
// its byte order mark; without one, bytes that are valid multi-byte UTF-8 are UTF-8 (writers that
// skip the BOM exist) and anything else is PDFDocEncoding.
func decodeText(raw string) string {
	b := []byte(raw)
	switch {
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		return utf16Text(b[2:], true)
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return utf16Text(b[2:], false)
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return strings.ToValidUTF8(string(b[3:]), "\uFFFD")
	}
	if utf8.Valid(b) && !isASCII(b) {
		return raw
	}
	return pdfDocDecode(raw)
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

// utf16Text decodes UTF-16 code units. An odd trailing byte is dropped; a lone surrogate becomes
// U+FFFD.
func utf16Text(b []byte, bigEndian bool) string {
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if bigEndian {
			units = append(units, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			units = append(units, uint16(b[i+1])<<8|uint16(b[i]))
		}
	}
	return string(utf16.Decode(units))
}

// pdfDocHigh holds PDFDocEncoding 0x80..0xA0 (ISO 32000-1 Annex D); 0x9F is undefined.
var pdfDocHigh = []rune("\u2022\u2020\u2021\u2026\u2014\u2013\u0192\u2044\u2039\u203A\u2212\u2030\u201E\u201C\u201D\u2018" +
	"\u2019\u201A\u2122\uFB01\uFB02\u0141\u0152\u0160\u0178\u017D\u0131\u0142\u0153\u0161\u017E\uFFFD\u20AC")

// pdfDocLow holds PDFDocEncoding 0x18..0x1F.
var pdfDocLow = []rune("\u02D8\u02C7\u02C6\u02D9\u02DD\u02DB\u02DA\u02DC")

// pdfDocDecode decodes PDFDocEncoding: ASCII and Latin-1 except the two ranges above.
func pdfDocDecode(s string) string {
	r := make([]rune, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 0x18 && c <= 0x1F:
			r[i] = pdfDocLow[c-0x18]
		case c >= 0x80 && c <= 0xA0:
			r[i] = pdfDocHigh[c-0x80]
		default:
			r[i] = rune(c)
		}
	}
	return string(r)
}

// oneLine trims trailing NULs and folds line breaks to spaces, because a metadata line ends at the
// first newline. Other spaces are kept as the file has them: a value main read correctly keeps the
// same metadata line, so a suppression rule written for it still matches. A value of only
// whitespace is empty.
func oneLine(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(s)
	s = strings.TrimRight(s, "\x00")
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return s
}

// collapse is the comparison form of a value for the "already held" test.
func collapse(s string) string { return strings.Join(strings.Fields(s), " ") }

// xmpLabels maps an XMP property (namespace URI, local name) to the Metadata label it fills. The
// namespace matters: a PDF/A extension schema describes itself with pdfaProperty:description, which
// is boilerplate and not the document's subject (measured on a public pdf.js test file).
var xmpLabels = map[[2]string]string{
	{xmpNSDC, "creator"}: "Author", {xmpNSDC, "title"}: "Title", {xmpNSDC, "description"}: "Subject",
	{xmpNSPDF, "Keywords"}: "Keywords", {xmpNSXMP, "CreatorTool"}: "Creator", {xmpNSPDF, "Producer"}: "Producer",
}

const (
	xmpNSDC  = "http://purl.org/dc/elements/1.1/"
	xmpNSPDF = "http://ns.adobe.com/pdf/1.3/"
	xmpNSXMP = "http://ns.adobe.com/xap/1.0/"
)

// xmpPrefixNS resolves the conventional prefix of a packet that does not declare it.
var xmpPrefixNS = map[string]string{"dc": xmpNSDC, "pdf": xmpNSPDF, "xmp": xmpNSXMP}

// readXMP adds the values of the catalog's /Metadata stream. A value the Info dictionary already
// holds for the field is not repeated; a different one is added as one more line with the same
// label (m.ExtraValues).
func readXMP(r *pdf.Reader, m *Metadata) {
	packet, ok := xmpPacket(r)
	if !ok {
		m.ExtractionWarning = joinWarning(m.ExtractionWarning, warnXMPUndecodable)
		return
	}
	if len(packet) == 0 {
		return
	}
	fields, truncated := xmpmeta.Fields(packet)
	if truncated {
		w := warnXMPTooManyValues
		if len(packet) > xmpmeta.MaxPacketBytes {
			w = warnXMPTooLarge
		}
		m.ExtractionWarning = joinWarning(m.ExtractionWarning, w)
	}
	seen := map[string]map[string]bool{}
	for _, f := range fields {
		space := f.Space
		if ns, ok := xmpPrefixNS[space]; ok {
			space = ns
		}
		label, ok := xmpLabels[[2]string{space, f.Name}]
		if !ok {
			continue
		}
		m.addValue(seen, label, oneLine(f.Value))
	}
}

// xmpPacket returns the bytes of the catalog's /Metadata stream, at most MaxPacketBytes+1 of them so
// the caller can tell "cut" from "fits". ok is false when the stream exists but cannot be decoded.
func xmpPacket(r *pdf.Reader) (packet []byte, ok bool) {
	defer func() {
		if rec := recover(); rec != nil {
			packet, ok = nil, false
		}
	}()
	md := r.Trailer().Key("Root").Key("Metadata")
	if md.Kind() != pdf.Stream {
		return nil, true
	}
	rc := md.Reader()
	defer rc.Close()
	packet, err := io.ReadAll(io.LimitReader(rc, xmpmeta.MaxPacketBytes+1))
	if err != nil && len(packet) == 0 {
		return nil, false
	}
	return packet, true
}

// addValue sets the field when empty and otherwise records a different value as an extra line.
// seen holds the comparison form of every value already held, per label, so a packet of n values
// costs O(n) and not O(n^2) (a 4,000-entry dc:creator took 1.1 s with a list scan).
func (m *Metadata) addValue(seen map[string]map[string]bool, label, v string) {
	if v == "" {
		return
	}
	cur := m.fieldPtr(label)
	if cur == nil {
		return
	}
	if seen[label] == nil {
		seen[label] = map[string]bool{}
		if *cur != "" {
			seen[label][collapse(*cur)] = true
		}
	}
	key := collapse(v)
	if seen[label][key] {
		return
	}
	seen[label][key] = true
	if *cur == "" {
		*cur = v
		return
	}
	if m.ExtraValues == nil {
		m.ExtraValues = map[string][]string{}
	}
	m.ExtraValues[label] = append(m.ExtraValues[label], v)
}

func (m *Metadata) fieldPtr(label string) *string {
	switch label {
	case "Title":
		return &m.Title
	case "Author":
		return &m.Author
	case "Subject":
		return &m.Subject
	case "Keywords":
		return &m.Keywords
	case "Creator":
		return &m.Creator
	case "Producer":
		return &m.Producer
	}
	return nil
}

// decodeScraped decodes a string the byte-scanning fallback captured: a UTF-16 or UTF-8 byte order
// mark is honoured, and a value that is mostly control characters after that is dropped. The
// extractor used to substitute a placeholder of its own for such a value, which no file contains and
// no finding can point at (#1157).
func decodeScraped(raw string) string {
	s := oneLine(decodeText(raw))
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || (unicode.IsControl(r) && r != '\t') {
			n++
		}
	}
	if s != "" && float64(n)/float64(utf8.RuneCountInString(s)) > 0.2 {
		return ""
	}
	return s
}

// extractFallbackFields is the byte-scanning path for a file no parser opened: a Creator or Producer
// the Info scan missed is searched for in the whole file, every scraped value is decoded, and XMP is
// scanned last for the two fields it can still fill.
func extractFallbackFields(data []byte, m *Metadata) {
	if m.Creator == "" {
		m.Creator = extractDirectField(data, "Creator")
		if m.Creator == "" {
			m.Creator = extractDirectField(data, "CreatorTool")
		}
	}
	if m.Producer == "" {
		m.Producer = extractDirectField(data, "Producer")
		if m.Producer == "" {
			m.Producer = extractDirectField(data, "PDF Producer")
		}
	}
	for _, label := range infoTextKeys {
		if p := m.fieldPtr(label); p != nil {
			*p = decodeScraped(*p)
		}
	}
	if m.Creator == "" || m.Producer == "" {
		extractXMPMetadata(data, m)
	}
}

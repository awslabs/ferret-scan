// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

// Builders for the #1157 fixtures. Every input is built here, byte by byte; no binary file is
// committed. The layouts c0..c8 and d1..d9 are the ones in the issue. At development time each
// builder's output was opened with pypdf and pikepdf and returned the same values (see the PR).

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	pdf1157Author = "Maria Hernandez"
	pdf1157Title  = "Quarterly plan"
)

// pdf1157Obj is one top-level object: its number and the bytes between "N 0 obj" and "endobj".
type pdf1157Obj struct {
	num  int
	body string
}

// pdf1157Info builds the Info dictionary body around an Author token (already in PDF syntax).
func pdf1157Info(authorToken string) string {
	return "<< /Title (" + pdf1157Title + ") /Author " + authorToken +
		" /Creator (Microsoft Word) /Producer (Example PDF Writer) >>"
}

// pdf1157Assemble writes the objects with a classic cross-reference table. sep is what follows
// "N 0 obj" ("" gives `4 0 obj<<`). trailer is the trailer dictionary's entries after /Size.
func pdf1157Assemble(objs []pdf1157Obj, sep, trailer string) []byte {
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	offsets := map[int]int{}
	maxNum := 0
	for _, o := range objs {
		offsets[o.num] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj%s%s\nendobj\n", o.num, sep, o.body)
		if o.num > maxNum {
			maxNum = o.num
		}
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", maxNum+1)
	for n := 1; n <= maxNum; n++ {
		if off, ok := offsets[n]; ok {
			fmt.Fprintf(&out, "%010d 00000 n \n", off)
		} else {
			out.WriteString("0000000000 65535 f \n")
		}
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d %s >>\nstartxref\n%d\n%%%%EOF\n", maxNum+1, trailer, xref)
	return out.Bytes()
}

const pdf1157Content = "BT /F1 12 Tf 72 720 Td (Nothing sensitive in the body.) Tj ET"

func pdf1157Stream(dict, data string) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(data), data)
}

// pdf1157Classic is the issue's c0 layout with the given Info body. decoy puts an ordinary
// object numbered 14 (the font) before Info object 4 (c6).
func pdf1157Classic(info, sep string, decoy bool) []byte {
	font := 6
	if decoy {
		font = 14
	}
	objs := []pdf1157Obj{
		{1, "<< /Type /Catalog /Pages 2 0 R >>"},
		{2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{3, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 %d 0 R >> >> >>", font)},
	}
	if decoy {
		objs = append(objs, pdf1157Obj{14, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"})
	}
	objs = append(objs, pdf1157Obj{4, info}, pdf1157Obj{5, pdf1157Stream("", pdf1157Content)})
	if !decoy {
		objs = append(objs, pdf1157Obj{6, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"})
	}
	return pdf1157Assemble(objs, sep, "/Root 1 0 R /Info 4 0 R")
}

func pdf1157UTF16BE(s string) []byte {
	b := []byte{0xFE, 0xFF}
	for _, r := range s {
		if r > 0xFFFF {
			panic("fixture text is in the BMP")
		}
		b = append(b, byte(r>>8), byte(r))
	}
	return b
}

func pdf1157HexToken(b []byte) string { return "<" + strings.ToUpper(hex.EncodeToString(b)) + ">" }

func pdf1157OctalToken(b []byte) string {
	var sb strings.Builder
	sb.WriteByte('(')
	for _, c := range b {
		fmt.Fprintf(&sb, "\\%03o", c)
	}
	sb.WriteByte(')')
	return sb.String()
}

// pdf1157XMP returns an XMP packet in the standard array form (text inside rdf:li).
func pdf1157XMP(creators []string, title, tool string) string {
	var sb strings.Builder
	sb.WriteString(`<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">`)
	if len(creators) > 0 {
		sb.WriteString("<dc:creator><rdf:Seq>")
		for _, c := range creators {
			sb.WriteString("<rdf:li>" + c + "</rdf:li>")
		}
		sb.WriteString("</rdf:Seq></dc:creator>")
	}
	if title != "" {
		sb.WriteString(`<dc:title><rdf:Alt><rdf:li xml:lang="x-default">` + title + `</rdf:li></rdf:Alt></dc:title>`)
	}
	if tool != "" {
		sb.WriteString("<xmp:CreatorTool>" + tool + "</xmp:CreatorTool>")
	}
	sb.WriteString(`</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`)
	return sb.String()
}

// pdf1157WithXMP is a classic file whose catalog names object 7 as its /Metadata stream. info is
// the Info body, or "" for a file with no Info dictionary at all (c8).
func pdf1157WithXMP(info, xmp string, streamDict ...string) []byte {
	objs := []pdf1157Obj{
		{1, "<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R >>"},
		{2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 6 0 R >> >> >>"},
	}
	trailer := "/Root 1 0 R"
	if info != "" {
		objs = append(objs, pdf1157Obj{4, info})
		trailer += " /Info 4 0 R"
	}
	objs = append(objs,
		pdf1157Obj{5, pdf1157Stream("", pdf1157Content)},
		pdf1157Obj{6, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"},
		pdf1157Obj{7, pdf1157Stream("/Type /Metadata /Subtype /XML "+strings.Join(streamDict, " "), xmp)})
	return pdf1157Assemble(objs, "\n", trailer)
}

func pdf1157Deflate(b []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// pdf1157ObjectStream is c7: the catalog, page tree, page and Info dictionary live in a compressed
// object stream (object 6) and the cross-reference is a stream (object 7), the PDF 1.5 layout.
func pdf1157ObjectStream() []byte {
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>",
		pdf1157Info("(" + pdf1157Author + ")"),
	}
	var header, body strings.Builder
	for i, b := range bodies {
		fmt.Fprintf(&header, "%d %d ", i+1, body.Len())
		body.WriteString(b + "\n")
	}
	objStm := pdf1157Deflate([]byte(header.String() + body.String()))

	var out bytes.Buffer
	out.WriteString("%PDF-1.5\n")
	off5 := out.Len()
	fmt.Fprintf(&out, "5 0 obj\n%s\nendobj\n", pdf1157Stream("", pdf1157Content))
	off6 := out.Len()
	fmt.Fprintf(&out, "6 0 obj\n<< /Type /ObjStm /N 4 /First %d /Filter /FlateDecode /Length %d >>\nstream\n", header.Len(), len(objStm))
	out.Write(objStm)
	out.WriteString("\nendstream\nendobj\n")
	off7 := out.Len()

	// W [1 4 2]: type, field 2 (offset or containing stream), field 3 (generation or index).
	var x bytes.Buffer
	entry := func(t byte, f2 uint32, f3 uint16) {
		x.WriteByte(t)
		_ = binary.Write(&x, binary.BigEndian, f2)
		_ = binary.Write(&x, binary.BigEndian, f3)
	}
	entry(0, 0, 0xFFFF)
	for i := 0; i < 4; i++ {
		entry(2, 6, uint16(i))
	}
	entry(1, uint32(off5), 0)
	entry(1, uint32(off6), 0)
	entry(1, uint32(off7), 0)
	xs := pdf1157Deflate(x.Bytes())
	fmt.Fprintf(&out, "7 0 obj\n<< /Type /XRef /Size 8 /W [1 4 2] /Root 1 0 R /Info 4 0 R /Filter /FlateDecode /Length %d >>\nstream\n", len(xs))
	out.Write(xs)
	fmt.Fprintf(&out, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", off7)
	return out.Bytes()
}

// pdf1157Incremental appends a revision to base whose Info dictionary (object 7) names a new author.
func pdf1157Incremental(base []byte, newInfo string) []byte {
	i := bytes.LastIndex(base, []byte("startxref\n")) + len("startxref\n")
	prev := string(base[i : i+bytes.IndexByte(base[i:], '\n')])
	var out bytes.Buffer
	out.Write(base)
	off := out.Len()
	fmt.Fprintf(&out, "7 0 obj\n%s\nendobj\n", newInfo)
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n7 1\n%010d 00000 n \ntrailer\n<< /Size 8 /Root 1 0 R /Info 7 0 R /Prev %s >>\nstartxref\n%d\n%%%%EOF\n", off, prev, xref)
	return out.Bytes()
}

// pdf1157Encrypted builds an Info dictionary whose strings are encrypted with the empty user
// password: aesV4 true is /V 4 /CFM /AESV2 (what pikepdf writes for R=4), false is RC4 128-bit
// /V 2 /R 3. The Author token is a hex string of the encrypted bytes.
func pdf1157Encrypted(aesV4 bool, author string) []byte {
	pad := []byte{0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
		0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A}
	owner := bytes.Repeat([]byte{0x5A}, 32)
	id := []byte("0123456789abcdef")
	perm := int32(-1028)

	h := md5.New()
	h.Write(pad)
	h.Write(owner)
	_ = binary.Write(h, binary.LittleEndian, perm)
	h.Write(id)
	key := h.Sum(nil)
	for i := 0; i < 50; i++ {
		s := md5.Sum(key[:16])
		key = s[:]
	}
	key = key[:16]

	h = md5.New()
	h.Write(pad)
	h.Write(id)
	u := h.Sum(nil)
	c, _ := rc4.NewCipher(key)
	c.XORKeyStream(u, u)
	for i := 1; i <= 19; i++ {
		k := make([]byte, len(key))
		for j := range k {
			k[j] = key[j] ^ byte(i)
		}
		c, _ = rc4.NewCipher(k)
		c.XORKeyStream(u, u)
	}
	userEntry := append(append([]byte{}, u...), bytes.Repeat([]byte{0}, 16)...)

	encrypt := func(objNum int, plain []byte) []byte {
		hh := md5.New()
		hh.Write(key)
		hh.Write([]byte{byte(objNum), byte(objNum >> 8), byte(objNum >> 16), 0, 0})
		if aesV4 {
			hh.Write([]byte("sAlT"))
		}
		ok := hh.Sum(nil)
		if !aesV4 {
			cc, _ := rc4.NewCipher(ok)
			out := make([]byte, len(plain))
			cc.XORKeyStream(out, plain)
			return out
		}
		n := 16 - len(plain)%16
		padded := append(append([]byte{}, plain...), bytes.Repeat([]byte{byte(n)}, n)...)
		iv := bytes.Repeat([]byte{0x11}, 16)
		blk, _ := aes.NewCipher(ok)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, padded)
		return append(iv, out...)
	}

	info := "<< /Title " + pdf1157HexToken(encrypt(4, []byte(pdf1157Title))) +
		" /Author " + pdf1157HexToken(encrypt(4, []byte(author))) +
		" /Creator " + pdf1157HexToken(encrypt(4, []byte("Microsoft Word"))) + " >>"
	enc := "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -1028 /O " + pdf1157HexToken(owner) + " /U " + pdf1157HexToken(userEntry) + " >>"
	if aesV4 {
		enc = "<< /Filter /Standard /V 4 /R 4 /Length 128 /P -1028 /O " + pdf1157HexToken(owner) + " /U " + pdf1157HexToken(userEntry) +
			" /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> >> /StmF /StdCF /StrF /StdCF >>"
	}
	objs := []pdf1157Obj{
		{1, "<< /Type /Catalog /Pages 2 0 R >>"},
		{2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"},
		{4, info},
		{8, enc},
	}
	return pdf1157Assemble(objs, "\n", "/Root 1 0 R /Info 4 0 R /Encrypt 8 0 R /ID ["+pdf1157HexToken(id)+" "+pdf1157HexToken(id)+"]")
}

// pdf1157Encrypted256 is the shape of an AES-256 (V 5, R 6) file the parser refuses: the Info
// strings are 48 bytes of ciphertext-like hex. The keys are synthetic; only the structure matters.
func pdf1157Encrypted256() []byte {
	junk := func(n int, b byte) string { return pdf1157HexToken(bytes.Repeat([]byte{b}, n)) }
	enc := "<< /Filter /Standard /V 5 /R 6 /Length 256 /P -1028 /O " + junk(48, 0x21) + " /U " + junk(48, 0x22) +
		" /OE " + junk(32, 0x23) + " /UE " + junk(32, 0x24) + " /Perms " + junk(16, 0x25) +
		" /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> /StmF /StdCF /StrF /StdCF >>"
	objs := []pdf1157Obj{
		{1, "<< /Type /Catalog /Pages 2 0 R >>"},
		{2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"},
		{4, "<< /Author " + junk(48, 0x9C) + " /Creator " + junk(48, 0x9D) + " >>"},
		{8, enc},
	}
	return pdf1157Assemble(objs, "\n", "/Root 1 0 R /Info 4 0 R /Encrypt 8 0 R /ID ["+junk(16, 0x31)+" "+junk(16, 0x31)+"]")
}

// pdf1157Write stores data under dir and returns the path. When PDF1157_DUMP_DIR is set the file is
// also copied there, which is how the fixtures were checked against pypdf and pikepdf.
func pdf1157Write(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if d := os.Getenv("PDF1157_DUMP_DIR"); d != "" {
		_ = os.WriteFile(filepath.Join(d, name), data, 0o600)
	}
	return p
}

// pdf1157BreakEOF removes the %%EOF marker, which makes the PDF parser refuse the file and sends
// extraction down the byte-scanning fallback.
func pdf1157BreakEOF(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte("%%EOF"), []byte("%%EO_"), 1)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// pdf1157Encrypted40 is a 40-bit RC4 file (/V 1 /R 2) with an empty user password, as old writers
// produce. Its strings are correctly encrypted with the first 10 bytes of the object key; the PDF
// library decrypts with 16 and returns garbage, so extraction must report nothing and say so.
func pdf1157Encrypted40(author string) []byte {
	pad := []byte{0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
		0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A}
	owner := bytes.Repeat([]byte{0x5A}, 32)
	id := []byte("0123456789abcdef")
	h := md5.New()
	h.Write(pad)
	h.Write(owner)
	_ = binary.Write(h, binary.LittleEndian, int32(-64))
	h.Write(id)
	key := h.Sum(nil)[:5]
	u := append([]byte{}, pad...)
	c, _ := rc4.NewCipher(key)
	c.XORKeyStream(u, u)

	hh := md5.New()
	hh.Write(key)
	hh.Write([]byte{4, 0, 0, 0, 0})
	objKey := hh.Sum(nil)[:10]
	cc, _ := rc4.NewCipher(objKey)
	ct := make([]byte, len(author))
	cc.XORKeyStream(ct, []byte(author))

	objs := []pdf1157Obj{
		{1, "<< /Type /Catalog /Pages 2 0 R >>"},
		{2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"},
		{4, "<< /Author " + pdf1157HexToken(ct) + " >>"},
		{8, "<< /Filter /Standard /V 1 /R 2 /P -64 /O " + pdf1157HexToken(owner) + " /U " + pdf1157HexToken(u) + " >>"},
	}
	return pdf1157Assemble(objs, "\n", "/Root 1 0 R /Info 4 0 R /Encrypt 8 0 R /ID ["+pdf1157HexToken(id)+" "+pdf1157HexToken(id)+"]")
}

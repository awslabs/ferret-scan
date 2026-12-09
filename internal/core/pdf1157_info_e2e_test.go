// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package core_test

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/core"
)

// #1157 end to end: one author, one page, nine layouts of the same document information. Before the
// fix only the reference layout reported the author; every other one scanned "clean" at exit 0.

const pdf1157Name = "Maria Hernandez"

func pdf1157Objs(objs map[int]string, order []int, sep, trailer string) []byte {
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	off := map[int]int{}
	for _, n := range order {
		off[n] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj%s%s\nendobj\n", n, sep, objs[n])
	}
	x := out.Len()
	size := 0
	for n := range objs {
		if n+1 > size {
			size = n + 1
		}
	}
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", size)
	for n := 1; n < size; n++ {
		if o, ok := off[n]; ok {
			fmt.Fprintf(&out, "%010d 00000 n \n", o)
		} else {
			out.WriteString("0000000000 65535 f \n")
		}
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d %s >>\nstartxref\n%d\n%%%%EOF\n", size, trailer, x)
	return out.Bytes()
}

func pdf1157Layout(info, sep string, decoy bool) []byte {
	font, order := 6, []int{1, 2, 3, 4, 5, 6}
	if decoy {
		font, order = 14, []int{1, 2, 3, 14, 4, 5}
	}
	objs := map[int]string{
		1:    "<< /Type /Catalog /Pages 2 0 R >>",
		2:    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		3:    fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 %d 0 R >> >> >>", font),
		4:    info,
		5:    "<< /Length 12 >>\nstream\nBT ET BT ET \nendstream",
		font: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	return pdf1157Objs(objs, order, sep, "/Root 1 0 R /Info 4 0 R")
}

func pdf1157InfoOf(author string) string {
	return "<< /Title (Quarterly plan) /Author " + author + " /Creator (Microsoft Word) >>"
}

func pdf1157Hex(s string) string {
	var sb strings.Builder
	sb.WriteString("<FEFF")
	for _, r := range s {
		fmt.Fprintf(&sb, "%04X", r)
	}
	return sb.String() + ">"
}

func pdf1157Octal(s string) string {
	var sb strings.Builder
	sb.WriteString(`(\376\377`)
	for _, r := range s {
		fmt.Fprintf(&sb, `\%03o\%03o`, r>>8, r&0xff)
	}
	return sb.String() + ")"
}

func pdf1157Z(b []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// pdf1157ObjStm puts the catalog, page tree, page and Info dictionary in an object stream and
// ends the file with a cross-reference stream (the PDF 1.5 layout).
func pdf1157ObjStm() []byte {
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>", pdf1157InfoOf("(" + pdf1157Name + ")"),
	}
	var head, body strings.Builder
	for i, b := range bodies {
		fmt.Fprintf(&head, "%d %d ", i+1, body.Len())
		body.WriteString(b + "\n")
	}
	z := pdf1157Z([]byte(head.String() + body.String()))
	var out bytes.Buffer
	out.WriteString("%PDF-1.5\n")
	off6 := out.Len()
	fmt.Fprintf(&out, "6 0 obj\n<< /Type /ObjStm /N 4 /First %d /Filter /FlateDecode /Length %d >>\nstream\n", head.Len(), len(z))
	out.Write(z)
	out.WriteString("\nendstream\nendobj\n")
	off7 := out.Len()
	var x bytes.Buffer
	ent := func(t byte, a uint32, b uint16) {
		x.WriteByte(t)
		_ = binary.Write(&x, binary.BigEndian, a)
		_ = binary.Write(&x, binary.BigEndian, b)
	}
	ent(0, 0, 0xFFFF)
	for i := 0; i < 4; i++ {
		ent(2, 6, uint16(i))
	}
	ent(0, 0, 0xFFFF)
	ent(1, uint32(off6), 0)
	ent(1, uint32(off7), 0)
	xs := pdf1157Z(x.Bytes())
	fmt.Fprintf(&out, "7 0 obj\n<< /Type /XRef /Size 8 /W [1 4 2] /Root 1 0 R /Info 4 0 R /Filter /FlateDecode /Length %d >>\nstream\n", len(xs))
	out.Write(xs)
	fmt.Fprintf(&out, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", off7)
	return out.Bytes()
}

func pdf1157XMPOnly() []byte {
	xmp := `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:dc="http://purl.org/dc/elements/1.1/">` +
		`<rdf:Description rdf:about=""><dc:creator><rdf:Seq><rdf:li>` + pdf1157Name + `</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>`
	objs := map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>",
		2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
		4: fmt.Sprintf("<< /Type /Metadata /Subtype /XML /Length %d >>\nstream\n%s\nendstream", len(xmp), xmp),
	}
	return pdf1157Objs(objs, []int{1, 2, 3, 4}, "\n", "/Root 1 0 R")
}

func TestPDF1157EveryLayoutReportsTheAuthor(t *testing.T) {
	plain := "(" + pdf1157Name + ")"
	cases := map[string][]byte{
		"c0-reference":   pdf1157Layout(pdf1157InfoOf(plain), "\n", false),
		"c1-no-space":    pdf1157Layout(pdf1157InfoOf(plain), "", false),
		"c2-per-line":    pdf1157Layout("<<\n/Title (Quarterly plan)\n/Author "+plain+"\n/Creator (Microsoft Word)\n>>", "\n", false),
		"c3-parentheses": pdf1157Layout(pdf1157InfoOf("(Maria Hernandez (Finance))"), "\n", false),
		"c4-utf16-hex":   pdf1157Layout(pdf1157InfoOf(pdf1157Hex(pdf1157Name)), "\n", false),
		"c5-utf16-lit":   pdf1157Layout(pdf1157InfoOf(pdf1157Octal(pdf1157Name)), "\n", false),
		"c6-decoy-14":    pdf1157Layout(pdf1157InfoOf(plain), "\n", true),
		"c7-obj-stream":  pdf1157ObjStm(),
		"c8-xmp-only":    pdf1157XMPOnly(),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name+".pdf")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := core.ScanFile(core.ScanConfig{
				FilePath:            filepath.ToSlash(path),
				Checks:              []string{"METADATA", "PERSON_NAME"},
				EnablePreprocessors: true,
				LogWriter:           io.Discard,
			})
			if err != nil {
				t.Fatalf("ScanFile: %v", err)
			}
			person, author := false, false
			for _, m := range res.Matches {
				if strings.Contains(m.Text, "\x00") || strings.Contains(m.Text, `\376`) || strings.Contains(m.Text, "Encrypted or malformed") {
					t.Errorf("unreadable or tool-written text reported: %q", m.Text)
				}
				if strings.HasPrefix(m.Text, pdf1157Name) {
					person = person || m.Type == "PERSON_NAME"
					author = author || m.Type == "AUTHOR_INFO"
				}
			}
			if !person || !author {
				t.Errorf("PERSON_NAME=%v AUTHOR_INFO=%v for the author (%d matches)", person, author, len(res.Matches))
			}
		})
	}
}

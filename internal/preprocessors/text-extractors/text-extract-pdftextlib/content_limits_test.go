// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ledongthuc/pdf"
)

// The page reader's limits, each at its value: a page there is read. The tests of content_read_test.go
// take each one past its value.

// paddedCMap is toUnicodeCMap with a comment that makes it size bytes long.
func paddedCMap(size int) string {
	pad := size - len(toUnicodeCMap) - 2
	return toUnicodeCMap + "%" + strings.Repeat("x", pad) + "\n"
}

// TestCMapsAtTheirLimitsAreRead: a font's ToUnicode CMap of maxCMapBytes, and as many such CMaps on
// one page as make maxPageCMapBytes, are read.
func TestCMapsAtTheirLimitsAreRead(t *testing.T) {
	cm := paddedCMap(maxCMapBytes)
	if len(cm) != maxCMapBytes {
		t.Fatalf("the CMap is %d bytes; want %d", len(cm), maxCMapBytes)
	}
	var fonts, ops strings.Builder
	n := maxPageCMapBytes / maxCMapBytes
	for i := 0; i < n; i++ {
		fmt.Fprintf(&fonts, " /G%d 6 0 R", i)
		fmt.Fprintf(&ops, "/G%d 11 Tf %s Tj ", i, hex2("a"))
	}
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font <<" + fonts.String() + " >> >> /Contents 4 0 R >>",
		streamBody("BT "+ops.String()+"ET", true),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		type0Font(7),
		streamBody(cm, true),
	}
	got, err := walkWithin(t, firstPage(t, pdfObjects(bodies...)), 60*time.Second)
	if want := "\n" + strings.Repeat("a", n); err != nil || got != want {
		t.Errorf("%d fonts of a %d-byte CMap: %q, error %v; want %q", n, maxCMapBytes, got, err, want)
	}
}

// TestDifferencesAtTheirLimitsAreRead: a /Differences array of maxDifferences entries, and as many
// such arrays on one page as make maxPageDifferences entries, are read.
func TestDifferencesAtTheirLimitsAreRead(t *testing.T) {
	var fonts, ops strings.Builder
	n := maxPageDifferences / maxDifferences
	for i := 0; i < n; i++ {
		fmt.Fprintf(&fonts, " /G%d 6 0 R", i)
		fmt.Fprintf(&ops, "/G%d 11 Tf (A) Tj ", i)
	}
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font <<" + fonts.String() + " >> >> /Contents 4 0 R >>",
		streamBody("BT "+ops.String()+"ET", true),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /Differences [65 /B" +
			strings.Repeat(" /b", maxDifferences-2) + "] >> >>",
	}
	got, err := walkWithin(t, firstPage(t, pdfObjects(bodies...)), 60*time.Second)
	if want := "\n" + strings.Repeat("B", n); err != nil || got != want {
		t.Errorf("%d fonts of a %d-entry /Differences: %q, error %v; want %q", n, maxDifferences, got, err, want)
	}
}

// TestDictionariesBegunAtTheLimitAreRead: content that opens maxDictsBegun dictionaries is read.
func TestDictionariesBegunAtTheLimitAreRead(t *testing.T) {
	ops := "BT /F1 11 Tf (before) Tj " + strings.Repeat("<< >> begin ", maxDictsBegun) + "(after) Tj ET"
	got, err := walkWithin(t, firstPage(t, buildSinglePagePDF(ops)), 20*time.Second)
	if err != nil || got != "\nbeforeafter" {
		t.Errorf("%d dictionaries begun: %q, error %v", maxDictsBegun, got, err)
	}
}

// TestPredictorRowsAtTheLimitAreRead: a content stream with a PNG predictor whose rows are
// maxPredictorColumns bytes is read.
func TestPredictorRowsAtTheLimitAreRead(t *testing.T) {
	row := []byte("BT /F1 11 Tf (in a predicted stream) Tj ET")
	row = append(row, bytes.Repeat([]byte(" "), maxPredictorColumns-len(row))...)
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte{2}) // the PNG Up filter, over a first row of zeros: the row as it is
	w.Write(row)
	w.Close()
	data := pdfObjects(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		fmt.Sprintf("<< /Length %d /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns %d >> >>\nstream\n%s\nendstream",
			z.Len(), maxPredictorColumns, z.String()),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	)
	got, err := walkWithin(t, firstPage(t, data), 20*time.Second)
	if err != nil || got != "\nin a predicted stream" {
		t.Errorf("rows of %d bytes: %q, error %v", maxPredictorColumns, got, err)
	}
}

// pageChain is a PDF whose one page sits under depth /Pages nodes, one inside the other, with the
// page's font at the top.
func pageChain(depth int) []byte {
	bodies := []string{"<< /Type /Catalog /Pages 2 0 R >>"}
	for i := 0; i < depth; i++ {
		parent, res := "", ""
		if i > 0 {
			parent = fmt.Sprintf(" /Parent %d 0 R", 1+i)
		} else {
			res = fmt.Sprintf(" /Resources << /Font << /F1 %d 0 R >> >>", 4+depth)
		}
		bodies = append(bodies, fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R] /Count 1%s%s >>", 3+i, parent, res))
	}
	bodies = append(bodies,
		fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents %d 0 R >>", 1+depth, 3+depth),
		streamBody("BT /F1 11 Tf (deep) Tj ET", false),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	return pdfObjects(bodies...)
}

// TestPageTreeAtItsLimitsIsRead: a page under maxPageTreeDepth levels of the page tree, with its
// resources as many /Parent levels above it, is found and read; one level more is not.
func TestPageTreeAtItsLimitsIsRead(t *testing.T) {
	for _, c := range []struct {
		depth int
		read  bool
	}{{maxPageTreeDepth, true}, {maxPageTreeDepth + 1, false}} {
		data := pageChain(c.depth)
		r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		p, err := pageAt(r, 1)
		if !c.read {
			if err == nil {
				t.Errorf("a page under %d levels was found", c.depth)
			}
			continue
		}
		if err != nil {
			t.Fatalf("a page under %d levels: %v", c.depth, err)
		}
		if got, err := walkWithin(t, p, 20*time.Second); err != nil || got != "\ndeep" {
			t.Errorf("a page under %d levels: %q, error %v", c.depth, got, err)
		}
	}
}

// TestPageTreeEntriesAtTheLimitAreRead: a page found after maxPageTreeNodes entries of the tree is
// read.
func TestPageTreeEntriesAtTheLimitAreRead(t *testing.T) {
	data := pdfObjects(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids ["+strings.Repeat("3 0 R ", maxPageTreeNodes-1)+"4 0 R] /Count 1 >>",
		"<< /Type /Pages /Kids [] /Count 0 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 6 0 R >> >> /Contents 5 0 R >>",
		streamBody("BT /F1 11 Tf (found) Tj ET", false),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	)
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	p, err := pageAt(r, 1)
	if err != nil {
		t.Fatalf("pageAt: %v", err)
	}
	if got, err := walkWithin(t, p, 20*time.Second); err != nil || got != "\nfound" {
		t.Errorf("%q, error %v", got, err)
	}
}

// TestDeepCMapIsNotRead: a ToUnicode CMap whose values nest deeper than maxNesting is not handed to
// the library, which reads every level of it on its stack; at maxNesting it is.
func TestDeepCMapIsNotRead(t *testing.T) {
	cm := func(depth int) string {
		return toUnicodeCMap + strings.Repeat("[", depth) + strings.Repeat("]", depth) + " pop\n"
	}
	page := func(depth int) pdf.Page {
		return firstPage(t, pagesPDF(type0Font(6), false, []string{"BT /F2 11 Tf " + hex2("a") + " Tj ET"}, streamBody(cm(depth), false)))
	}
	if got, err := walkWithin(t, page(maxNesting), 20*time.Second); err != nil || got != "\na" {
		t.Errorf("a CMap nested %d deep: %q, error %v", maxNesting, got, err)
	}
	got, err := walkWithin(t, page(maxNesting+1), 20*time.Second)
	wantNotRead(t, got, err, "nested more than")
}

// TestTokensAtTheLimitAreRead: a string, a name and a keyword of maxTokenBytes bytes are read, and
// one byte more is a page that could not be read.
func TestTokensAtTheLimitAreRead(t *testing.T) {
	for _, c := range []struct {
		name  string
		token func(n int) string
	}{
		{"a string", func(n int) string { return "(" + strings.Repeat("s", n) + ") zz" }},
		{"a hex string", func(n int) string { return "<" + strings.Repeat("41", n) + "> zz" }},
		{"a name", func(n int) string { return "/" + strings.Repeat("n", n) + " zz" }},
		{"a keyword", func(n int) string { return strings.Repeat("k", n) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			page := func(n int) pdf.Page {
				return firstPage(t, pagesPDF("", true, []string{"BT /F1 11 Tf (a) Tj " + c.token(n) + " (b) Tj ET"}))
			}
			got, err := walkWithin(t, page(maxTokenBytes), 20*time.Second)
			if err != nil || got != "\nab" {
				t.Errorf("a token of %d bytes: %q, error %v; want %q", maxTokenBytes, got, err, "\nab")
			}
			got, err = walkWithin(t, page(maxTokenBytes+1), 20*time.Second)
			wantNotRead(t, got, err, "a token of more than")
		})
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib_test

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	metaextractpdflib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-pdflib"
)

// #1197's first test: in.pdf reports what in.docx reports. Both files come from mkembedded.py (#1195):
// the same picture, a JPEG whose Exif block holds an Artist and a GPS position, as word/media/image1.jpg
// of a .docx and as the image XObject /Im1 of a .pdf.

func inDOCX(t *testing.T, photo []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, part := range []struct{ name, body string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/><Default Extension="jpg" ContentType="image/jpeg"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r>` +
			`<w:t>Quarterly facilities report. No issues were found.</w:t></w:r></w:p></w:body></w:document>`},
		{"word/media/image1.jpg", string(photo)},
	} {
		w, err := z.Create(part.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(part.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// findings scans one file as the CLI does, every check and the preprocessors on, and returns
// "TYPE confidence file", the picture's part name replaced by <picture>.
func findings(t *testing.T, name string, data []byte, part string) []string {
	t.Helper()
	res, err := core.ScanFile(core.ScanConfig{
		FilePath:            writePDF(t, name, data),
		EnablePreprocessors: true,
		LogWriter:           io.Discard,
	})
	if err != nil {
		t.Fatalf("ScanFile(%s): %v", name, err)
	}
	var out []string
	for _, m := range res.Matches {
		file := strings.ReplaceAll(m.Filename, name+" -> "+part, "<file> -> <picture>")
		if file == m.Filename {
			file = "<file>"
		}
		out = append(out, fmt.Sprintf("%s %.0f %s", m.Type, m.Confidence, file))
	}
	sort.Strings(out)
	return out
}

func TestInPDFReportsWhatInDOCXReports(t *testing.T) {
	photo := metaextractpdflib.PhotoForTest()
	docx := findings(t, "in.docx", inDOCX(t, photo), "image1.jpg")
	pdf := findings(t, "in.pdf", metaextractpdflib.InPDFForTest(), "page1-Im1.jpg")
	want := []string{
		"AUTHOR_INFO 80 <file> -> <picture>",
		"GPS 100 <file> -> <picture>",
		"PERSON_NAME 92 <file>",
	}
	if strings.Join(docx, "|") != strings.Join(want, "|") {
		t.Fatalf("in.docx reports %q, want %q: the reference this test compares against moved", docx, want)
	}
	if strings.Join(pdf, "|") != strings.Join(docx, "|") {
		t.Errorf("in.pdf reports\n  %q\nin.docx reports\n  %q", pdf, docx)
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

const covODTContent = xmlDecl +
	`<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" ` +
	`xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text>` +
	`<text:p>Contact jane.doe@example.com for the plan.</text:p></office:text></office:body></office:document-content>`

const covODTMeta = xmlDecl +
	`<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" ` +
	`xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0"><office:meta>` +
	`<meta:document-statistic meta:page-count="3"/>` +
	`<meta:page-count>3</meta:page-count><meta:word-count>9</meta:word-count>` +
	`<meta:character-count>60</meta:character-count></office:meta></office:document-meta>`

func TestCovOdfMetaReadsPageCount(t *testing.T) {
	// The word and character counts in meta.xml are replaced by counts of the extracted text; the page
	// count is the one value that has no other source.
	path := writeZip(t, t.TempDir(), "plan.odt", []part{
		{"content.xml", covODTContent},
		{"meta.xml", covODTMeta},
	})
	got, err := ExtractText(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Text, "jane.doe@example.com") || got.Format != "OpenDocument Text" {
		t.Errorf("content = %+v", got)
	}
	if got.PageCount != 3 {
		t.Errorf("PageCount = %d, want 3 from meta.xml", got.PageCount)
	}
	if got.CharCount != len(got.Text) {
		t.Errorf("CharCount = %d, want the extracted length %d", got.CharCount, len(got.Text))
	}
}

func TestCovExtractOdfMetaDirect(t *testing.T) {
	tests := []struct {
		name                         string
		xml                          string
		wantPages, wantWords, wantCh int
	}{
		{"all three", `<m><meta:page-count>4</meta:page-count><meta:word-count>5</meta:word-count><meta:character-count>6</meta:character-count></m>`, 4, 5, 6},
		{"only pages", `<m><meta:page-count>2</meta:page-count></m>`, 2, 0, 0},
		{"zero counts do not overwrite", `<m><meta:word-count>0</meta:word-count><meta:character-count>0</meta:character-count></m>`, 0, 0, 0},
		{"no counts", `<m/>`, 0, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeZip(t, t.TempDir(), "m.zip", []part{{"meta.xml", tt.xml}})
			zr, err := zip.OpenReader(path)
			if err != nil {
				t.Fatal(err)
			}
			defer zr.Close()
			c := &TextContent{}
			extractOdfMeta(zr.File[0], c)
			if c.PageCount != tt.wantPages || c.WordCount != tt.wantWords || c.CharCount != tt.wantCh {
				t.Errorf("pages=%d words=%d chars=%d, want %d %d %d", c.PageCount, c.WordCount, c.CharCount, tt.wantPages, tt.wantWords, tt.wantCh)
			}
		})
	}
}

func TestCovExtractTextFromFiles(t *testing.T) {
	zipFiles := func(parts []part) []*zip.File {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, p := range parts {
			w, _ := zw.Create(p.name)
			w.Write([]byte(p.body))
		}
		zw.Close()
		zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		return zr.File
	}

	docx := zipFiles([]part{{"word/document.xml", xmlDecl +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
		`<w:p><w:r><w:t>Employee SSN ` + testSSN + `</w:t></w:r></w:p></w:body></w:document>`}})
	got, err := ExtractTextFromFiles(docx, "/some/dir/Report.DOCX")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Text, testSSN) || got.Filename != "Report.DOCX" || got.Format != "Word Document" {
		t.Errorf("content = %+v", got)
	}

	// An archive with no recognisable body is an error AND carries a disclosure, so it is never
	// mistaken for an empty document.
	empty, err := ExtractTextFromFiles(zipFiles([]part{{"unrelated.bin", "x"}}), "a.docx")
	if err == nil || strings.TrimSpace(empty.Text) != "" || !strings.Contains(empty.ExtractionWarning, "no document body part") {
		t.Errorf("empty = %+v err=%v", empty, err)
	}

	if _, err := ExtractTextFromFiles(docx, "notes.txt"); err == nil ||
		!strings.Contains(err.Error(), "unsupported file format: .txt") {
		t.Errorf("err = %v", err)
	}
}

func TestExtractCorePropsDirect(t *testing.T) {
	tests := []struct {
		name                         string
		xml                          string
		wantPages, wantWords, wantCh int
	}{
		{"all three", `<Properties><Pages>7</Pages><Words>120</Words><Characters>640</Characters></Properties>`, 7, 120, 640},
		{"only pages", `<Properties><Pages>2</Pages></Properties>`, 2, 0, 0},
		{"zero words and characters do not overwrite", `<Properties><Words>0</Words><Characters>0</Characters></Properties>`, 0, 0, 0},
		{"no counts", `<Properties/>`, 0, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeZip(t, t.TempDir(), "c.zip", []part{{"docProps/core.xml", tt.xml}})
			zr, err := zip.OpenReader(path)
			if err != nil {
				t.Fatal(err)
			}
			defer zr.Close()
			c := &TextContent{}
			extractCoreProps(zr.File[0], c)
			if c.PageCount != tt.wantPages || c.WordCount != tt.wantWords || c.CharCount != tt.wantCh {
				t.Errorf("pages=%d words=%d chars=%d, want %d %d %d", c.PageCount, c.WordCount, c.CharCount, tt.wantPages, tt.wantWords, tt.wantCh)
			}
		})
	}
}

// TestMatchingFiltersByPrefixAndXMLSuffix pins matching(): case-insensitive prefix, ".xml" only,
// archive order. The comments prefix also picks up commentsExtended.xml, which the callers rely on.
func TestMatchingFiltersByPrefixAndXMLSuffix(t *testing.T) {
	path := writeZip(t, t.TempDir(), "m.zip", []part{
		{"word/header2.xml", "b"},
		{"word/_rels/header1.xml.rels", "x"},
		{"word/Header1.XML", "a"},
		{"word/header3.bin", "c"},
		{"word/comments.xml", "d"},
		{"word/commentsExtended.xml", "e"},
		{"other/header9.xml", "f"},
	})
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	pkg := newOOXMLPackage(zr.File)
	names := func(fs []*zip.File) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Name)
		}
		return out
	}
	if got, want := strings.Join(names(pkg.matching("word/header")), ","), "word/header2.xml,word/Header1.XML"; got != want {
		t.Errorf("matching(word/header) = %s, want %s", got, want)
	}
	if got, want := strings.Join(names(pkg.matching("WORD/Comments")), ","), "word/comments.xml,word/commentsExtended.xml"; got != want {
		t.Errorf("matching(WORD/Comments) = %s, want %s", got, want)
	}
	if got := pkg.matching("ppt/slides/slide"); len(got) != 0 {
		t.Errorf("matching with no hit = %v, want none", names(got))
	}
}

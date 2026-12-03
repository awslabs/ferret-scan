// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractofficelib

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// covZip writes a zip holding parts (written in sorted order, so the bytes are reproducible).
func covZip(t *testing.T, name string, parts map[string]string) string {
	t.Helper()
	names := make([]string, 0, len(parts))
	for n := range parts {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(parts[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const covCore = `<?xml version="1.0"?><cp:coreProperties ` +
	`xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" ` +
	`xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">` +
	`<dc:title>Plan</dc:title><dc:creator>Example Author</dc:creator>` +
	`<dcterms:created>2021-05-06T07:08:09Z</dcterms:created>` +
	`<dcterms:modified>2022-01-02T03:04:05</dcterms:modified></cp:coreProperties>`

func covApp(extra string) string {
	return `<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">` +
		`<Application>Example Office</Application><AppVersion>16.0000</AppVersion><Company>Example Co</Company>` +
		`<Pages>7</Pages><Words>321</Words><Characters>1234</Characters><HiddenSlides>2</HiddenSlides>` +
		`<TotalTime>45</TotalTime><Template>Normal.dotm</Template><Manager>Example Manager</Manager>` +
		`<HyperlinksChanged>true</HyperlinksChanged><SharedDoc>TRUE</SharedDoc>` + extra + `</Properties>`
}

func TestCovExtractMetadataReadsAppPropertiesAndCountsParts(t *testing.T) {
	tests := []struct {
		ext      string
		parts    map[string]string
		docType  string
		wantProp map[string]string
		wantPage int
	}{
		{
			ext:      ".docx",
			parts:    map[string]string{"word/document.xml": "<w:document/>"},
			docType:  "Word Document",
			wantPage: 7,
		},
		{
			ext: ".xlsx",
			parts: map[string]string{
				"xl/worksheets/sheet1.xml": "<worksheet/>", "xl/worksheets/sheet2.xml": "<worksheet/>",
				"xl/worksheets/_rels/sheet1.xml.rels": "<r/>", "xl/workbook.xml": "<workbook/>",
			},
			docType:  "Excel Spreadsheet",
			wantProp: map[string]string{"WorksheetCount": "2"},
			wantPage: 7,
		},
		{
			ext: ".pptx",
			parts: map[string]string{
				"ppt/slides/slide1.xml": "<s/>", "ppt/slides/slide2.xml": "<s/>", "ppt/slides/slide3.xml": "<s/>",
				"ppt/slides/_rels/slide1.xml.rels": "<r/>",
			},
			docType:  "PowerPoint Presentation",
			wantProp: map[string]string{"SlideCount": "3"},
			wantPage: 3, // the slide count replaces the page count from app.xml
		},
	}
	for _, tt := range tests {
		t.Run(tt.ext, func(t *testing.T) {
			parts := map[string]string{"docProps/core.xml": covCore, "docProps/app.xml": covApp("")}
			for k, v := range tt.parts {
				parts[k] = v
			}
			m, err := ExtractMetadata(covZip(t, "doc"+tt.ext, parts))
			if err != nil {
				t.Fatal(err)
			}
			if m.Properties["DocumentType"] != tt.docType {
				t.Errorf("DocumentType = %q, want %q", m.Properties["DocumentType"], tt.docType)
			}
			for k, v := range tt.wantProp {
				if m.Properties[k] != v {
					t.Errorf("Properties[%q] = %q, want %q", k, m.Properties[k], v)
				}
			}
			if m.PageCount != tt.wantPage {
				t.Errorf("PageCount = %d, want %d", m.PageCount, tt.wantPage)
			}
			// app.xml and core.xml were both read.
			if m.Application != "Example Office" || m.AppVersion != "16.0000" || m.Company != "Example Co" ||
				m.Template != "Normal.dotm" || m.TotalEditTime != "45" || m.WordCount != 321 || m.CharCount != 1234 ||
				m.HiddenSlides != 2 || !m.HyperlinksChanged || !m.SharedDocument {
				t.Errorf("app properties = %+v", m)
			}
			if m.Properties["Template"] != "Normal.dotm" || m.Properties["Manager"] != "Example Manager" {
				t.Errorf("high-risk properties not mirrored: %v", m.Properties)
			}
			if m.Title != "Plan" || m.Author != "Example Author" {
				t.Errorf("core properties = %q %q", m.Title, m.Author)
			}
			if want := time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC); !m.Created.Equal(want) {
				t.Errorf("Created = %v, want %v", m.Created, want)
			}
			if want := time.Date(2022, 1, 2, 3, 4, 5, 0, time.UTC); !m.Modified.Equal(want) {
				t.Errorf("Modified = %v, want %v", m.Modified, want)
			}
		})
	}
}

func TestCovAppPropertiesParseErrorsAreRecordedWithoutThePayload(t *testing.T) {
	app := `<?xml version="1.0"?><Properties><Pages>seven</Pages><Words>12</Words></Properties>`
	m, err := ExtractMetadata(covZip(t, "bad.docx", map[string]string{"docProps/app.xml": app}))
	if err != nil {
		t.Fatal(err)
	}
	if m.WordCount != 12 {
		t.Errorf("WordCount = %d", m.WordCount)
	}
	if got := m.Properties["PageCountParseError"]; got == "" || strings.ContainsAny(got, "\n\r\t") {
		t.Errorf("PageCountParseError = %q, want a single-line message", got)
	}
}

func TestCovAppPropertiesFromFileErrors(t *testing.T) {
	open := func(content string) *zip.File {
		t.Helper()
		p := covZip(t, "x.zip", map[string]string{"docProps/app.xml": content})
		zr, err := zip.OpenReader(p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { zr.Close() })
		return zr.File[0]
	}
	if got, err := extractAppPropertiesFromFile(open(covApp(""))); err != nil || got.Company != "Example Co" {
		t.Errorf("got=%+v err=%v", got, err)
	}
	_, err := extractAppPropertiesFromFile(open("<Properties><Application>unclosed"))
	if err == nil || !strings.HasPrefix(err.Error(), "failed to parse app properties XML: ") {
		t.Errorf("err = %v", err)
	}
	// A missing part is reported by the Optimized wrapper.
	if _, err := extractAppPropertiesOptimized(map[string]*zip.File{}); err == nil {
		t.Error("a package without docProps/app.xml must report it")
	}
}

func TestCovSanitizedError(t *testing.T) {
	cause := errors.New("line one\nline two\r\ttab\x00nul\x1besc")
	if got := sanitizeErrorForLogging(cause); got != "line one line two  tab nul esc" {
		t.Errorf("sanitizeErrorForLogging = %q", got)
	}
	if sanitizeErrorForLogging(nil) != "" {
		t.Error("nil error sanitizes to the empty string")
	}
	err := newSanitizedError("opening", cause)
	if err.Error() != "opening: line one line two  tab nul esc" {
		t.Errorf("Error() = %q", err.Error())
	}
	var se *SanitizedError
	if !errors.As(err, &se) || se.Unwrap() != cause || !errors.Is(err, cause) {
		t.Error("the original error must stay reachable through Unwrap")
	}
}

func TestCovParseOfficeDate(t *testing.T) {
	for in, want := range map[string]time.Time{
		"2021-05-06T07:08:09Z":      time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC),
		"2021-05-06T07:08:09":       time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC),
		"2021-05-06T07:08:09-05:00": time.Date(2021, 5, 6, 12, 8, 9, 0, time.UTC),
	} {
		got, err := parseOfficeDate(in)
		if err != nil || !got.Equal(want) {
			t.Errorf("parseOfficeDate(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "yesterday", "2021-05-06"} {
		if _, err := parseOfficeDate(in); err == nil || !strings.Contains(err.Error(), "could not parse date") {
			t.Errorf("parseOfficeDate(%q) err = %v", in, err)
		}
	}
}

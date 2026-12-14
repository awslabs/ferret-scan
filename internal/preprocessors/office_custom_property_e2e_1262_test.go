// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors_test

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/core"
)

// The files of #1262, scanned and redacted the way the CLI does it (core.RedactFile), under each
// strategy: a custom property with a colon in its name, with an escape in its value, or 989 bytes long
// was reported in a form its part does not hold, or not read at all, and the copy was written at exit 0
// with the value in it. External package, because core wires the preprocessors to the checks and the
// redactors, and this package cannot import it from inside.

const (
	xmlDecl  = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`
	pkgNS    = "http://schemas.openxmlformats.org/package/2006/"
	officeNS = "http://schemas.openxmlformats.org/officeDocument/2006/"
	mlType   = "application/vnd.openxmlformats-officedocument."
	body1262 = "Quarterly facilities report. No issues were found."
)

// office1262 writes the issue's generator's file: a body, an Author, and when name is not empty one
// custom property whose value is written into the XML as stored.
func office1262(t *testing.T, dir, file, author, name, stored string) string {
	t.Helper()
	kind := strings.TrimPrefix(filepath.Ext(file), ".")
	var main, ctype, mainXML string
	extra := map[string]string{}
	switch kind {
	case "docx":
		main, ctype = "word/document.xml", mlType+"wordprocessingml.document.main+xml"
		mainXML = `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` +
			body1262 + `</w:t></w:r></w:p></w:body></w:document>`
	case "xlsx":
		main, ctype = "xl/workbook.xml", mlType+"spreadsheetml.sheet.main+xml"
		mainXML = `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="` + officeNS +
			`relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>`
		extra["xl/_rels/workbook.xml.rels"] = `<Relationships xmlns="` + pkgNS + `relationships"><Relationship Id="rId1" Type="` +
			officeNS + `relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`
		extra["xl/worksheets/sheet1.xml"] = `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>` +
			`<row r="1"><c r="A1" t="inlineStr"><is><t>` + body1262 + `</t></is></c></row></sheetData></worksheet>`
	case "pptx":
		main, ctype = "ppt/presentation.xml", mlType+"presentationml.presentation.main+xml"
		mainXML = `<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="` + officeNS +
			`relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>`
		extra["ppt/_rels/presentation.xml.rels"] = `<Relationships xmlns="` + pkgNS + `relationships"><Relationship Id="rId1" Type="` +
			officeNS + `relationships/slide" Target="slides/slide1.xml"/></Relationships>`
		extra["ppt/slides/slide1.xml"] = `<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" ` +
			`xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>` +
			body1262 + `</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>`
	default:
		t.Fatalf("unknown kind %q", kind)
	}
	over := `<Override PartName="/` + main + `" ContentType="` + ctype + `"/>` +
		`<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>`
	rels := `<Relationship Id="rId1" Type="` + officeNS + `relationships/officeDocument" Target="` + main + `"/>` +
		`<Relationship Id="rId2" Type="` + pkgNS + `relationships/metadata/core-properties" Target="docProps/core.xml"/>`
	if name != "" {
		over += `<Override PartName="/docProps/custom.xml" ContentType="` + mlType + `custom-properties+xml"/>`
		rels += `<Relationship Id="rId3" Type="` + officeNS + `relationships/custom-properties" Target="docProps/custom.xml"/>`
	}
	parts := []struct{ name, body string }{
		{"[Content_Types].xml", `<Types xmlns="` + pkgNS + `content-types"><Default Extension="rels" ContentType="application/` +
			`vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>` + over + `</Types>`},
		{"_rels/.rels", `<Relationships xmlns="` + pkgNS + `relationships">` + rels + `</Relationships>`},
		{main, mainXML},
	}
	for _, n := range []string{"xl/_rels/workbook.xml.rels", "xl/worksheets/sheet1.xml", "ppt/_rels/presentation.xml.rels", "ppt/slides/slide1.xml"} {
		if b, ok := extra[n]; ok {
			parts = append(parts, struct{ name, body string }{n, b})
		}
	}
	parts = append(parts, struct{ name, body string }{"docProps/core.xml", `<cp:coreProperties xmlns:cp="` + pkgNS +
		`metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Facilities report</dc:title>` +
		`<dc:creator>` + author + `</dc:creator></cp:coreProperties>`})
	if name != "" {
		parts = append(parts, struct{ name, body string }{"docProps/custom.xml", `<Properties xmlns="` + officeNS +
			`custom-properties" xmlns:vt="` + officeNS + `docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" ` +
			`pid="2" name="` + name + `"><vt:lpwstr>` + stored + `</vt:lpwstr></property></Properties>`})
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		w, err := zw.Create(p.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, xmlDecl+p.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, file)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// decodedPart is the character data of one part of a package, decoded, as Office reads it.
func decodedPart(t *testing.T, path, part string) string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != part {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		var out strings.Builder
		dec := xml.NewDecoder(rc)
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				return out.String()
			}
			if err != nil {
				t.Fatalf("decoding %s of %s: %v", part, path, err)
			}
			if cd, ok := tok.(xml.CharData); ok {
				out.Write(cd)
				out.WriteByte('\n')
			}
		}
	}
	t.Fatalf("%s has no part %s", path, part)
	return ""
}

// The issue's acceptance, file by file and strategy by strategy: the custom property is reported as the
// value Office shows; the copy is written, holds none of the reported values, and a scan of it reports
// none of them again.
func TestIssue1262FilesAreRedactedUnderEveryStrategy(t *testing.T) {
	ssn := strings.Join([]string{"536", "48", "2173"}, "-")
	note := ("Payroll note. SSN " + ssn + ". " + strings.Repeat("Survey of the eastern quay and its moorings. ", 30))[:989]
	cases := []struct {
		file, author, name, stored, want string
	}{
		{"plain.docx", "", "Client", "Okonkwo Brandt Holdings", "Okonkwo Brandt Holdings"},
		{"colon.docx", "", "Records:Owner", "Tobias Achterberg", "Tobias Achterberg"},
		{"amp.docx", "", "Client", "Okonkwo &amp; Brandt Holdings", "Okonkwo & Brandt Holdings"},
		{"lt.docx", "", "Project", "Release &lt;Nightjar&gt;", "Release <Nightjar>"},
		{"ref.docx", "", "Owner", "&#77;arisol Okonkwo-Brandt", "Marisol Okonkwo-Brandt"},
		{"cdata.docx", "", "Client", "<![CDATA[Okonkwo & Brandt Holdings]]>", "Okonkwo & Brandt Holdings"},
		{"amp.xlsx", "", "Client", "Okonkwo &amp; Brandt Holdings", "Okonkwo & Brandt Holdings"},
		{"amp.pptx", "", "Client", "Okonkwo &amp; Brandt Holdings", "Okonkwo & Brandt Holdings"},
		{"long-989.docx", "Northwind survey team", "Notes", note, note},
	}
	for _, strategy := range []string{"simple", "format_preserving", "synthetic"} {
		for _, tc := range cases {
			t.Run(strategy+"/"+tc.file, func(t *testing.T) {
				dir := t.TempDir()
				path := office1262(t, dir, tc.file, tc.author, tc.name, tc.stored)
				res, err := core.RedactFile(core.RedactConfig{
					FilePath: path, OutputDir: filepath.Join(dir, "out"), Strategy: strategy, LogWriter: io.Discard,
				})
				if err != nil {
					t.Fatalf("RedactFile: %v", err)
				}
				var reported []string
				custom := ""
				for _, m := range res.Matches {
					if m.Type == "CUSTOM_PROPERTY" {
						custom = m.Text
					}
					if len(m.Text) >= 4 {
						reported = append(reported, m.Text)
					}
				}
				if custom != tc.want {
					t.Fatalf("CUSTOM_PROPERTY reported as %q, want %q", custom, tc.want)
				}
				if tc.file == "long-989.docx" && !contains(reported, ssn) {
					t.Errorf("the number at the start of the 989-byte value is not reported: %q", reported)
				}
				copyPath := res.RedactedFilePath
				if copyPath == "" {
					t.Fatal("no copy written")
				}
				props := decodedPart(t, copyPath, "docProps/custom.xml")
				for _, v := range reported {
					if strings.Contains(props, v) {
						t.Errorf("the copy's custom properties still hold the reported %q", v)
					}
				}
				again, err := core.ScanFile(core.ScanConfig{FilePath: copyPath, EnablePreprocessors: true})
				if err != nil {
					t.Fatalf("scanning the copy: %v", err)
				}
				for _, m := range again.Matches {
					if contains(reported, m.Text) {
						t.Errorf("a scan of the copy reports %s %q again", m.Type, m.Text)
					}
				}
			})
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

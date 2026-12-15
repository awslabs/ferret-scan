// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractofficelib

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A custom property is read as the value Office shows, decoded and whole (#1262).
//
// The reader used to take the value element's raw inner XML and cut it to the text between its first
// '>' and its last '<', after cutting the input to 1,000 bytes. So "Okonkwo &amp; Brandt" was reported
// in its stored spelling, which is in no decoded view of the part, and the redactor wrote the copy with
// the value in it; and from 989 bytes on, the cut removed the closing tag, the last '<' was the opening
// tag's own, and the property was not read at all.

// writeDocxWithCustomXML builds a minimal .docx whose docProps/custom.xml holds properties, the
// <property> elements written as given.
func writeDocxWithCustomXML(t *testing.T, properties string) string {
	t.Helper()
	files := []struct{ name, body string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
			`<Override PartName="/docProps/custom.xml" ContentType="application/vnd.openxmlformats-officedocument.custom-properties+xml"/>` +
			`</Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
			`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties" Target="docProps/custom.xml"/>` +
			`</Relationships>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
			`<w:body><w:p><w:r><w:t>Body text.</w:t></w:r></w:p></w:body></w:document>`},
		{"docProps/custom.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" ` +
			`xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">` + properties +
			`</Properties>`},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			t.Fatalf("creating %s: %v", f.name, err)
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			t.Fatalf("writing %s: %v", f.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "custom.docx")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// property is one <property> element holding inner as its value.
func property(name, inner string) string {
	return `<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="` + name + `">` + inner + `</property>`
}

func customPropsOf(t *testing.T, properties string) map[string]string {
	t.Helper()
	meta, err := ExtractMetadata(writeDocxWithCustomXML(t, properties))
	if err != nil {
		t.Fatalf("ExtractMetadata: %v", err)
	}
	return meta.CustomProps
}

// Every spelling XML has for a character is read as that character: the predefined entities, decimal
// and hexadecimal character references, a CDATA section alone or between text, and surrounding white
// space trimmed as before. Each value is the one Office shows, which is the one the redactor finds.
func TestCustomPropertyValueIsDecoded(t *testing.T) {
	for _, tc := range []struct{ name, stored, want string }{
		{"ampersand", `<vt:lpwstr>Okonkwo &amp; Brandt Holdings</vt:lpwstr>`, "Okonkwo & Brandt Holdings"},
		{"angle brackets", `<vt:lpwstr>Release &lt;Nightjar&gt;</vt:lpwstr>`, "Release <Nightjar>"},
		{"quotes", `<vt:lpwstr>&quot;Hartwell&quot; &apos;Pryce&apos;</vt:lpwstr>`, `"Hartwell" 'Pryce'`},
		{"decimal reference", `<vt:lpwstr>&#77;arisol Okonkwo-Brandt</vt:lpwstr>`, "Marisol Okonkwo-Brandt"},
		{"hex reference", `<vt:lpwstr>&#x4D;arisol Okonkwo-Brandt</vt:lpwstr>`, "Marisol Okonkwo-Brandt"},
		{"cdata", `<vt:lpwstr><![CDATA[R&D <Nightjar>]]></vt:lpwstr>`, "R&D <Nightjar>"},
		{"cdata between text", `<vt:lpwstr>Okonkwo <![CDATA[&]]> Brandt</vt:lpwstr>`, "Okonkwo & Brandt"},
		{"white space", "<vt:lpwstr>\n   Tobias Achterberg \t</vt:lpwstr>", "Tobias Achterberg"},
		{"number", `<vt:i4>729183640</vt:i4>`, "729183640"},
		{"plain", `<vt:lpwstr>Okonkwo Brandt Holdings</vt:lpwstr>`, "Okonkwo Brandt Holdings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := customPropsOf(t, property("Client", tc.stored))
			if got["Client"] != tc.want {
				t.Errorf("Client = %q, want %q (stored as %s)", got["Client"], tc.want, tc.stored)
			}
		})
	}
}

// A value is read whole, whatever its length. 988 bytes was the longest the 1,000-byte cut let through
// for a vt:lpwstr; from 989 on the property came back empty and was not recorded.
func TestCustomPropertyValueIsReadWhole(t *testing.T) {
	ssn := strings.Join([]string{"536", "48", "2173"}, "-") // the issue's made-up number, joined so no line holds it
	note := "Payroll note. SSN " + ssn + ". " + strings.Repeat("Survey of the eastern quay and its moorings. ", 2300)
	for _, size := range []int{988, 989, 100_000} {
		value := note[:size]
		got := customPropsOf(t, property("Notes", "<vt:lpwstr>"+value+"</vt:lpwstr>"))
		if got["Notes"] != value {
			t.Errorf("a value of %d bytes came back as %d bytes, want it whole", size, len(got["Notes"]))
		}
	}
}

// The name is the reader's to keep as it is: a colon in it is a problem only for the line the checks
// read, and that is written by the office preprocessor (formatCustomProperty).
func TestCustomPropertyNameIsKeptAsWritten(t *testing.T) {
	got := customPropsOf(t,
		property("Records:Owner", `<vt:lpwstr>Tobias Achterberg</vt:lpwstr>`)+
			property("urn:example:records:owner", `<vt:lpwstr>Delphine Aubrecht</vt:lpwstr>`))
	if got["Records:Owner"] != "Tobias Achterberg" || got["urn:example:records:owner"] != "Delphine Aubrecht" {
		t.Errorf("CustomProps = %v, want both names as written with their values", got)
	}
}

// The elements of a vt:vector are each a value of the property, one per line, each the text the redactor
// finds in its own vt:lpwstr. A vt:variant inside the vector is looked through.
func TestCustomPropertyVectorIsOneValuePerLine(t *testing.T) {
	got := customPropsOf(t, property("Owners", `<vt:vector size="3" baseType="variant">`+
		`<vt:variant><vt:lpwstr>Tobias Achterberg</vt:lpwstr></vt:variant>`+
		`<vt:variant><vt:lpwstr>Okonkwo &amp; Brandt</vt:lpwstr></vt:variant>`+
		`<vt:variant><vt:lpwstr> </vt:lpwstr></vt:variant></vt:vector>`))
	if want := "Tobias Achterberg\nOkonkwo & Brandt"; got["Owners"] != want {
		t.Errorf("Owners = %q, want %q", got["Owners"], want)
	}
}

// Decoys: what was never a value stays out. An empty element, a self-closing one, a property with no
// value element and one whose only text sits outside its value element are not recorded, as before.
func TestCustomPropertyWithoutValueIsNotRecorded(t *testing.T) {
	got := customPropsOf(t,
		property("Empty", `<vt:lpwstr></vt:lpwstr>`)+
			property("Blank", `<vt:lpwstr>   </vt:lpwstr>`)+
			property("Closed", `<vt:lpwstr/>`)+
			property("None", ``)+
			property("Loose", `stray text`)+
			property("Kept", `<vt:lpwstr>Delphine Aubrecht</vt:lpwstr>`))
	if len(got) != 1 || got["Kept"] != "Delphine Aubrecht" {
		t.Errorf("CustomProps = %v, want only Kept", got)
	}
}

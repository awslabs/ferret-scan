// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// A CUSTOM_PROPERTY finding of the document whose text its custom properties part does not hold
// refuses the document (#1262).
//
// Every check RedactDocument makes looks for a reported text in the parts, so a text that is in no part
// is invisible to all of them. The reader reported "Owner: Tobias Achterberg" for a property named
// Records:Owner and "Okonkwo &amp; Brandt Holdings" for a value stored with an escape; neither is in a
// decoded view of docProps/custom.xml, a single finding the redactor cannot locate was only logged, and
// the copy was written at exit 0 with the value in it.

const customXMLHead = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
	`<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" ` +
	`xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">`

// customPropsDocx is a .docx whose docProps/custom.xml holds one property, its value written as stored.
func customPropsDocx(t *testing.T, name, stored string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range []struct{ name, body string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="xml" ContentType="application/xml"/></Types>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
			`<w:body><w:p><w:r><w:t>Quarterly facilities report.</w:t></w:r></w:p></w:body></w:document>`},
		{"docProps/custom.xml", customXMLHead + `<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="` + name +
			`"><vt:lpwstr>` + stored + `</vt:lpwstr></property></Properties>`},
	} {
		w, err := zw.Create(p.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(p.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// customFinding is a CUSTOM_PROPERTY finding as the METADATA check raises it from the office metadata
// of file.
func customFinding(file, line string) detector.Match {
	_, value, _ := strings.Cut(line, ":")
	return detector.Match{
		Text: strings.TrimSpace(value), Type: "CUSTOM_PROPERTY", Validator: "metadata", Confidence: 60,
		LineNumber: 4, Filename: file, Context: detector.ContextInfo{FullLine: line},
		Metadata: map[string]interface{}{"source_preprocessor": "office_metadata"},
	}
}

// blankField is the #1253 shape: a property whose value is blank, reported with its whole line as
// the text.
func blankField(file string) detector.Match {
	m := customFinding(file, `Custom_Client: ""`)
	m.Text = `Custom_Client: ""`
	return m
}

// scopedRedactor is an Office redactor that can write every strategy, synthetic included.
func scopedRedactor() *OfficeRedactor {
	r := NewOfficeRedactor(nil, nil)
	r.SetSyntheticScope(redactors.NewSyntheticScope())
	return r
}

func TestOwnCustomPropertyFindingIsTheFilesOwn(t *testing.T) {
	const path = "dir/report.docx"
	own := customFinding(path, "Custom_Client: Okonkwo Brandt Holdings")
	if !ownCustomPropertyFinding(own, path) {
		t.Fatal("the file's own custom property finding is not recognised")
	}
	if !ownCustomPropertyFinding(own, "./dir/report.docx") {
		t.Error("the same path spelled with ./ is not recognised")
	}
	decoys := map[string]func(m *detector.Match){
		"a part inside the file":      func(m *detector.Match) { m.Filename = path + " -> word/embeddings/inner.docx" },
		"the container's, in a child": func(m *detector.Match) { m.Filename = "other/container.docx" },
		"another type":                func(m *detector.Match) { m.Type = "AUTHOR_INFO" },
		"another check":               func(m *detector.Match) { m.Validator = "ssn" },
		"no check named":              func(m *detector.Match) { m.Validator = "" },
		"a picture's metadata":        func(m *detector.Match) { m.Metadata = map[string]interface{}{"source_preprocessor": "image_metadata"} },
		"no source":                   func(m *detector.Match) { m.Metadata = nil },
		"a blank field (#1253)":       func(m *detector.Match) { m.Text = "Custom_Client: \"\""; m.Context.FullLine = "Custom_Client: \"\"" },
	}
	for name, mutate := range decoys {
		m := own
		m.Metadata = map[string]interface{}{"source_preprocessor": "office_metadata"}
		mutate(&m)
		if ownCustomPropertyFinding(m, path) {
			t.Errorf("%s: counted as the file's own custom property finding", name)
		}
	}
}

func TestUnplacedCustomPropertiesAreTheOnesThePartDoesNotHold(t *testing.T) {
	const path = "report.docx"
	part := customXMLHead +
		`<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="Records:Owner"><vt:lpwstr>Tobias Achterberg</vt:lpwstr></property>` +
		`<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="3" name="Client"><vt:lpwstr>Okonkwo &amp; Brandt Holdings</vt:lpwstr></property>` +
		`<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="4" name="Notes"><vt:lpwstr>first line` + "\n" + `second line</vt:lpwstr></property>` +
		`<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="5" name="Site"><vt:lpwstr>Harbour <!-- wing -->office annex</vt:lpwstr></property>` +
		`</Properties>`
	contents := &OfficeZipContents{Files: map[string][]byte{"docProps/Custom.xml": []byte(part)}, Order: []string{"docProps/Custom.xml"}}

	placed := []detector.Match{
		customFinding(path, "Custom_Records\uA789Owner: Tobias Achterberg"),
		customFinding(path, "Custom_Client: Okonkwo & Brandt Holdings"),
		customFinding(path, "Custom_Notes: second line"),
		customFinding(path, "Custom_Again: Tobias Achterberg"), // the same text twice
		// A comment inside the element: the reader joins the two runs of character data, so the value
		// is only in the joined view of the part. Asking the run-by-run view alone would refuse a
		// document the redactor rewrites.
		customFinding(path, "Custom_Site: Harbour office annex"),
	}
	if got := unplacedCustomProperties(contents, path, placed); len(got) != 0 {
		t.Errorf("findings the part holds were returned: %v", got)
	}

	unplaced := []detector.Match{
		customFinding(path, "Custom_Records:Owner: Tobias Achterberg"),      // the name's colon split, main's text
		customFinding(path, "Custom_Client: Okonkwo &amp; Brandt Holdings"), // the stored spelling, main's text
		customFinding(path, "Custom_Notes: first line second line"),         // lines joined: in no view
	}
	got := unplacedCustomProperties(contents, path, append(append([]detector.Match{}, placed...), unplaced...))
	if len(got) != len(unplaced) {
		t.Fatalf("returned %d findings, want the %d the part does not hold: %v", len(got), len(unplaced), got)
	}
	for i := range got {
		if got[i].Text != unplaced[i].Text {
			t.Errorf("returned %q, want %q", got[i].Text, unplaced[i].Text)
		}
	}

	// Findings that are not the file's own are never returned, even when the part does not hold them.
	other := unplaced[0]
	other.Filename = path + " -> word/embeddings/inner.docx"
	if got := unplacedCustomProperties(contents, path, []detector.Match{other}); len(got) != 0 {
		t.Errorf("a finding of a part inside the file was returned: %v", got)
	}

	// A part that is missing or does not decode holds nothing that can be checked.
	for name, c := range map[string]*OfficeZipContents{
		"no custom part": {Files: map[string][]byte{"word/document.xml": []byte("<w:t>Tobias Achterberg</w:t>")}, Order: []string{"word/document.xml"}},
		"undecodable":    {Files: map[string][]byte{"docProps/custom.xml": []byte("<Properties><vt:lpwstr>Tobias Achterberg &foo; </Properties>")}, Order: []string{"docProps/custom.xml"}},
		"nil":            nil,
	} {
		if got := unplacedCustomProperties(c, path, placed[:1]); len(got) != 1 {
			t.Errorf("%s: returned %v, want the finding", name, got)
		}
	}
}

// End to end through RedactDocument: the stored spelling refuses the document, naming the type and
// never the value, and writes nothing; the decoded value is removed and the copy written. The findings
// that are not the document's own do not refuse it.
func TestRedactDocumentRefusesACustomPropertyThePartDoesNotHold(t *testing.T) {
	const stored = "Okonkwo &amp; Brandt Holdings"
	for _, strategy := range []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving, redactors.RedactionSynthetic} {
		dir := t.TempDir()
		src := filepath.Join(dir, "amp.docx")
		if err := os.WriteFile(src, customPropsDocx(t, "Client", stored), 0o600); err != nil {
			t.Fatal(err)
		}

		out := filepath.Join(dir, "refused.docx")
		_, err := scopedRedactor().RedactDocument(src, out, []detector.Match{customFinding(src, "Custom_Client: "+stored)}, strategy)
		if err == nil {
			t.Fatalf("%v: a custom property reported in a spelling its part does not hold was written", strategy)
		}
		if !strings.Contains(err.Error(), "refusing to write refused.docx") || !strings.Contains(err.Error(), "types: CUSTOM_PROPERTY") {
			t.Errorf("%v: the refusal does not name the file and the type: %v", strategy, err)
		}
		if strings.Contains(err.Error(), "Okonkwo") {
			t.Errorf("%v: the refusal publishes the value: %v", strategy, err)
		}
		if _, statErr := os.Stat(out); statErr == nil {
			t.Errorf("%v: a refused document was written", strategy)
		}

		// The decoded value: located, removed, written.
		out = filepath.Join(dir, "written.docx")
		if _, err := scopedRedactor().RedactDocument(src, out,
			[]detector.Match{customFinding(src, "Custom_Client: Okonkwo & Brandt Holdings")}, strategy); err != nil {
			t.Fatalf("%v: the decoded value was refused: %v", strategy, err)
		}
		pkg, err := os.ReadFile(out) // #nosec G304 -- test-controlled temp path
		if err != nil {
			t.Fatal(err)
		}
		if got := decodedCharData(t, pkg, "docProps/custom.xml"); strings.Contains(got, "Okonkwo & Brandt Holdings") {
			t.Errorf("%v: the copy still holds the value: %q", strategy, got)
		}

		// Decoys, each with the stored spelling: none is this document's own finding, so none refuses it.
		for name, m := range map[string]detector.Match{
			"a part inside the document":  customFinding(src+" -> word/embeddings/inner.docx", "Custom_Client: "+stored),
			"the container's, in a child": customFinding(filepath.Join(dir, "container.docx"), "Custom_Client: "+stored),
			"a blank field (#1253)":       blankField(src),
			"another check's finding":     {Text: stored, Type: "PERSON_NAME", Validator: "person_name", Filename: src},
		} {
			if _, err := scopedRedactor().RedactDocument(src, filepath.Join(dir, "decoy.docx"), []detector.Match{m}, strategy); err != nil &&
				strings.Contains(err.Error(), "custom properties part") {
				t.Errorf("%v, %s: refused by the custom property check: %v", strategy, name, err)
			}
		}
	}
}

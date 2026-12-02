// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/ledongthuc/pdf"
)

// covFormPDF builds a one-page PDF whose AcroForm holds the given field dictionaries (each is the
// inside of a << >> pair). Object 1 is the catalog, 2 the page tree, 3 the page; fields follow.
func covFormPDF(fields ...string) []byte {
	var buf bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	refs := make([]string, len(fields))
	for i := range fields {
		refs[i] = fmt.Sprintf("%d 0 R", 4+i)
	}
	buf.WriteString("%PDF-1.4\n")
	obj("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [" + strings.Join(refs, " ") + "] >> >>")
	obj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	obj("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>")
	for _, f := range fields {
		obj("<< " + f + " >>")
	}
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return buf.Bytes()
}

func TestCovFormFieldsAreReadByNameAndValue(t *testing.T) {
	data := covFormPDF(
		`/FT /Tx /T (email) /V (jane.doe@example.com)`,
		`/FT /Btn /T (newsletter) /V /Yes`,
		`/FT /Tx /T (nickname) /DV (Janie)`,
		`/FT /Tx /T (blank)`,
		`/FT /Tx /V (orphan value)`,
		`/FT /Tx /T (kind) /DV /Default`,
	)
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := extractFormData(r)
	if err != nil {
		t.Fatal(err)
	}
	want := "Name: email Value: jane.doe@example.com\n" +
		"Name: newsletter Value: Yes\n" +
		"Name: nickname Value: Janie\n" +
		"Name: kind Value: Default\n"
	if got != want {
		t.Errorf("form data =\n%q\nwant\n%q", got, want)
	}
}

func TestCovFieldNameValueRejectsNonDictionaries(t *testing.T) {
	data := covFormPDF(`/T (x) /V (y)`)
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	// The catalog's /Pages is a dictionary; /Fields on the AcroForm is an array, which is not a field.
	fields := r.Trailer().Key("Root").Key("AcroForm").Key("Fields")
	if name, value := extractFieldNameValue(fields); name != "" || value != "" {
		t.Errorf("an array is not a field: %q %q", name, value)
	}
	if name, value := extractFieldNameValue(fields.Index(0)); name != "x" || value != "y" {
		t.Errorf("name=%q value=%q", name, value)
	}
	if name, value := extractFieldNameValue(pdf.Value{}); name != "" || value != "" {
		t.Errorf("a null value is not a field: %q %q", name, value)
	}
}

func TestCovExtractTextIncludesFormFields(t *testing.T) {
	data := covFormPDF(`/FT /Tx /T (email) /V (jane.doe@example.com)`)
	got, err := extract("form.pdf", bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Text, "Name: email Value: jane.doe@example.com") {
		t.Errorf("text = %q", got.Text)
	}
}

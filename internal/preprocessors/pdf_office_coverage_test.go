// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/embedded"
	officelib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-officelib"
)

// covPDF assembles a one-page PDF with the given /Info entries, computing the xref offsets.
func covPDF(info map[string]string, extraTrailer string) []byte {
	var buf bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	buf.WriteString("%PDF-1.4\n")
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	obj("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>")
	// Sorted so the bytes are the same every run.
	var dict strings.Builder
	for _, k := range []string{"Title", "Author", "Subject", "Keywords", "Creator", "Producer"} {
		if v, ok := info[k]; ok {
			fmt.Fprintf(&dict, "/%s (%s) ", k, v)
		}
	}
	obj("<< " + dict.String() + ">>")
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R /Info 4 0 R %s>>\nstartxref\n%d\n%%%%EOF\n",
		len(offsets)+1, extraTrailer, xref)
	return buf.Bytes()
}

func TestCovPDFPreprocessorBasics(t *testing.T) {
	pmp := NewPDFMetadataPreprocessor()
	if pmp.GetName() != "pdf_metadata" || !pmp.CanProcess("a.PDF") || pmp.CanProcess("a.doc") {
		t.Error("name / CanProcess")
	}
	if exts := pmp.GetSupportedExtensions(); len(exts) != 1 || exts[0] != ".pdf" {
		t.Errorf("extensions = %v", exts)
	}
	var log bytes.Buffer
	obs := debugObserver(&log)
	pmp.SetObserver(obs)
	pmp.SetRouter(&failingRouter{})
	if pmp.GetObserver() != obs || pmp.GetRouter() == nil {
		t.Error("SetObserver / SetRouter must reach the base")
	}
}

func TestCovPDFPreprocessorProcess(t *testing.T) {
	var log bytes.Buffer
	pmp := NewPDFMetadataPreprocessor()
	pmp.SetObserver(debugObserver(&log))

	t.Run("document with an info dictionary", func(t *testing.T) {
		pdf := covPDF(map[string]string{"Title": "Quarterly Plan", "Author": "Example Author", "Producer": "Example Producer 1.0"}, "")
		got, err := pmp.Process(covFile(t, "plan.pdf", pdf))
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		for _, want := range []string{"Title: Quarterly Plan", "Author: Example Author", "Producer: Example Producer 1.0"} {
			if !strings.Contains(got.Text, want) {
				t.Errorf("text lacks %q:\n%s", want, got.Text)
			}
		}
		if got.ProcessorType != "pdf_metadata" || got.Format != "pdf_metadata" {
			t.Errorf("content = %+v", got)
		}
		if !strings.Contains(log.String(), "Adding Producer to metadata content: [HIDDEN] (len=20)") ||
			strings.Contains(log.String(), "Example Producer") {
			t.Errorf("log = %q", log.String())
		}
	})

	t.Run("garbage named .pdf is read leniently", func(t *testing.T) {
		got, err := pmp.Process(covFile(t, "bad.pdf", []byte("not a pdf at all")))
		if err != nil || !got.Success || !strings.Contains(got.Text, "PDFVersion: Unknown") {
			t.Errorf("got=%+v err=%v", got, err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		var got *ProcessedContent
		var err error
		captureLogOutput(t, func() { got, err = pmp.Process(filepath.Join(t.TempDir(), "gone.pdf")) })
		if err == nil || got.Success {
			t.Errorf("got=%+v err=%v", got, err)
		}
	})
}

func TestCovPDFContextAndSpecificErrors(t *testing.T) {
	pmp := NewPDFMetadataPreprocessor()

	for _, tc := range []struct {
		err  error
		want ErrorType
	}{
		{context.DeadlineExceeded, ErrorTypeTimeout},
		{context.Canceled, ErrorTypeCancelled},
		{errors.New("other"), ErrorTypeUnknown},
	} {
		var mpe *MediaProcessingError
		if err := pmp.handleContextError(tc.err, "/d/a.pdf"); !errors.As(err, &mpe) || mpe.GetErrorType() != tc.want {
			t.Errorf("handleContextError(%v) = %v, want type %q", tc.err, err, tc.want)
		}
	}

	cases := []struct {
		msg     string
		want    ErrorType
		wantSug string
	}{
		{"file is encrypted", ErrorTypeFileCorrupted, "Encrypted PDFs"},
		{"wrong password", ErrorTypeFileCorrupted, "Encrypted PDFs"},
		{"xref is malformed", ErrorTypeFormatCorrupted, "not a valid PDF"},
		{"invalid pdf header", ErrorTypeFormatCorrupted, "not a valid PDF"},
		{"failed to parse trailer", ErrorTypeParsingFailed, "unsupported format"},
		{"extraction failed here", ErrorTypeExtractionFailed, "inaccessible"},
		{"open: no such file", ErrorTypeFileAccess, "permissions"},
		{"something unexpected", ErrorTypeExtractionFailed, ""},
	}
	for _, tc := range cases {
		var mpe *MediaProcessingError
		err := pmp.handlePDFSpecificErrors(errors.New(tc.msg), "/d/a.pdf")
		if !errors.As(err, &mpe) || mpe.GetErrorType() != tc.want {
			t.Errorf("%q: err = %v, want type %q", tc.msg, err, tc.want)
			continue
		}
		sug, _ := mpe.GetContext()["suggestion"].(string)
		if tc.wantSug == "" && sug != "" || !strings.Contains(sug, tc.wantSug) {
			t.Errorf("%q: suggestion %q, want %q", tc.msg, sug, tc.wantSug)
		}
	}
}

func TestCovPDFBasicInfoAndTimeout(t *testing.T) {
	pmp := NewPDFMetadataPreprocessor()
	path := covFile(t, "enc.pdf", covPDF(nil, ""))
	m := pmp.extractBasicPDFInfo(path)
	if m == nil || !m.Encrypted || m.Filename != "enc.pdf" || m.Version != "Unknown" ||
		m.Properties["EncryptionNote"] == "" {
		t.Errorf("basic info = %+v", m)
	}
	if pmp.extractBasicPDFInfo(filepath.Join(t.TempDir(), "gone.pdf")) != nil {
		t.Error("a missing file has no basic info")
	}
	text := pmp.buildPDFMetadataText(m)
	if !strings.Contains(text, "Encrypted: true") || !strings.Contains(text, "EncryptionNote: Limited metadata") {
		t.Errorf("text = %q", text)
	}

	// A cancelled context wins the race against a file that is never read.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var mpe *MediaProcessingError
	_, err := pmp.extractPDFMetadataWithContext(ctx, path)
	if err != nil && (!errors.As(err, &mpe) || mpe.GetErrorType() != ErrorTypeCancelled) {
		t.Errorf("err = %v", err)
	}
}

func TestCovOfficePreprocessorBasics(t *testing.T) {
	omp := NewOfficeMetadataPreprocessor()
	if omp.GetName() != "office_metadata" || !omp.CanProcess("a.DOCX") || omp.CanProcess("a.pdf") {
		t.Error("name / CanProcess")
	}
	if len(omp.GetSupportedExtensions()) < 10 {
		t.Errorf("extensions = %v", omp.GetSupportedExtensions())
	}
	var log bytes.Buffer
	obs := debugObserver(&log)
	omp.SetObserver(obs)
	omp.SetRouter(&failingRouter{})
	if omp.GetObserver() != obs || omp.GetRouter() == nil {
		t.Error("SetObserver / SetRouter must reach the base")
	}
}

func TestCovOfficePreprocessorProcess(t *testing.T) {
	dir := t.TempDir()
	core := `<?xml version="1.0"?><cp:coreProperties ` +
		`xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" ` +
		`xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Plan</dc:title><dc:creator>Example Author</dc:creator>` +
		`</cp:coreProperties>`
	docx := zipDoc(t, dir, "plan.docx", map[string]string{
		"docProps/core.xml":    core,
		"word/document.xml":    macroWordBody,
		"word/media/note.png":  "\x89PNG\r\n\x1a\n",
		"[Content_Types].xml":  `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>`,
		"word/media/other.png": "\x89PNG\r\n\x1a\n",
	})

	t.Run("without a router", func(t *testing.T) {
		omp := NewOfficeMetadataPreprocessor()
		got, err := omp.Process(docx)
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if !strings.Contains(got.Text, "Title: Plan") || !strings.Contains(got.Text, "Author: Example Author") {
			t.Errorf("text = %q", got.Text)
		}
		if len(got.Sections) != 1 || got.Sections[0].Kind != SectionKindMetadata || got.Sections[0].Type != ProcessorTypeOfficeMetadata {
			t.Errorf("sections = %+v", got.Sections)
		}
	})

	t.Run("embedded parts go through the router and its warnings are joined", func(t *testing.T) {
		omp := NewOfficeMetadataPreprocessor()
		omp.SetRouter(&failingRouter{failOn: "office_embedded"})
		got, err := omp.Process(docx)
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if !strings.Contains(got.ExtractionWarning, "was not examined: it could not be processed") {
			t.Errorf("warning = %q", got.ExtractionWarning)
		}
	})

	t.Run("embedded parts that succeed add sections and shift their offsets", func(t *testing.T) {
		omp := NewOfficeMetadataPreprocessor()
		omp.SetRouter(&failingRouter{})
		got, err := omp.Process(docx)
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if len(got.Sections) < 2 || !strings.Contains(got.Text, "--- Embedded Media") {
			t.Fatalf("sections = %+v\ntext = %q", got.Sections, got.Text)
		}
		shift := strings.Count(got.Sections[0].Text, "\n")
		if got.Sections[1].LineOffset < shift {
			t.Errorf("embedded section offset %d is not after the %d property lines", got.Sections[1].LineOffset, shift)
		}
	})

	t.Run("a container at the nesting limit is not opened", func(t *testing.T) {
		omp := NewOfficeMetadataPreprocessor()
		omp.SetRouter(&depthRouter{depth: embedded.MaxDepth})
		got, err := omp.Process(docx)
		if err != nil || !strings.Contains(got.ExtractionWarning, "container nesting limit") {
			t.Errorf("got=%+v err=%v", got, err)
		}
	})

	t.Run("not a zip", func(t *testing.T) {
		omp := NewOfficeMetadataPreprocessor()
		var got *ProcessedContent
		var err error
		captureLogOutput(t, func() { got, err = omp.Process(covFile(t, "bad.docx", []byte("plain text"))) })
		if err == nil || got.Success || got.Format != "office_metadata" {
			t.Errorf("got=%+v err=%v", got, err)
		}
	})
}

// depthRouter reports a fixed nesting depth and refuses everything else.
type depthRouter struct {
	failingRouter
	depth int
}

func (r *depthRouter) EmbeddedDepthOf(string) int { return r.depth }

func TestCovFormatOfficeMetadataEveryField(t *testing.T) {
	omp := NewOfficeMetadataPreprocessor()
	when := time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC)
	m := &officelib.Metadata{
		Title: "T", Subject: "S", Author: "A", Creator: "C", Description: "D", Keywords: "K", Category: "Cat",
		Application: "App", AppVersion: "16.0", Company: "Co", LastModifiedBy: "LMB", Manager: "Mgr",
		Comments: "Cm", ContentStatus: "Draft", Identifier: "Id", Language: "en", Revision: "3",
		Template: `C:\Users\example\Normal.dotm`, Created: when, Modified: when,
		PageCount: 2, WordCount: 3, CharCount: 4, TotalEditTime: "17", HiddenSlides: 1,
		HyperlinksChanged: true, SharedDocument: true,
		CustomProps: map[string]string{"zeta": "1", "alpha": "2"},
		Properties:  map[string]string{"Extra": "x", "Template": "dup", "CreationDate": "dup"},
	}
	got := omp.formatOfficeMetadata(m)
	for _, want := range []string{
		"Title: T\n", "Subject: S\n", "Author: A\n", "Creator: C\n", "Description: D\n", "Keywords: K\n",
		"Category: Cat\n", "Application: App\n", "ApplicationVersion: 16.0\n", "Company: Co\n",
		"LastModifiedBy: LMB\n", "Manager: Mgr\n", "Comments: Cm\n", "ContentStatus: Draft\n",
		"Identifier: Id\n", "Language: en\n", "Revision: 3\n", `Template: C:\Users\example\Normal.dotm` + "\n",
		"CreationDate: 2021:05:06 07:08:09+00:00\n", "ModificationDate: 2021:05:06 07:08:09+00:00\n",
		"PageCount: 2\n", "WordCount: 3\n", "CharacterCount: 4\n", "TotalEditTime: 17\n", "HiddenSlides: 1\n",
		"HyperlinksChanged: true\n", "SharedDocument: true\n", "Extra: x\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Index(got, "Custom_alpha") > strings.Index(got, "Custom_zeta") || !strings.Contains(got, "--- Custom Properties ---") {
		t.Errorf("custom properties must be sorted under their heading:\n%s", got)
	}
	if strings.Contains(got, "dup") {
		t.Errorf("properties already shown elsewhere must be excluded:\n%s", got)
	}

	// Creator equal to Author is not repeated.
	same := omp.formatOfficeMetadata(&officelib.Metadata{Author: "Same", Creator: "Same"})
	if strings.Contains(same, "Creator:") {
		t.Errorf("Creator repeated: %q", same)
	}
}

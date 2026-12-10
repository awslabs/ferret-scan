// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"github.com/awslabs/ferret-scan/v2/internal/embedded"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	metaextractpdflib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-pdflib"
	"github.com/awslabs/ferret-scan/v2/internal/router"
)

// #1197 through the PDF preprocessor: a picture reaches the image reader as an embedded part, and its
// text is a section attributed "in.pdf -> page1-Im1.jpg" with the image rule set.

func writePDF(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newRouter() *router.FileRouter {
	r := router.NewFileRouter(false)
	router.RegisterDefaultPreprocessors(r)
	r.InitializePreprocessors(router.CreateRouterConfig(false))
	return r
}

func TestPDFPicturesAreRoutedAsEmbeddedParts(t *testing.T) {
	path := writePDF(t, "in.pdf", metaextractpdflib.InPDFForTest())
	got, err := newRouter().ProcessFile(path, nil)
	if err != nil || got == nil || !got.Success {
		t.Fatalf("ProcessFile: %+v, %v", got, err)
	}
	if got.ExtractionWarning != "" {
		t.Errorf("ExtractionWarning = %q; a picture that was read needs no note", got.ExtractionWarning)
	}
	lines := strings.Split(got.Text, "\n")
	var picture *preprocessors.ContentSection
	for i := range got.Sections {
		s := &got.Sections[i]
		if s.SourceFile == "in.pdf -> page1-Im1.jpg" {
			picture = s
		}
	}
	if picture == nil {
		t.Fatalf("no section attributed to the picture; sections: %+v", sourcesOf(got.Sections))
	}
	if picture.Type != preprocessors.ProcessorTypeImageMetadata || picture.Kind != preprocessors.SectionKindMetadata {
		t.Errorf("picture section kind %v type %q, want the image metadata rule set", picture.Kind, picture.Type)
	}
	// The section is anchored where its text sits in the file's text.
	first := strings.SplitN(picture.Text, "\n", 2)[0]
	if picture.LineOffset >= len(lines) || lines[picture.LineOffset] != first || !strings.HasPrefix(first, "GPS_Coordinates:") {
		t.Errorf("picture section at line %d, want the line %q", picture.LineOffset, first)
	}
	// The document information keeps its own rule set and the file's own path.
	var own bool
	for _, s := range got.Sections {
		if s.Name == preprocessors.ProcessorTypePDFMetadata && s.SourceFile == path && s.Type == "document_metadata" {
			own = true
		}
	}
	if !own {
		t.Errorf("no pdf_metadata section for the file itself; sections: %+v", sourcesOf(got.Sections))
	}
}

func sourcesOf(sections []preprocessors.ContentSection) []string {
	var out []string
	for _, s := range sections {
		out = append(out, s.Name+"@"+filepath.Base(s.SourceFile)+"/"+s.Type)
	}
	return out
}

func TestAPDFWithoutPicturesDeclaresNoSections(t *testing.T) {
	path := writePDF(t, "plain.pdf", metaextractpdflib.PDFWithPicturesForTest())
	p := preprocessors.NewPDFMetadataPreprocessor()
	p.SetRouter(newRouter())
	got, err := p.Process(path)
	if err != nil || got == nil || !got.Success {
		t.Fatalf("Process: %+v, %v", got, err)
	}
	if got.Sections != nil || got.ExtractionWarning != "" {
		t.Errorf("sections %+v, warning %q; a PDF without a picture reaches the router as before", got.Sections, got.ExtractionWarning)
	}
}

// fakeRouter answers the PDF preprocessor's questions and records what it was asked to process.
type fakeRouter struct {
	depth    int
	budget   *embedded.Budget
	embedded []string
}

func (f *fakeRouter) ProcessFile(string, interface{}) (*preprocessors.ProcessedContent, error) {
	return nil, nil
}

func (f *fakeRouter) ProcessEmbedded(child, _ string) (*preprocessors.ProcessedContent, error) {
	f.embedded = append(f.embedded, child)
	return &preprocessors.ProcessedContent{Success: true, Text: "Artist: x\n", ProcessorType: "image_metadata"}, nil
}

func (f *fakeRouter) CanProcessFile(string, bool) (bool, string) { return true, "" }
func (f *fakeRouter) EmbeddedBudget(string) *embedded.Budget     { return f.budget }
func (f *fakeRouter) EmbeddedDepthOf(string) int                 { return f.depth }
func processWith(t *testing.T, f *fakeRouter, data []byte) *preprocessors.ProcessedContent {
	t.Helper()
	p := preprocessors.NewPDFMetadataPreprocessor()
	p.SetRouter(f)
	got, err := p.Process(writePDF(t, "in.pdf", data))
	if err != nil || got == nil {
		t.Fatalf("Process: %+v, %v", got, err)
	}
	return got
}

func TestAPDFAtTheNestingLimitWritesNoPicture(t *testing.T) {
	f := &fakeRouter{depth: embedded.MaxDepth}
	got := processWith(t, f, metaextractpdflib.PDFWithPicturesForTest(metaextractpdflib.PhotoForTest(),
		metaextractpdflib.PlainJPEGForTest()))
	if len(f.embedded) != 0 {
		t.Errorf("the router was asked to process %d pictures at the nesting limit", len(f.embedded))
	}
	want := "1 pdf picture(s) holding an Exif, XMP or IPTC block were not examined: container nesting limit (3) reached"
	if got.ExtractionWarning != want || got.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("warning %q cause %v, want %q, cut short", got.ExtractionWarning, got.ExtractionCause, want)
	}
	f.depth = embedded.MaxDepth - 1
	if processWith(t, f, metaextractpdflib.InPDFForTest()); len(f.embedded) != 1 {
		t.Errorf("one level above the limit the picture was processed %d times, want 1", len(f.embedded))
	}
}

func TestPDFPicturesDrawOnTheTopLevelFilesBudget(t *testing.T) {
	budget := embedded.NewBudget()
	if !budget.Reserve(embedded.BudgetBytes - 1) {
		t.Fatal("could not pre-spend the budget")
	}
	f := &fakeRouter{budget: budget}
	got := processWith(t, f, metaextractpdflib.InPDFForTest())
	if len(f.embedded) != 0 || !strings.Contains(got.ExtractionWarning, `pdf picture "page1-Im1.jpg" was not examined`) ||
		!strings.Contains(got.ExtractionWarning, "for this file and everything nested inside it") {
		t.Errorf("processed %d, warning %q; the picture must be refused by the file's budget and named",
			len(f.embedded), got.ExtractionWarning)
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	meta_extract_officelib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-officelib"

	"github.com/awslabs/ferret-scan/v2/internal/olefixture"
)

// #1267: the text of a legacy .doc, .xls or .ppt is the document's text, not a property. The
// METADATA check reads a line as a field when it holds a field word anywhere, so a sentence gave
// MANAGER_INFO 90 and a heading gave DOCUMENT_COMMENTS 90. The reader now declares the text as a
// body section; the text, and so every other check's findings and line numbers, is unchanged.

// legacyBody1267 holds lines with field words, with and without a separator, a decoy that is a real
// property line in shape, and a value another check reports.
var legacyBody1267 = []string{
	"Site inspection report for the second quarter",
	"Author: this line is a sentence in the body",
	"Author: Tobias Achterberg",
	"Contact the site manager before the visit",
	"Comments",
	"Employee SSN: 449-87-4100 on file.",
	"Nothing else was found during the visit to the site.",
}

func legacyFile1267(t *testing.T, name, stream string, props bool) string {
	t.Helper()
	streams := []olefixture.Stream{{Name: stream, Data: []byte(strings.Join(legacyBody1267, "\r") + "\r")}}
	if props {
		streams = append(streams,
			olefixture.Stream{Name: olefixture.StreamSummaryInformation, Data: olefixture.SummaryInformation(map[uint32]string{
				olefixture.PropTitle: "Site inspection", olefixture.PropAuthor: "Priya Raman"})},
			olefixture.Stream{Name: olefixture.StreamDocSummaryInformation, Data: olefixture.DocSummaryInformationWithVectors(
				map[uint32]string{olefixture.PropCompany: "Northwind Facilities Ltd"}, nil)},
		)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, olefixture.MustBuild(streams), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The sections of a legacy file: the property block is metadata, the recovered text is body, and the
// sections lie where they lie in the text, so the line of every finding is the line it had.
func TestLegacyBodyIsDeclaredAsBodyNotMetadata(t *testing.T) {
	for _, tc := range []struct{ file, stream string }{
		{"report.doc", olefixture.StreamWordDocument},
		{"report.xls", olefixture.StreamWorkbook},
		{"report.ppt", olefixture.StreamPowerPoint},
	} {
		for _, props := range []bool{false, true} {
			name := tc.file
			if props {
				name = "props-" + name
			}
			t.Run(name, func(t *testing.T) {
				path := legacyFile1267(t, tc.file, tc.stream, props)
				got, err := NewOfficeMetadataPreprocessor().Process(path)
				if err != nil || got == nil || !got.Success {
					t.Fatalf("Process: %v", err)
				}
				var body, meta []ContentSection
				for _, s := range got.Sections {
					if s.Kind == SectionKindBody {
						body = append(body, s)
					} else {
						meta = append(meta, s)
					}
				}
				if len(body) != 1 {
					t.Fatalf("%d body sections, want 1: %+v", len(body), got.Sections)
				}
				for _, line := range legacyBody1267 {
					if !strings.Contains(body[0].Text, line) {
						t.Errorf("the body section lacks %q", line)
					}
					for _, m := range meta {
						if strings.Contains(m.Text, line) {
							t.Errorf("a metadata section holds the body line %q", line)
						}
					}
				}
				if props {
					all := ""
					for _, m := range meta {
						all += m.Text
					}
					for _, want := range []string{"Author: Priya Raman", "Company: Northwind Facilities Ltd", "Title: Site inspection"} {
						if !strings.Contains(all, want) {
							t.Errorf("the metadata sections lack the property %q: %q", want, all)
						}
					}
				}
				// Every section is where the text says: its first line is at its offset.
				lines := strings.Split(got.Text, "\n")
				for _, s := range got.Sections {
					if s.Text == "" {
						continue // an empty property block: the router skips it
					}
					first := strings.SplitN(s.Text, "\n", 2)[0]
					if s.LineOffset >= len(lines) || lines[s.LineOffset] != first {
						t.Errorf("section %v at offset %d: text has %q there, section starts %q",
							s.Kind, s.LineOffset, lines[min(s.LineOffset, len(lines)-1)], first)
					}
				}
				// The text is what the reader has always written: the property block, then the
				// label and the lines of the text, one run per line.
				if want := "LegacyBodyText: " + strings.Join(legacyBody1267, "\n"); !strings.Contains(got.Text, want) {
					t.Errorf("the text no longer holds the block %q:\n%s", want, got.Text)
				}
			})
		}
	}
}

// A property whose key sorts after the text's label is written after the text, as before, and is
// still a property: the sections stay in the order and at the lines of the text.
func TestLegacyBodyKeepsAPropertyThatSortsAfterIt(t *testing.T) {
	omp := NewOfficeMetadataPreprocessor()
	md := &meta_extract_officelib.Metadata{
		Author:     "Priya Raman",
		LegacyBody: "Contact the site manager before the visit\nComments\n",
		Properties: map[string]string{
			meta_extract_officelib.LegacyBodyKey: "Contact the site manager before the visit\nComments\n",
			"Alpha":                              "before",
			"Zulu":                               "after",
		},
	}
	head, body, tail := omp.formatOfficeMetadataParts(md)
	if want := "Author: Priya Raman\nAlpha: before\n"; head != want {
		t.Errorf("head %q, want %q", head, want)
	}
	if want := "LegacyBodyText: Contact the site manager before the visit\nComments\n\n"; body != want {
		t.Errorf("body %q, want %q", body, want)
	}
	if want := "Zulu: after\n"; tail != want {
		t.Errorf("tail %q, want %q", tail, want)
	}
	// The same text as the one function that writes it whole.
	if whole := omp.formatOfficeMetadata(md); whole != head+body+tail {
		t.Errorf("the parts joined differ from the text:\n%q\n%q", head+body+tail, whole)
	}
	// A Metadata built with the text in the map only is read the same.
	md.LegacyBody = ""
	if h, b, tl := omp.formatOfficeMetadataParts(md); h != head || b != body || tl != tail {
		t.Errorf("the text held only in Properties is read differently")
	}
}

// A file that holds no text has no body section, and its single metadata section is the whole text.
func TestLegacyFileWithoutTextHasOnlyTheMetadataSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "props.doc")
	data := olefixture.MustBuild([]olefixture.Stream{{Name: olefixture.StreamSummaryInformation,
		Data: olefixture.SummaryInformation(map[uint32]string{olefixture.PropAuthor: "Priya Raman"})}})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := NewOfficeMetadataPreprocessor().Process(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sections) != 1 || got.Sections[0].Kind != SectionKindMetadata || got.Sections[0].Text != got.Text {
		t.Errorf("sections %+v for text %q", got.Sections, got.Text)
	}
}

// The sections of a file with properties on both sides of the text lie at the lines of the text, and
// the section texts joined are the text.
func TestOfficeSectionsWithPropertiesOnBothSidesOfTheText(t *testing.T) {
	head, body, tail := "Author: Priya Raman\nAlpha: before\n", "LegacyBodyText: one\ntwo\n\n", "Zulu: after\n"
	sections := officeSections("office_metadata", "x.doc", head, body, tail)
	if len(sections) != 3 {
		t.Fatalf("%d sections, want 3: %+v", len(sections), sections)
	}
	text := head + body + tail
	lines := strings.Split(text, "\n")
	kinds := []SectionKind{SectionKindMetadata, SectionKindBody, SectionKindMetadata}
	joined := ""
	for i, s := range sections {
		if s.Kind != kinds[i] {
			t.Errorf("section %d is kind %v, want %v", i, s.Kind, kinds[i])
		}
		if first := strings.SplitN(s.Text, "\n", 2)[0]; lines[s.LineOffset] != first {
			t.Errorf("section %d at line %d: the text has %q there, the section starts %q", i, s.LineOffset, lines[s.LineOffset], first)
		}
		joined += s.Text
	}
	if joined != text {
		t.Errorf("the sections joined are %q, the text is %q", joined, text)
	}
}

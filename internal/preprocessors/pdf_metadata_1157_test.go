// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// pdf1157File writes a classic-table PDF with the given extra objects (numbered from 4) and trailer
// entries, and returns its path.
func pdf1157File(t *testing.T, name string, objs []string, trailer string) string {
	t.Helper()
	all := append([]string{
		"<< /Type /Catalog /Pages 2 0 R /Metadata 9 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
	}, objs...)
	var sb strings.Builder
	sb.WriteString("%PDF-1.4\n")
	offs := make([]int, len(all))
	for i, o := range all {
		offs[i] = sb.Len()
		fmt.Fprintf(&sb, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := sb.Len()
	fmt.Fprintf(&sb, "xref\n0 %d\n0000000000 65535 f \n", len(all)+1)
	for _, o := range offs {
		fmt.Fprintf(&sb, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&sb, "trailer\n<< /Size %d /Root 1 0 R %s >>\nstartxref\n%d\n%%%%EOF\n", len(all)+1, trailer, x)
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const pdf1157XMPBody = `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:dc="http://purl.org/dc/elements/1.1/">` +
	`<rdf:Description rdf:about=""><dc:creator><rdf:Seq><rdf:li>%s</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>`

// Info and XMP that name different authors give two Author lines, and the same author gives one.
func TestPDF1157MetadataTextCarriesBothAuthorsOrOne(t *testing.T) {
	for _, tc := range []struct {
		name, xmpAuthor string
		wantAuthorLines int
	}{{"disagree", "Rahul Banerjee", 2}, {"agree", "Maria Hernandez", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			xmp := fmt.Sprintf(pdf1157XMPBody, tc.xmpAuthor)
			path := pdf1157File(t, tc.name+".pdf", []string{
				"<< /Author (Maria Hernandez) /Creator (Microsoft Word) >>", // 4
				"<< /Length 0 >>\nstream\n\nendstream",                      // 5
				"<< >>", "<< >>", "<< >>",                                   // 6 7 8
				fmt.Sprintf("<< /Type /Metadata /Subtype /XML /Length %d >>\nstream\n%s\nendstream", len(xmp), xmp), // 9
			}, "/Info 4 0 R")
			pc, err := NewPDFMetadataPreprocessor().Process(path)
			if err != nil || pc == nil {
				t.Fatalf("Process: %v", err)
			}
			got := strings.Count(pc.Text, "Author: ")
			if got != tc.wantAuthorLines || !strings.Contains(pc.Text, "Author: Maria Hernandez\n") {
				t.Errorf("want %d Author line(s) including Maria Hernandez:\n%s", tc.wantAuthorLines, pc.Text)
			}
			if tc.wantAuthorLines == 2 && !strings.Contains(pc.Text, "Author: Rahul Banerjee\n") {
				t.Errorf("the XMP author is missing:\n%s", pc.Text)
			}
			if pc.ExtractionWarning != "" {
				t.Errorf("unexpected warning %q", pc.ExtractionWarning)
			}
		})
	}
}

// An encrypted file the parser refuses is disclosed as coverage cut short, with no value.
func TestPDF1157UnreadableEncryptedFileCarriesAWarning(t *testing.T) {
	junk := "<" + strings.Repeat("9C", 48) + ">"
	enc := "<< /Filter /Standard /V 5 /R 6 /Length 256 /P -1028 /O <" + strings.Repeat("21", 48) + "> /U <" + strings.Repeat("22", 48) + "> >>"
	path := pdf1157File(t, "enc.pdf", []string{
		"<< /Author " + junk + " /Creator " + junk + " >>", // 4
		"<< >>", "<< >>", "<< >>", "<< >>", // 5..8
		"<< >>", // 9
		enc,     // 10
	}, "/Info 4 0 R /Encrypt 10 0 R /ID [<0102> <0102>]")
	pc, err := NewPDFMetadataPreprocessor().Process(path)
	if err != nil || pc == nil {
		t.Fatalf("Process: %v", err)
	}
	if strings.Contains(pc.Text, "Author") || strings.Contains(pc.Text, "Creator") {
		t.Errorf("ciphertext reached the text:\n%s", pc.Text)
	}
	if !strings.Contains(pc.ExtractionWarning, "pdf metadata may be incomplete") || pc.ExtractionCause != coverage.CauseCutShort {
		t.Errorf("warning %q cause %v", pc.ExtractionWarning, pc.ExtractionCause)
	}
}

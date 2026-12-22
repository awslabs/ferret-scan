// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

// ArchivePreprocessor extracts text from archive members (.zip, .tar,
// .tar.gz/.tgz, .gz) so their contents are scanned like loose files.
//
// Before this, archives were an unsupported type: measured on a zip, a
// tar.gz and a .gz each holding an SSN, an email and a card number, every
// scan reported 0 findings and exit 0 — including under
// --fail-on-incomplete, because an unsupported type is a deliberate skip,
// not a coverage loss. The same bytes uncompressed produced 3 findings.
// An export bundle is exactly where sensitive data concentrates, so the
// container was a blind spot shaped like the highest-value target.
//
// Bounds (a preprocessor takes no context, so it bounds its own work):
// at most maxArchiveEntries members, maxArchiveEntryBytes per member and
// maxArchiveTotalBytes of extracted text per archive, nested archives to
// maxArchiveDepth. Members are read in memory only — nothing is written to
// disk, so member names cannot traverse anywhere. Binary members (NUL byte
// in the sniff window) are skipped silently, as an image inside a bundle is
// not a coverage loss; members skipped for a BUDGET (count, size, depth,
// encryption) set ExtractionWarning with CauseCutShort, so
// --fail-on-incomplete trips instead of reporting a partial scan as clean.
//
// Each member's text is preceded by a header line carrying its name, so a
// sensitive value in a member NAME is scanned too, and each member is
// declared as its own section attributed to "archive -> member".
const (
	maxArchiveEntries    = 1000
	maxArchiveEntryBytes = 10 << 20 // 10 MiB
	maxArchiveTotalBytes = 32 << 20 // 32 MiB
	maxArchiveDepth      = 2
)

// ArchivePreprocessor is the archive member text extractor.
type ArchivePreprocessor struct {
	extValidator *FileExtensionValidator
}

// NewArchivePreprocessor creates the archive preprocessor.
func NewArchivePreprocessor() *ArchivePreprocessor {
	return &ArchivePreprocessor{extValidator: NewFileExtensionValidator()}
}

// GetName returns the preprocessor name.
func (ap *ArchivePreprocessor) GetName() string { return "archive" }

// GetSupportedExtensions returns the archive extensions handled.
func (ap *ArchivePreprocessor) GetSupportedExtensions() []string {
	return []string{".zip", ".tar", ".tgz", ".gz"}
}

// SetObserver accepts the observability component; extraction is bounded
// and payload-free, so there is nothing to log per member.
func (ap *ArchivePreprocessor) SetObserver(observability.Observer) {}

// CanProcess reports whether the path names an archive type this extractor
// handles, per the shared extension validator.
func (ap *ArchivePreprocessor) CanProcess(filePath string) bool {
	return ap.extValidator.IsArchiveFile(filePath)
}

type archiveBudget struct {
	entries   int
	totalText int
	skipped   int // members skipped for a budget/encryption reason
}

type archiveMember struct {
	name string
	text string
}

// Process extracts member text from the archive at filePath.
func (ap *ArchivePreprocessor) Process(filePath string) (*ProcessedContent, error) {
	data, err := os.ReadFile(filepath.Clean(filePath)) // #nosec G304 -- caller-supplied scan target, cleaned above
	if err != nil {
		return nil, err
	}
	budget := &archiveBudget{}
	members, err := extractArchive(data, filepath.Base(filePath), 0, budget)
	if err != nil {
		return nil, err
	}

	var text strings.Builder
	var sections []ContentSection
	lineOffset := 0
	for _, m := range members {
		chunk := "--- archive member: " + m.name + " ---\n" + m.text
		if !strings.HasSuffix(chunk, "\n") {
			chunk += "\n"
		}
		sections = append(sections, ContentSection{
			Name:       "archive",
			Kind:       SectionKindBody,
			SourceFile: filePath + " -> " + m.name,
			Text:       chunk,
			LineOffset: lineOffset,
		})
		lineOffset += strings.Count(chunk, "\n")
		text.WriteString(chunk)
	}

	content := &ProcessedContent{
		OriginalPath:  filePath,
		Filename:      filepath.Base(filePath),
		Text:          text.String(),
		Format:        "archive",
		ProcessorType: "archive",
		Success:       true,
		Sections:      sections,
		Metadata: map[string]interface{}{
			"archive_members_scanned": len(members),
			"archive_members_skipped": budget.skipped,
		},
	}
	content.WordCount = len(strings.Fields(content.Text))
	content.CharCount = len(content.Text)
	content.LineCount = strings.Count(content.Text, "\n")
	if budget.skipped > 0 {
		content.ExtractionWarning = fmt.Sprintf(
			"%d archive member(s) were not examined (entry/size/depth budget or encryption); coverage is partial",
			budget.skipped)
		content.ExtractionCause = coverage.CauseCutShort
	}
	if len(members) == 0 && budget.skipped == 0 {
		content.ExtractionWarning = "archive contained no text members"
		content.ExtractionCause = coverage.CauseNoText
	}
	return content, nil
}

// extractArchive dispatches on the archive kind implied by name. depth is
// the nesting level: 0 for the file the operator named.
func extractArchive(data []byte, name string, depth int, budget *archiveBudget) ([]archiveMember, error) {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(data, depth, budget)
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("not a valid gzip archive: %w", err)
		}
		defer gz.Close()
		return extractTar(gz, depth, budget)
	case strings.HasSuffix(lower, ".tar"):
		return extractTar(bytes.NewReader(data), depth, budget)
	case strings.HasSuffix(lower, ".gz"):
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("not a valid gzip archive: %w", err)
		}
		defer gz.Close()
		memberName := gz.Name
		if memberName == "" {
			memberName = strings.TrimSuffix(name, filepath.Ext(name))
		}
		return readMember(gz, memberName, depth, budget)
	default:
		return nil, fmt.Errorf("unsupported archive type: %s", name)
	}
}

func extractZip(data []byte, depth int, budget *archiveBudget) ([]archiveMember, error) {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("not a valid zip archive: %w", err)
	}
	var out []archiveMember
	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Flags&0x1 != 0 { // encrypted
			budget.skipped++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			budget.skipped++
			continue
		}
		members, err := readMember(rc, f.Name, depth, budget)
		rc.Close()
		if err != nil {
			budget.skipped++
			continue
		}
		out = append(out, members...)
	}
	return out, nil
}

func extractTar(r io.Reader, depth int, budget *archiveBudget) ([]archiveMember, error) {
	tr := tar.NewReader(r)
	var out []archiveMember
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("not a valid tar archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue // directories, links, devices: no member bytes to scan
		}
		members, err := readMember(tr, hdr.Name, depth, budget)
		if err != nil {
			budget.skipped++
			continue
		}
		out = append(out, members...)
	}
}

// readMember reads one member under the budgets and returns it as text, or
// recurses when the member is itself an archive. A nil result with no error
// means the member was binary or over budget (counted in budget.skipped for
// the budget case only).
func readMember(r io.Reader, name string, depth int, budget *archiveBudget) ([]archiveMember, error) {
	if budget.entries >= maxArchiveEntries {
		budget.skipped++
		_, _ = io.Copy(io.Discard, r)
		return nil, nil
	}
	budget.entries++
	data, err := io.ReadAll(io.LimitReader(r, maxArchiveEntryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxArchiveEntryBytes {
		budget.skipped++
		return nil, nil
	}
	if isArchiveName(name) {
		if depth >= maxArchiveDepth {
			budget.skipped++
			return nil, nil
		}
		nested, err := extractArchive(data, path.Base(name), depth+1, budget)
		if err != nil {
			budget.skipped++
			return nil, nil
		}
		for i := range nested {
			nested[i].name = name + " -> " + nested[i].name
		}
		return nested, nil
	}
	if !looksLikeText(data) {
		return nil, nil
	}
	if budget.totalText+len(data) > maxArchiveTotalBytes {
		budget.skipped++
		return nil, nil
	}
	budget.totalText += len(data)
	return []archiveMember{{name: name, text: string(data)}}, nil
}

func isArchiveName(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".zip", ".tar", ".tar.gz", ".tgz", ".gz"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// looksLikeText applies the same first-window NUL test the router's text
// sniff uses: binary members are not text and are not scanned as if they
// were.
func looksLikeText(data []byte) bool {
	window := data
	if len(window) > 512 {
		window = window[:512]
	}
	return !bytes.Contains(window, []byte{0})
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

// ProcessedContent represents content that has been processed by a preprocessor
type ProcessedContent struct {
	// Original file information
	OriginalPath string
	Filename     string

	// Extracted content
	Text string

	// Content metadata
	Format    string
	PageCount int

	// PagesScanned is how many of PageCount pages were actually read, when an extractor bounds its
	// work. Zero means "not applicable, or all of them" — the zero value therefore preserves existing
	// behaviour for every producer that does not set it.
	//
	// It exists because PageCount used to be OVERWRITTEN with the PDF page cap, which destroyed the
	// only record that the document was longer than what was scanned. Keeping the real count and the
	// scanned count separately is what lets the truncation be disclosed (see processPDF) while
	// anything reasoning about the extracted TEXT still divides by the span the text actually covers.
	PagesScanned int
	WordCount    int
	CharCount    int
	LineCount    int
	Paragraphs   int

	// Processing information
	ProcessorType string
	Success       bool
	Error         error

	// ExtractionWarning is a short, payload-free note that extraction SUCCEEDED
	// but produced suspiciously nothing — e.g. a container whose format carries a
	// document body yielded no body text. It is deliberately not an Error: the
	// file was read and whatever was extracted is valid, so the scan continues and
	// the findings stand. It exists because "extracted nothing" and "the document
	// is empty" used to be indistinguishable — both were Success with textLen 0 —
	// which made a skipped document body look like a clean scan.
	ExtractionWarning string

	// ExtractionCause classifies ExtractionWarning, stated by whoever set it.
	//
	// This field exists because the warning is a MIXED channel: the same string field carries "the
	// file parsed but held no document text", "no document body part was found" and "video metadata
	// may be incomplete", which are three different causes with three different remedies. Downstream
	// they all landed in a bucket named EmptyExtractionFiles and were reported as no-text.
	//
	// Measured by feeding the real producer strings to the consumer's classifier: 8 of 14 came back
	// with a cause other than the one the producer meant. Six of those eight came from its default
	// arm and two from a substring matching too eagerly, so the classification could not be fixed by
	// editing patterns — the producer has to say.
	//
	// Zero value is coverage.CauseUnset, so an unset producer keeps the old prose-classified
	// behaviour rather than acquiring a wrong cause silently.
	ExtractionCause coverage.Cause

	// Position mapping information for redaction
	PositionMappings []PositionMapping `json:"position_mappings,omitempty"`

	// Position tracking metadata
	PositionTrackingEnabled bool                   `json:"position_tracking_enabled"`
	PositionConfidence      float64                `json:"position_confidence"`
	PositionMetadata        map[string]interface{} `json:"position_metadata,omitempty"`

	// Additional metadata for embedded media and other extensions
	Metadata map[string]interface{}

	// Sections carries the structure of Text OUT OF BAND: one entry per
	// preprocessor whose output was concatenated into Text, in the same order.
	//
	// It exists because the structure used to be carried IN BAND. The file router
	// flattens every extractor's output into Text with literal "\n\n--- name ---\n"
	// separators, and the content router then re-parsed that text to recover which
	// bytes came from which extractor. Document authors control the text, so they
	// controlled the recovered "structure": a paragraph typed as
	// "--- office_metadata ---" became a section boundary. That is in-band
	// signalling, the same class of defect as SQL injection, and it has the same
	// answer — carry the structure alongside the data instead of re-deriving it
	// from the data.
	//
	// Text stays the flat concatenation, byte for byte, so every existing consumer
	// is unaffected; this field is purely additive. A nil/empty Sections means "no
	// structure was declared", which consumers must treat as "all of Text is
	// document body" — the safe direction, since the document path runs the full
	// validator set and the metadata path runs one field-name scanner.
	Sections []ContentSection
}

// ContentSection describes one contiguous run of ProcessedContent.Text and where
// it came from. Every field is derived from OUR OWN code — the preprocessor's
// GetName() and the router's classification of it — never from the scanned
// document's bytes. That provenance is the entire point: it is what makes a
// section boundary unforgeable by a document author.
type ContentSection struct {
	// Name is the producing preprocessor's GetName(), e.g. "Text Extractor" or
	// "office_metadata". This is the string the flat separator used to spell out.
	Name string

	// Kind is the routing decision: SectionKindBody or SectionKindMetadata.
	Kind SectionKind

	// Type is the metadata preprocessor type ("office_metadata",
	// "image_metadata", ...) for a metadata section, and empty for a body
	// section. It is what the METADATA validator keys its per-preprocessor
	// field rules off.
	Type string

	// SourceFile is the path to attribute findings in this section to. It is the
	// scanned file for a normal section, and the "container.docx -> image1.jpg"
	// form for a section extracted from embedded media.
	SourceFile string

	// Text is this section's bytes. It is a substring of ProcessedContent.Text
	// (Go strings share backing storage, so this is a reference, not a copy).
	Text string

	// LineOffset is the 0-based line index at which Text begins within
	// ProcessedContent.Text, so a finding's line number inside a section can be
	// reported against the whole extracted document.
	LineOffset int

	// Decoding is how the bytes Text was read from were decoded (DecodeText), set by the reader of
	// a text file and nil for every other section. The redactor of a text file writes the copy
	// back in it, so the copy and the scan agree on the encoding of one input: the redactor used to
	// decide again, on the file's first 512 bytes, and a Latin-1 file whose first 512 bytes were
	// ASCII came back as UTF-8 (#1254).
	//
	// It rides on the section because the section is what the file router carries from a
	// preprocessor to the ProcessedContent it returns, field for field. It is the one field here
	// that depends on the scanned bytes, and nothing routes on it: routing reads Kind and Type.
	Decoding *TextDecoding
}

// SectionKind is the routing classification of a ContentSection.
type SectionKind int

const (
	// SectionKindBody is document body text: the full validator set applies.
	SectionKindBody SectionKind = iota
	// SectionKindMetadata is extracted metadata fields: the METADATA validator's
	// per-preprocessor field rules apply. Note this is about LABELLING, not
	// coverage — the document path scans the union of all sections regardless.
	SectionKindMetadata
)

// ClassifySection maps a preprocessor's GetName() to a section Kind and metadata
// Type. It lives next to the metadata_constants.go names it matches, and it is a
// CLOSED switch on the seven names this repo's preprocessors actually return
// (verified against every GetName() implementation) rather than a substring
// search.
//
// A closed switch is the security-relevant part. The name it classifies is our
// own code's constant, so an exact match is always possible; substring matching
// was how the old text-parsing path turned a document paragraph named
// "--- Employee Metadata ---" into a metadata section. Anything unrecognized
// classifies as BODY, which is the fail-closed direction: the document path runs
// the full validator set, so a preprocessor added later without updating this
// switch loses a label, not coverage.
func ClassifySection(preprocessorName string) (SectionKind, string) {
	switch preprocessorName {
	case ProcessorTypeImageMetadata:
		return SectionKindMetadata, ProcessorTypeImageMetadata
	case ProcessorTypePDFMetadata:
		// The METADATA validator keys PDF metadata rules under
		// "document_metadata", not "pdf_metadata" — see the content router's
		// PreprocessorTypeDocumentMetadata. Preserving that remap here keeps the
		// same rule set (and therefore the same findings) selected.
		return SectionKindMetadata, "document_metadata"
	case ProcessorTypeOfficeMetadata:
		return SectionKindMetadata, ProcessorTypeOfficeMetadata
	case ProcessorTypeAudioMetadata:
		return SectionKindMetadata, ProcessorTypeAudioMetadata
	case ProcessorTypeVideoMetadata:
		return SectionKindMetadata, ProcessorTypeVideoMetadata
	default:
		// "Text Extractor", "Plain Text Preprocessor", and anything unknown.
		return SectionKindBody, ""
	}
}

// PositionMapping represents a mapping between extracted text positions and original document positions
type PositionMapping struct {
	// ExtractedPosition is the position in the extracted text
	ExtractedPosition TextPosition `json:"extracted_position"`

	// OriginalPosition is the corresponding position in the original document
	OriginalPosition DocumentPosition `json:"original_position"`

	// ConfidenceScore is the confidence in this position mapping (0.0 to 1.0)
	ConfidenceScore float64 `json:"confidence_score"`

	// Context is surrounding text for verification
	Context string `json:"context,omitempty"`

	// Method describes how this mapping was determined
	Method string `json:"method"`
}

// TextPosition represents a position in extracted text
type TextPosition struct {
	// Line is the line number (1-based)
	Line int `json:"line"`

	// StartChar is the starting character position in the line (0-based)
	StartChar int `json:"start_char"`

	// EndChar is the ending character position in the line (0-based)
	EndChar int `json:"end_char"`

	// AbsoluteOffset is the absolute character offset from the beginning of the text
	AbsoluteOffset int `json:"absolute_offset"`
}

// DocumentPosition represents a position in the original document
type DocumentPosition struct {
	// Page is the page number (1-based, 0 for single-page documents)
	Page int `json:"page"`

	// BoundingBox defines the rectangular area in the document (for PDFs, images, etc.)
	BoundingBox *BoundingBox `json:"bounding_box,omitempty"`

	// TextRun is the text run identifier (for structured documents)
	TextRun int `json:"text_run,omitempty"`

	// CharOffset is the character offset within the original document
	CharOffset int `json:"char_offset"`

	// LineNumber is the line number in the original document (if applicable)
	LineNumber int `json:"line_number,omitempty"`
}

// BoundingBox represents a rectangular area in a document
type BoundingBox struct {
	// X is the left coordinate (normalized 0.0-1.0 or absolute pixels)
	X float64 `json:"x"`

	// Y is the top coordinate (normalized 0.0-1.0 or absolute pixels)
	Y float64 `json:"y"`

	// Width is the width of the box
	Width float64 `json:"width"`

	// Height is the height of the box
	Height float64 `json:"height"`

	// Unit indicates the coordinate system ("normalized", "pixels", "points")
	Unit string `json:"unit,omitempty"`
}

// Preprocessor interface defines methods for preprocessing files
type Preprocessor interface {
	// CanProcess checks if this preprocessor can handle the given file
	CanProcess(filePath string) bool

	// Process extracts content from the file.
	//
	// It takes no context, so extraction cannot be interrupted: a caller's deadline or
	// cancellation (core.ScanFileCtx, pkg/scan.ScanFile, pkg/scan.RedactFileContext) is
	// observed when Process returns, before any validator runs, and the file is then
	// reported "coverage cut short" (#770). A preprocessor bounds its own work instead
	// (size caps, decompression limits, its own timeouts).
	Process(filePath string) (*ProcessedContent, error)

	// GetName returns the name of this preprocessor
	GetName() string

	// GetSupportedExtensions returns the file extensions this preprocessor supports
	GetSupportedExtensions() []string

	// SetObserver sets the observability component
	SetObserver(observer observability.Observer)
}

// AddPositionMapping adds a position mapping to the processed content
func (pc *ProcessedContent) AddPositionMapping(mapping PositionMapping) {
	if pc.PositionMappings == nil {
		pc.PositionMappings = make([]PositionMapping, 0)
	}
	pc.PositionMappings = append(pc.PositionMappings, mapping)
}

// GetPositionMappingsForRange returns position mappings that overlap with the given text range
func (pc *ProcessedContent) GetPositionMappingsForRange(startLine, startChar, endLine, endChar int) []PositionMapping {
	var result []PositionMapping

	for _, mapping := range pc.PositionMappings {
		// Check if the mapping overlaps with the requested range
		if pc.positionOverlaps(mapping.ExtractedPosition, startLine, startChar, endLine, endChar) {
			result = append(result, mapping)
		}
	}

	return result
}

// EnablePositionTracking enables position tracking for this content
func (pc *ProcessedContent) EnablePositionTracking() {
	pc.PositionTrackingEnabled = true
	if pc.PositionMetadata == nil {
		pc.PositionMetadata = make(map[string]interface{})
	}
}

// SetPositionConfidence sets the overall confidence for position mappings
func (pc *ProcessedContent) SetPositionConfidence(confidence float64) {
	pc.PositionConfidence = confidence
}

// AddPositionMetadata adds metadata related to position tracking
func (pc *ProcessedContent) AddPositionMetadata(key string, value interface{}) {
	if pc.PositionMetadata == nil {
		pc.PositionMetadata = make(map[string]interface{})
	}
	pc.PositionMetadata[key] = value
}

// positionOverlaps checks if a position overlaps with a given range
func (pc *ProcessedContent) positionOverlaps(pos TextPosition, startLine, startChar, endLine, endChar int) bool {
	// Single line case
	if startLine == endLine {
		return pos.Line == startLine &&
			pos.EndChar >= startChar &&
			pos.StartChar <= endChar
	}

	// Multi-line case
	if pos.Line < startLine || pos.Line > endLine {
		return false
	}

	if pos.Line == startLine {
		return pos.EndChar >= startChar
	}

	if pos.Line == endLine {
		return pos.StartChar <= endChar
	}

	// Position is on a line between start and end
	return true
}

// CalculateAbsoluteOffset calculates the absolute character offset for a text position
// kept: no production caller; line_mapping_offsets_test.go uses it as the oracle the precomputed
// line offsets must match.
func CalculateAbsoluteOffset(text string, line, charPos int) int {
	if line < 1 {
		return 0
	}

	lines := splitLines(text)
	if line > len(lines) {
		return len(text)
	}

	offset := 0
	// Add lengths of all previous lines (including newlines)
	for i := 0; i < line-1; i++ {
		offset += len(lines[i]) + 1 // +1 for newline character
	}

	// Add character position within the current line
	lineText := lines[line-1]
	if charPos > len(lineText) {
		charPos = len(lineText)
	}
	offset += charPos

	return offset
}

// splitLines splits text into lines, preserving empty lines
func splitLines(text string) []string {
	if text == "" {
		return []string{""}
	}

	var lines []string
	start := 0

	for i, r := range text {
		if r == '\n' {
			lines = append(lines, text[start:i])
			start = i + 1
		}
	}

	// Add the last line if it doesn't end with newline
	if start < len(text) {
		lines = append(lines, text[start:])
	} else if start == len(text) && len(lines) > 0 {
		// Text ends with newline, add empty line
		lines = append(lines, "")
	}

	return lines
}

// scannedPageSpan is how many pages the EXTRACTED text spans: PagesScanned when an extractor bounded
// its work, PageCount otherwise.
//
// A method rather than an inline conditional at the call site, so a second consumer of the extracted
// text cannot pick the wrong one of the two counts. The difference only appears for a truncated
// document, which is exactly when a mistake here is invisible in testing.
func (pc *ProcessedContent) scannedPageSpan() int {
	if pc.PagesScanned > 0 && pc.PagesScanned < pc.PageCount {
		return pc.PagesScanned
	}
	return pc.PageCount
}

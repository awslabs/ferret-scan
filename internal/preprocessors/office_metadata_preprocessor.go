// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/embedded"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	meta_extract_officelib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-officelib"
)

// OfficeMetadataPreprocessor extracts metadata from Office documents
type OfficeMetadataPreprocessor struct {
	*BaseMetadataPreprocessor
}

// ErrRefused is matched (errors.Is) by an error a preprocessor returns when it DECLINED the file by
// its name, not because the bytes failed to parse. The router discloses such a refusal when a
// sibling preprocessor succeeds, because nothing else says that part of the file went unread
// (#1198). An ordinary parse failure does not match it.
var ErrRefused = errors.New("preprocessor refused the file")

// refusedError is err, unchanged in its message, that also matches ErrRefused.
type refusedError struct{ err error }

func (e *refusedError) Error() string        { return e.err.Error() }
func (e *refusedError) Unwrap() error        { return e.err }
func (e *refusedError) Is(target error) bool { return target == ErrRefused }

// isOfficePathRefusal reports whether err is the Office reader's refusal of the path it was given
// (a path that climbs above the working directory, or a URL), as opposed to a failure to read the
// file. The reader returns these as plain errors, so the test is on its two messages;
// TestOfficePathRefusalMatchesTheReader pins them to the reader's own output.
func isOfficePathRefusal(err error) bool {
	m := err.Error()
	return strings.Contains(m, "path traversal attempt detected in:") ||
		strings.Contains(m, "URL schemes not allowed in file paths:")
}

// NewOfficeMetadataPreprocessor creates a new Office metadata preprocessor
func NewOfficeMetadataPreprocessor() *OfficeMetadataPreprocessor {
	return &OfficeMetadataPreprocessor{
		BaseMetadataPreprocessor: NewBaseMetadataPreprocessor("office_metadata", "office_metadata"),
	}
}

// CanProcess checks if this preprocessor can handle the given file
func (omp *OfficeMetadataPreprocessor) CanProcess(filePath string) bool {
	return omp.GetUtilities().ExtensionValidator.IsOfficeFile(filePath)
}

// Process extracts metadata from Office documents
func (omp *OfficeMetadataPreprocessor) Process(filePath string) (*ProcessedContent, error) {
	return omp.ProcessWithRetry(filePath, func() (*ProcessedContent, error) {
		return omp.processOfficeMetadata(filePath)
	})
}

// processOfficeMetadata extracts metadata from Office documents with comprehensive error handling
func (omp *OfficeMetadataPreprocessor) processOfficeMetadata(filePath string) (*ProcessedContent, error) {
	// Extract metadata using the Office library
	meta, err := meta_extract_officelib.ExtractMetadata(filePath)
	if err != nil {
		if isOfficePathRefusal(err) {
			err = &refusedError{err: err}
		}
		return omp.BuildErrorContent(filePath, "office_metadata",
			fmt.Errorf("failed to extract Office metadata: %w", err)), err
	}

	// Log file system information for observability (excluded from validator content)
	omp.LogFileSystemInfo(meta.Filename, meta.FileSize, meta.MimeType)

	// Convert Office metadata to text format for validation. A legacy file's own text sits inside
	// the block at its sorted place; it is the document's text, not a property, so it is split out
	// and declared as body below (#1267). The three parts joined are the text this reader has
	// always written, byte for byte, so every other check sees the same text and line numbers.
	head, legacyBody, tail := omp.formatOfficeMetadataParts(meta)
	text := head + legacyBody + tail

	// Process embedded media through router if available
	embeddedText, embeddedSections, embeddedWarnings := omp.processEmbeddedMedia(filePath)

	// Declare this extractor's own structure out of band. The container's own
	// property block is one office_metadata section; each embedded item is its own
	// section carrying the rule set of whichever extractor read it (a .wav's
	// "Artist:" field is on the audio list, not the office one).
	//
	// Built here rather than in the router because only this function knows the
	// split point: the router sees one opaque string from this preprocessor.
	sections := officeSections(omp.GetName(), filePath, head, legacyBody, tail)
	if embeddedText != "" {
		// The embedded sections were anchored relative to embeddedText, which is
		// appended after the property block.
		shift := strings.Count(text, "\n")
		for _, s := range embeddedSections {
			s.LineOffset += shift
			sections = append(sections, s)
		}
		text += embeddedText
	}

	// Log successful processing
	omp.LogSuccessfulProcessing(meta.Filename, meta.FileSize, meta.MimeType)

	content := omp.BuildSuccessContent(filePath, text, "office_metadata", meta.PageCount)

	// Surface embedded items we declined to descend into.
	//
	// ExtractionWarning is the channel that survives FileRouter's combine step -- it is
	// gathered regardless of a preprocessor's error, unlike Error itself. Hitting the
	// nesting bound means that item's content was never examined, so it has to reach
	// the operator; a bound that truncates silently just relocates the gap it was added
	// to close (#297).
	if len(embeddedWarnings) > 0 {
		if content.ExtractionWarning != "" {
			content.ExtractionWarning += "; "
		}
		content.ExtractionWarning += strings.Join(embeddedWarnings, "; ")
	}
	content.Sections = sections
	return content, nil
}

// officeSections declares the structure of the property block: the properties before the text of a
// legacy file are metadata, the text is body, and the properties after it are metadata again. Each
// section carries the line of the text where it starts. A file that holds no text is one metadata
// section.
func officeSections(name, filePath, head, legacyBody, tail string) []ContentSection {
	metadata := func(text string, line int) ContentSection {
		return ContentSection{
			Name:       name,
			Kind:       SectionKindMetadata,
			Type:       ProcessorTypeOfficeMetadata,
			SourceFile: filePath,
			Text:       text,
			LineOffset: line,
		}
	}
	if legacyBody == "" {
		return []ContentSection{metadata(head+tail, 0)}
	}
	// The recovered text of a legacy file: scanned by every check but read by the METADATA check as
	// nothing. The check reads a line as a field when it holds a field word anywhere, so a sentence
	// gave MANAGER_INFO 90 and a heading gave DOCUMENT_COMMENTS 90 (#1267).
	bodyLine := strings.Count(head, "\n")
	sections := []ContentSection{
		metadata(head, 0),
		{
			Name:       name,
			Kind:       SectionKindBody,
			SourceFile: filePath,
			Text:       legacyBody,
			LineOffset: bodyLine,
		},
	}
	if tail != "" {
		// A property whose name sorts after the body's label: still a property.
		sections = append(sections, metadata(tail, bodyLine+strings.Count(legacyBody, "\n")))
	}
	return sections
}

// formatOfficeMetadata formats Office metadata into text format for validation
func (omp *OfficeMetadataPreprocessor) formatOfficeMetadata(meta *meta_extract_officelib.Metadata) string {
	head, body, tail := omp.formatOfficeMetadataParts(meta)
	return head + body + tail
}

// formatOfficeMetadataParts renders the same text as formatOfficeMetadata in three parts: what comes
// before the text of a legacy file, that text as the line block "LegacyBodyText: ..." (empty for any
// other file), and what comes after it. The extra properties are written in sorted key order and the
// text has its place among them, so a property whose key sorts after "LegacyBodyText" is in the third
// part.
func (omp *OfficeMetadataPreprocessor) formatOfficeMetadataParts(meta *meta_extract_officelib.Metadata) (head, body, tail string) {
	formatter := omp.GetUtilities().Formatter
	var result strings.Builder

	// Document properties
	result.WriteString(formatter.FormatMetadataField("Title", meta.Title))
	result.WriteString(formatter.FormatMetadataField("Subject", meta.Subject))
	result.WriteString(formatter.FormatMetadataField("Author", meta.Author))

	// Only include Creator if it's different from Author
	if meta.Creator != "" && meta.Creator != meta.Author {
		result.WriteString(formatter.FormatMetadataField("Creator", meta.Creator))
	}

	result.WriteString(formatter.FormatMetadataField("Description", meta.Description))
	result.WriteString(formatter.FormatMetadataField("Keywords", meta.Keywords))
	result.WriteString(formatter.FormatMetadataField("Category", meta.Category))
	result.WriteString(formatter.FormatMetadataField("Application", meta.Application))
	result.WriteString(formatter.FormatMetadataField("ApplicationVersion", meta.AppVersion))
	result.WriteString(formatter.FormatMetadataField("Company", meta.Company))
	result.WriteString(formatter.FormatMetadataField("LastModifiedBy", meta.LastModifiedBy))
	result.WriteString(formatter.FormatMetadataField("Manager", meta.Manager))
	result.WriteString(formatter.FormatMetadataField("Comments", meta.Comments))
	result.WriteString(formatter.FormatMetadataField("ContentStatus", meta.ContentStatus))
	result.WriteString(formatter.FormatMetadataField("Identifier", meta.Identifier))
	result.WriteString(formatter.FormatMetadataField("Language", meta.Language))
	result.WriteString(formatter.FormatMetadataField("Revision", meta.Revision))

	// HIGH-RISK FIELDS: Template path (critical for security analysis)
	result.WriteString(formatter.FormatMetadataField("Template", meta.Template))

	// Dates
	result.WriteString(formatter.FormatDateField("CreationDate", meta.Created))
	result.WriteString(formatter.FormatDateField("ModificationDate", meta.Modified))

	// Document statistics
	result.WriteString(formatter.FormatNumericField("PageCount", meta.PageCount))
	result.WriteString(formatter.FormatNumericField("WordCount", meta.WordCount))
	result.WriteString(formatter.FormatNumericField("CharacterCount", meta.CharCount))

	// HIGH-RISK FIELDS: Enhanced metadata fields
	if meta.TotalEditTime != "" {
		result.WriteString(formatter.FormatMetadataField("TotalEditTime", meta.TotalEditTime))
	}
	if meta.HiddenSlides > 0 {
		result.WriteString(formatter.FormatNumericField("HiddenSlides", meta.HiddenSlides))
	}
	if meta.HyperlinksChanged {
		result.WriteString(formatter.FormatMetadataField("HyperlinksChanged", "true"))
	}
	if meta.SharedDocument {
		result.WriteString(formatter.FormatMetadataField("SharedDocument", "true"))
	}

	// HIGH-RISK FIELDS: Custom properties (critical organizational metadata)
	if len(meta.CustomProps) > 0 {
		result.WriteString("\n--- Custom Properties ---\n")
		// Sorted, not map order: see FormatPropertiesMap. Purview/SharePoint
		// labelled documents carry a dozen-plus sibling keys here, so a random
		// permutation moves every line below this block.
		customKeys := make([]string, 0, len(meta.CustomProps))
		for key := range meta.CustomProps {
			customKeys = append(customKeys, key)
		}
		sort.Strings(customKeys)
		for _, key := range customKeys {
			result.WriteString(formatCustomProperty(formatter, key, meta.CustomProps[key]))
		}
	}

	// Additional properties (excluding already displayed ones)
	excludeKeys := []string{"CreationDate", "ModificationDate", "Template"}
	legacyText := meta.LegacyBody
	before := make(map[string]string, len(meta.Properties))
	after := make(map[string]string)
	for key, value := range meta.Properties {
		switch {
		case key == meta_extract_officelib.LegacyBodyKey:
			if legacyText == "" {
				legacyText = value // a Metadata built by hand, with the text in the map only
			}
		case key < meta_extract_officelib.LegacyBodyKey:
			before[key] = value
		default:
			after[key] = value
		}
	}
	result.WriteString(formatter.FormatPropertiesMap(before, excludeKeys))
	head = result.String()
	body = formatter.FormatMetadataField(meta_extract_officelib.LegacyBodyKey, legacyText)
	tail = formatter.FormatPropertiesMap(after, excludeKeys)
	return head, body, tail
}

// customNameColon stands for a colon in a custom property's name: U+A789 MODIFIER LETTER COLON, which
// reads as a colon.
//
// The METADATA check reads a line as "Name: value" and splits it at its FIRST colon, so a property named
// "Records:Owner" was read as the field "Custom_Records" holding "Owner: Tobias Achterberg". That text is
// in no part of the file: nothing replaced it, the residue guard looked for the same text, and the copy
// was written with the value in it (#1262). A colon in the value is harmless, because the first colon is
// then the one this file writes. Replacing the name's colons here, where the line is written, keeps the
// check unchanged and leaves the name readable in the report (custom_property_name, full_field). The
// reader still holds the real name; only the line the checks read carries the stand-in.
const customNameColon = "\uA789"

// customNameReplacer writes a custom property's name for the line the checks read: a colon as
// customNameColon, and a line break as a space, since a name holding one would put the rest of the name
// and the value on a line of their own, read without the Custom_ label.
var customNameReplacer = strings.NewReplacer(":", customNameColon, "\r\n", " ", "\r", " ", "\n", " ")

// formatCustomProperty renders one custom property as the lines the METADATA check reads, each
// "Custom_<name>: <value>".
//
// A value with a line break, or the elements of a vt:vector, is written one labelled line per line of
// value. The check decides a line is a custom property by its label, so an unlabelled second line was
// read as a field of its own or as prose, and left in the copy unless another check reported something
// in it. Each line keeps its place: a blank line of the value stays blank, so every line below the block
// keeps the number it had.
func formatCustomProperty(formatter *MetadataFormatter, name, value string) string {
	label := "Custom_" + customNameReplacer.Replace(name)
	if !strings.Contains(value, "\n") {
		return formatter.FormatMetadataField(label, value)
	}
	var out strings.Builder
	for _, line := range strings.Split(value, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			out.WriteString("\n")
			continue
		}
		out.WriteString(formatter.FormatMetadataField(label, line))
	}
	return out.String()
}

// processEmbeddedMedia processes embedded media through router integration,
// returning the text to append and the out-of-band sections describing it.
func (omp *OfficeMetadataPreprocessor) processEmbeddedMedia(filePath string) (string, []ContentSection, []string) {
	// Refuse BEFORE materialising anything, when the router could not descend anyway.
	//
	// MaxEmbeddedDepth is enforced in ProcessEmbedded, which runs only after every part
	// has been inflated and written to a temp file — so at the bound the deepest level's
	// bytes were written and then immediately thrown away. On the 4-level fixture that
	// was the single largest contributor to the 720MB of temp a 205KB document produced.
	// Asking first costs one map lookup.
	//
	// Disclosed once for the container rather than once per part: the parts have not been
	// enumerated yet, and naming them would mean doing the work this guard exists to
	// avoid. It reaches the same ExtractionWarning channel, so --fail-on-incomplete still
	// sees it.
	if omp.router != nil && omp.router.EmbeddedDepthOf(filePath) >= embedded.MaxDepth {
		return "", nil, []string{fmt.Sprintf(
			"embedded parts of %q were not examined: container nesting limit (%d) reached",
			filepath.Base(filePath), embedded.MaxDepth)}
	}

	// The whole-traversal budget this file belongs to, nil at top level only if the
	// router is absent. Every part materialised below is charged against it, so a
	// container that fans out into sixty children cannot draw sixty fresh allowances.
	var traversal *embedded.Budget
	if omp.router != nil {
		traversal = omp.router.EmbeddedBudget(filePath)
	}

	// Extract embedded media for processing
	embeddedMedia, notExamined, err := meta_extract_officelib.ExtractEmbeddedMediaForProcessing(filePath, traversal)
	if err != nil {
		// The only error here is "this file is not a ZIP", and processOfficeMetadata has
		// already called ExtractMetadata on the same path, which opens the same archive and
		// returns an error content for exactly that case. So the file is reported as
		// unparseable through its own channel and there is nothing left to disclose here.
		return "", nil, nil
	}
	// A part that could not be extracted is disclosed even when NOTHING extracted.
	//
	// The early return used to cover len(embeddedMedia) == 0 as well, which threw the
	// notes away in precisely the case that matters most: a document whose only embedded
	// part is the one refused for size leaves an empty media slice, so the refusal was
	// dropped one line after being detected. Measured before this: 0 findings, exit 0,
	// exit 0 again under --fail-on-incomplete, nothing on stderr, while the same inner
	// document under the cap reported its SSN at HIGH 100. See #374.
	if len(embeddedMedia) == 0 {
		return "", nil, notExamined
	}

	// Ensure cleanup of temporary files
	defer meta_extract_officelib.CleanupEmbeddedMedia(embeddedMedia)

	// Convert to base preprocessor format
	baseEmbeddedMedia := make([]EmbeddedMedia, len(embeddedMedia))
	for i, media := range embeddedMedia {
		baseEmbeddedMedia[i] = EmbeddedMedia{
			OriginalName: media.OriginalName,
			TempFilePath: media.TempFilePath,
			MediaType:    media.MediaType,
		}
	}

	// Process through base preprocessor's embedded media handler
	text, sections, warnings := omp.ProcessEmbeddedMedia(filePath, baseEmbeddedMedia)

	// Extraction refusals first, then the descent's own warnings. Both are the same kind
	// of statement — "this item's content was not examined" — and they are joined by the
	// caller into one ExtractionWarning, so ordering them puts the parts that never
	// reached the router ahead of the ones that reached it and were declined.
	return text, sections, append(notExamined, warnings...)
}

// GetSupportedExtensions returns the file extensions this preprocessor supports
func (omp *OfficeMetadataPreprocessor) GetSupportedExtensions() []string {
	return omp.GetUtilities().ExtensionValidator.GetOfficeExtensions()
}

// SetObserver sets the observability component
func (omp *OfficeMetadataPreprocessor) SetObserver(observer observability.Observer) {
	omp.BaseMetadataPreprocessor.SetObserver(observer)
}

// SetRouter sets the router instance for reprocessing embedded media
func (omp *OfficeMetadataPreprocessor) SetRouter(router RouterInterface) {
	omp.BaseMetadataPreprocessor.SetRouter(router)
}

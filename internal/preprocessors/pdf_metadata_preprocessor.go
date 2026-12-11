// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"github.com/awslabs/ferret-scan/v2/internal/embedded"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	metaextractpdflib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-pdflib"
)

// PDFMetadataPreprocessor extracts metadata from PDF documents
type PDFMetadataPreprocessor struct {
	*BaseMetadataPreprocessor
}

// NewPDFMetadataPreprocessor creates a new PDF metadata preprocessor
func NewPDFMetadataPreprocessor() *PDFMetadataPreprocessor {
	return &PDFMetadataPreprocessor{
		BaseMetadataPreprocessor: NewBaseMetadataPreprocessor("pdf_metadata", "pdf_metadata"),
	}
}

// CanProcess checks if this preprocessor can handle the given file
func (pmp *PDFMetadataPreprocessor) CanProcess(filePath string) bool {
	return pmp.GetUtilities().ExtensionValidator.IsPDFFile(filePath)
}

// Process extracts metadata from the PDF file
func (pmp *PDFMetadataPreprocessor) Process(filePath string) (*ProcessedContent, error) {
	return pmp.ProcessWithRetry(filePath, func() (*ProcessedContent, error) {
		return pmp.processPDFMetadata(filePath)
	})
}

// processPDFMetadata extracts metadata from PDF documents with comprehensive error handling
func (pmp *PDFMetadataPreprocessor) processPDFMetadata(filePath string) (*ProcessedContent, error) {
	// Validate file size before processing (using standard document limits, not video limits)
	if err := pmp.ValidateFileSize(filePath, false); err != nil {
		return pmp.HandleError(filePath, "pdf", err), err
	}

	// Create processing context with timeout
	ctx, cancel := pmp.CreateProcessingContext()
	defer cancel()

	// Extract metadata using the PDF library with context monitoring
	meta, err := pmp.extractPDFMetadataWithContext(ctx, filePath)
	if err != nil {
		// Check if this is an encrypted PDF error - attempt graceful degradation
		if mediaErr, ok := err.(*MediaProcessingError); ok &&
			mediaErr.GetErrorType() == ErrorTypeFileCorrupted &&
			strings.Contains(strings.ToLower(mediaErr.Message), "encrypted") {

			// For encrypted PDFs, try to extract basic file information
			if basicMeta := pmp.extractBasicPDFInfo(filePath); basicMeta != nil {
				pmp.LogDebugInfo("Extracted basic metadata from encrypted PDF")
				text := pmp.buildPDFMetadataText(basicMeta)
				return pmp.BuildSuccessContent(filePath, text, "pdf_metadata", basicMeta.PageCount), nil
			}
		}

		return pmp.HandleError(filePath, "pdf", fmt.Errorf("failed to extract PDF metadata: %w", err)), err
	}

	// Log file system information for observability (excluded from validator content)
	pmp.LogFileSystemInfo(meta.Filename, meta.FileSize, meta.MimeType)

	// Convert PDF metadata to text format for validation using shared utilities
	text := pmp.buildPDFMetadataText(meta)

	// The pictures the PDF stores, read as embedded parts (#1197). Their sections are declared only
	// when a picture was read, so a PDF without one reaches the router exactly as before.
	pictureText, pictureSections, pictureNotes := pmp.processPictures(ctx, filePath)
	var sections []ContentSection
	if pictureText != "" {
		kind, metaType := ClassifySection(pmp.GetName())
		sections = append(sections, ContentSection{
			Name: pmp.GetName(), Kind: kind, Type: metaType, SourceFile: filePath, Text: text,
		})
		// The picture sections were anchored relative to pictureText, which follows the document
		// information block.
		shift := strings.Count(text, "\n")
		for _, s := range pictureSections {
			s.LineOffset += shift
			sections = append(sections, s)
		}
		text += pictureText
	}

	// Log successful processing
	pmp.LogSuccessfulProcessing(meta.Filename, meta.FileSize, meta.MimeType)

	// Build successful content using shared utilities
	content := pmp.BuildSuccessContent(filePath, text, "pdf_metadata", meta.PageCount)

	// Carry a payload-free note when part of the document information could not be read (an
	// encrypted file that would not open, an XMP packet cut at its limit). Extraction succeeded and
	// produced findings, so this is a warning and not an error; the cause is "cut short" because some
	// of the file was read (#1157).
	if content != nil && meta.ExtractionWarning != "" {
		content.ExtractionWarning = meta.ExtractionWarning
		content.ExtractionCause = coverage.CauseCutShort
	}
	// A picture holding metadata that a limit kept out is the same kind of statement: the file was
	// read, part of it was not.
	if content != nil && len(pictureNotes) > 0 {
		if content.ExtractionWarning != "" {
			content.ExtractionWarning += "; "
		}
		content.ExtractionWarning += strings.Join(pictureNotes, "; ")
		content.ExtractionCause = coverage.CauseCutShort
	}
	if content != nil && len(sections) > 0 {
		content.Sections = sections
	}
	return content, nil
}

// processPictures hands every JPEG picture the PDF stores to the router as an embedded part, the way
// the Office preprocessor hands over the parts under word/media/, and returns the text to append, the
// sections describing it and the notes for pictures a limit kept from being examined.
//
// The bounds are the Office reader's (see metaextractpdflib.ExtractPicturesForProcessing). At the
// nesting limit nothing is written, since the router would refuse every part, and only pictures
// holding metadata are named.
func (pmp *PDFMetadataPreprocessor) processPictures(ctx context.Context, filePath string) (string, []ContentSection, []string) {
	if pmp.router == nil {
		// A direct caller with no router has nowhere to send a picture.
		return "", nil, nil
	}
	atDepthLimit := pmp.router.EmbeddedDepthOf(filePath) >= embedded.MaxDepth
	pictures, notes, err := metaextractpdflib.ExtractPicturesForProcessing(ctx, filePath,
		pmp.router.EmbeddedBudget(filePath), atDepthLimit)
	if err != nil || len(pictures) == 0 {
		// err means the file could not be read again; ExtractMetadata just read it, and a file that
		// vanished in between is reported through that path.
		return "", nil, notes
	}
	defer metaextractpdflib.CleanupPictures(pictures)

	media := make([]EmbeddedMedia, len(pictures))
	for i, p := range pictures {
		media[i] = EmbeddedMedia{OriginalName: p.OriginalName, TempFilePath: p.TempFilePath, MediaType: "image"}
	}
	text, sections, warnings := pmp.ProcessEmbeddedMedia(filePath, media)
	return text, sections, append(notes, warnings...)
}

// extractPDFMetadataWithContext extracts PDF metadata with context monitoring for timeout handling
func (pmp *PDFMetadataPreprocessor) extractPDFMetadataWithContext(ctx context.Context, filePath string) (*metaextractpdflib.Metadata, error) {
	// Channel to receive the result
	type result struct {
		meta *metaextractpdflib.Metadata
		err  error
	}
	resultChan := make(chan result, 1)

	// Run extraction in a goroutine
	go func() {
		// A panic here would kill the PROCESS. Same reasoning as the page goroutine in
		// text-extract-pdftextlib: a Go panic does not cross a goroutine boundary, the PDF
		// library is known to panic on malformed input, and `resultChan` is buffered (cap 1)
		// so the send from this defer cannot block after a ctx timeout.
		defer func() {
			if r := recover(); r != nil {
				resultChan <- result{meta: nil,
					err: fmt.Errorf("pdf metadata extraction panicked: %v", r)}
			}
		}()

		meta, err := metaextractpdflib.ExtractMetadata(filePath)

		// Handle PDF-specific errors with enhanced error classification
		if err != nil {
			err = pmp.handlePDFSpecificErrors(err, filePath)
		}

		resultChan <- result{meta: meta, err: err}
	}()

	// Wait for either completion or context cancellation
	select {
	case res := <-resultChan:
		return res.meta, res.err
	case <-ctx.Done():
		return nil, pmp.handleContextError(ctx.Err(), filePath)
	}
}

// handleContextError handles context-related errors (timeout, cancellation)
func (pmp *PDFMetadataPreprocessor) handleContextError(err error, filePath string) error {
	switch err {
	case context.DeadlineExceeded:
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeTimeout,
			"PDF metadata extraction timed out", err)
	case context.Canceled:
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeCancelled,
			"PDF metadata extraction was cancelled", err)
	default:
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeUnknown,
			"PDF metadata extraction context error", err)
	}
}

// handlePDFSpecificErrors handles PDF-specific error scenarios with graceful degradation
func (pmp *PDFMetadataPreprocessor) handlePDFSpecificErrors(err error, filePath string) error {
	errStr := strings.ToLower(err.Error())

	// Handle encrypted PDF scenarios
	if strings.Contains(errStr, "encrypted") || strings.Contains(errStr, "password") {
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeFileCorrupted,
			"PDF is encrypted or password-protected - limited metadata extraction available", err).
			WithContext("suggestion", "Encrypted PDFs may have limited metadata available")
	}

	// Handle corrupted PDF structure
	if strings.Contains(errStr, "corrupted") || strings.Contains(errStr, "malformed") ||
		strings.Contains(errStr, "invalid pdf") || strings.Contains(errStr, "not a valid pdf") {
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeFormatCorrupted,
			"PDF structure appears to be corrupted or malformed", err).
			WithContext("suggestion", "File may be corrupted or not a valid PDF")
	}

	// Handle parsing failures
	if strings.Contains(errStr, "failed to parse") || strings.Contains(errStr, "parsing failed") {
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeParsingFailed,
			"PDF metadata structure could not be parsed", err).
			WithContext("suggestion", "PDF metadata may be in an unsupported format")
	}

	// Handle extraction failures
	if strings.Contains(errStr, "failed to extract") || strings.Contains(errStr, "extraction failed") {
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeExtractionFailed,
			"PDF metadata extraction encountered an error", err).
			WithContext("suggestion", "Some PDF metadata may be inaccessible")
	}

	// Handle file access issues
	if strings.Contains(errStr, "no such file") || strings.Contains(errStr, "permission denied") {
		return NewMediaProcessingError(filePath, "pdf", ErrorTypeFileAccess,
			"Cannot access PDF file", err).
			WithContext("suggestion", "Check file permissions and path")
	}

	// Default to extraction failed for unknown PDF errors
	return NewMediaProcessingError(filePath, "pdf", ErrorTypeExtractionFailed,
		"PDF metadata extraction failed", err)
}

// buildPDFMetadataText converts PDF metadata to text format using shared utilities
func (pmp *PDFMetadataPreprocessor) buildPDFMetadataText(meta *metaextractpdflib.Metadata) string {
	var metadataText strings.Builder
	formatter := pmp.GetUtilities().Formatter

	// Skip file system information - only include object metadata
	metadataText.WriteString(formatter.FormatMetadataField("PDFVersion", meta.Version))

	// Encryption status
	metadataText.WriteString(formatter.FormatBooleanField("Encrypted", meta.Encrypted))

	// Document properties
	// A value the XMP packet gives a field that the Info dictionary filled differently follows the
	// field as one more line with the same label, so both are reported.
	writeField := func(label, value string) {
		metadataText.WriteString(formatter.FormatMetadataField(label, value))
		for _, extra := range meta.ExtraValues[label] {
			metadataText.WriteString(formatter.FormatMetadataField(label, extra))
		}
	}
	writeField("Title", meta.Title)
	writeField("Author", meta.Author)
	writeField("Subject", meta.Subject)
	writeField("Keywords", meta.Keywords)
	writeField("Creator", meta.Creator)

	// Producer field with debug logging. The value is document metadata that the
	// metadata validator scans (Producer strings carry internal tool and host
	// names), so log only its length (BSC4).
	if meta.Producer != "" {
		writeField("Producer", meta.Producer)
		pmp.LogDebugInfo(fmt.Sprintf("Adding Producer to metadata content: [HIDDEN] (len=%d)", len(meta.Producer)))
	}

	// Dates
	metadataText.WriteString(formatter.FormatDateField("CreationDate", meta.CreatedDate))
	metadataText.WriteString(formatter.FormatDateField("ModificationDate", meta.ModDate))

	// Page count
	metadataText.WriteString(formatter.FormatNumericField("PageCount", meta.PageCount))

	// Additional properties (excluding already displayed dates)
	excludeKeys := []string{"CreationDate", "ModificationDate"}
	metadataText.WriteString(formatter.FormatPropertiesMap(meta.Properties, excludeKeys))

	return metadataText.String()
}

// GetSupportedExtensions returns the file extensions this preprocessor supports
func (pmp *PDFMetadataPreprocessor) GetSupportedExtensions() []string {
	return pmp.GetUtilities().ExtensionValidator.GetPDFExtensions()
}

// SetObserver sets the observability component
func (pmp *PDFMetadataPreprocessor) SetObserver(observer observability.Observer) {
	pmp.BaseMetadataPreprocessor.SetObserver(observer)
}

// SetRouter sets the router instance for reprocessing embedded media
func (pmp *PDFMetadataPreprocessor) SetRouter(router RouterInterface) {
	pmp.BaseMetadataPreprocessor.SetRouter(router)
}

// extractBasicPDFInfo attempts to extract basic file information from encrypted or problematic PDFs
func (pmp *PDFMetadataPreprocessor) extractBasicPDFInfo(filePath string) *metaextractpdflib.Metadata {
	// Get basic file information
	fileInfo, err := os.Stat(filePath)
	if err != nil {
		return nil
	}

	// Create minimal metadata with file system information
	metadata := &metaextractpdflib.Metadata{
		Filename:   filepath.Base(filePath),
		FileSize:   fileInfo.Size(),
		ModTime:    fileInfo.ModTime(),
		MimeType:   "application/pdf",
		Version:    "Unknown",
		Encrypted:  true, // Assume encrypted if we can't read metadata
		PageCount:  0,    // Unknown for encrypted files
		Properties: make(map[string]string),
	}

	// Add a note about encryption
	metadata.Properties["EncryptionNote"] = "Limited metadata available due to encryption"

	return metadata
}

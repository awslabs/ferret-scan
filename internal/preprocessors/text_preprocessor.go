// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"

	"github.com/awslabs/ferret-scan/v2/internal/observability"
	textextractofficetextlib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/text-extractors/text-extract-officetextlib"
	textextractpdftextlib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/text-extractors/text-extract-pdftextlib"
	textextractrtftextlib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/text-extractors/text-extract-rtftextlib"
	textextractsvgtextlib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/text-extractors/text-extract-svgtextlib"
)

// TextPreprocessor handles text extraction from various document formats
type TextPreprocessor struct {
	name                string
	supportedExtensions []string
	observer            observability.Observer
}

// NewTextPreprocessor creates a new text preprocessor
func NewTextPreprocessor() *TextPreprocessor {
	return &TextPreprocessor{
		name: "Text Extractor",
		supportedExtensions: []string{
			".pdf",
			".docx", ".xlsx", ".pptx",
			".docm", ".xlsm", ".pptm",
			".odt", ".ods", ".odp",
			// ODF templates: the same packages with a template media type (#528).
			".ott", ".ots", ".otp",
			// SVG. Claimed by NAME here so the geometry never reaches a validator.
			//
			// An .svg sniffs as text, so before this the plaintext preprocessor claimed
			// it and handed the whole document over -- coordinates included. Measured at
			// 9046dae on a 75KB SVG of integer-coordinate glyph paths: 1,313 findings, 1,143
			// of them PHONE (122 HIGH), all path data. The response had been to exclude
			// embedded .svg parts entirely (embedded.SkipTextPipeline), which made an SVG
			// carrying PII in its <text> nodes a silent miss: the same drawing reported 4
			// findings standalone and 0 when embedded in a .docx, exit 0, nothing on
			// stderr even under --fail-on-incomplete, and no redacted copy written.
			//
			// Routing it here instead sends it to textextractsvgtextlib, which collects
			// only prose-bearing nodes and attributes. See processSVG (#314).
			".svg",
			// RTF. Claimed by NAME here so the control words never reach a validator.
			//
			// An .rtf is ASCII markup, so before this the plaintext preprocessor claimed it and
			// handed the whole document over. That is not a cosmetic mismatch: a real producer
			// splits a value across formatting runs. Measured at f91ad60 on macOS `textutil`
			// output — the TextEdit and Pages engine — holding an SSN and a card number:
			//
			//	real.rtf  0 findings          <- reported as scanned and clean
			//	real.txt  2 findings          <- identical content, decoded
			//	exit 0 even with --fail-on-incomplete
			//
			// because the bytes reaching the validators are `452-11-\f1\b 9384`. By the sink
			// rule that is a disclosure, not just a miss: an unreported value is never handed to
			// the redactor, so it stays cleartext in a file the operator was told was fine.
			//
			// Routing it here sends it to textextractrtftextlib, which emits character data from
			// document destinations only and skips \pict, \fonttbl, \info and every
			// specification-ignorable \* destination wholesale. See processRTF (#421).
			".rtf",
		},
	}
}

// SetObserver sets the observability component
func (tp *TextPreprocessor) SetObserver(observer observability.Observer) {
	tp.observer = observer
}

// GetName returns the name of this preprocessor
func (tp *TextPreprocessor) GetName() string {
	return tp.name
}

// GetSupportedExtensions returns the file extensions this preprocessor supports
func (tp *TextPreprocessor) GetSupportedExtensions() []string {
	return tp.supportedExtensions
}

// CanProcess checks if this preprocessor can handle the given file
func (tp *TextPreprocessor) CanProcess(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))

	for _, supportedExt := range tp.supportedExtensions {
		if ext == supportedExt {
			return true
		}
	}

	return false
}

// Process extracts text content from the file
func (tp *TextPreprocessor) Process(filePath string) (*ProcessedContent, error) {
	var finishTiming func(bool, map[string]interface{})
	var finishStep func(bool, string)
	if tp.observer != nil {
		finishTiming = tp.observer.StartTiming("text_preprocessor", "process_file", filePath)
		if tp.observer.Debug() != nil {
			finishStep = tp.observer.Debug().StartStep("text_preprocessor", "process_file", filePath)
		}
	}

	ext := strings.ToLower(filepath.Ext(filePath))

	content := &ProcessedContent{
		OriginalPath:  filePath,
		Filename:      filepath.Base(filePath),
		ProcessorType: tp.name,
		Success:       false,
	}

	var result *ProcessedContent
	var err error

	switch ext {
	case ".pdf":
		result, err = tp.processPDF(filePath, content)
	case ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
		".odt", ".ods", ".odp", ".ott", ".ots", ".otp":
		result, err = tp.processOffice(filePath, content)
	case ".svg":
		result, err = tp.processSVG(filePath, content)
	case ".rtf":
		result, err = tp.processRTF(filePath, content)
	default:
		err = fmt.Errorf("unsupported file extension: %s", ext)
		content.Error = err
		result = content
	}

	if finishTiming != nil {
		success := err == nil && result != nil && result.Success
		metadata := map[string]interface{}{
			"file_ext": ext,
		}
		if success && result != nil {
			metadata["word_count"] = result.WordCount
			metadata["char_count"] = result.CharCount
			metadata["line_count"] = result.LineCount
		}
		if err != nil {
			metadata["error"] = err.Error()
		}
		finishTiming(success, metadata)
	}
	if finishStep != nil {
		if err != nil {
			finishStep(false, fmt.Sprintf("Failed to extract text: %v", err))
		} else if result != nil && result.Success {
			finishStep(true, fmt.Sprintf("Extracted text: %d words, %d lines", result.WordCount, result.LineCount))
		} else {
			finishStep(false, "Text extraction failed")
		}
	}

	return result, err
}

// pdfExtractionWarning turns a PDF text-extraction failure into a short,
// payload-free note for the operator.
//
// Payload-free is a requirement, not a nicety: this string reaches stderr, the
// text summary and the machine formats, so it must never carry a byte of document
// content. The extractor's own error text is header/structure diagnostics
// ("not a PDF file: invalid header", "malformed xref"), which is safe and is the
// most actionable part, so it is passed through unmodified rather than replaced
// with prose that might describe a failure that did not happen.
//
// The wording leads with the consequence, matching the Office extractor's
// noteEmptyExtraction, so an operator comparing a PDF and a DOCX failure from the
// same run reads the same sentence shape.
func pdfExtractionWarning(filePath string, err error) string {
	detail := "unknown error"
	if err != nil {
		detail = err.Error()
	}
	return fmt.Sprintf(
		"no text extracted from %s: %s, so document content was NOT scanned",
		filepath.Ext(filePath), detail)
}

// processPDF extracts text from PDF documents
// pdfExtractionDisclosure decides what a PDF extraction has to disclose about its own
// completeness, returning the operator-facing warning and its cause.
//
// Pure, and separate from processPDF, so every branch is testable: see
// TestPDFExtractionDisclosure. An empty warning with CauseUnset means the extraction was
// complete and nothing needs saying.
//
// ORDER MATTERS, and each step states why it precedes the next.
func pdfExtractionDisclosure(c *textextractpdftextlib.TextContent, text, ext string) (string, coverage.Cause) {
	switch {
	// 1. TRUNCATION FIRST, BEFORE EMPTINESS.
	//
	// A document whose first 50 pages carry no text layer arrives here both truncated AND
	// empty, and testing emptiness first would report "the file parsed but held no document
	// text" about a document that was cut short. That is a true disclosure under a false
	// heading, which is half a fix.
	//
	// Measured before this existed, on a 60-page PDF with an SSN on page 1 and six more on
	// pages 55-60: 1 finding, exit 0, files_skipped 0, no files_not_examined, 0 bytes of
	// stderr. Six cleartext SSNs never reported and, under the sink rule, never redacted,
	// with nothing anywhere saying the scan stopped at page 50.
	case c.Truncated():
		// CauseCutShort, not CauseNoText: the file was read and PARTLY scanned. The remedy an
		// operator takes (split the document, or raise the budget) differs from the remedy
		// for an image-only PDF (OCR it), so the two must not share a cause.
		return fmt.Sprintf(
			"only the first %d of %d pages of %s were scanned (page budget), "+
				"so content on the remaining %d pages was NOT scanned",
			c.PagesScanned, c.PageCount, ext, c.PageCount-c.PagesScanned), coverage.CauseCutShort

	// 2. PAGES REACHED AND FAILED, after truncation.
	//
	// A document that is both truncated and has failed pages is first of all truncated, and
	// the remedy for that is the one to offer. Distinct from the budget case because the
	// operator's action differs: investigate or repair the file, rather than raise a limit.
	//
	// This count previously lived in a local `failedPages` and was discarded under a comment
	// reading "Silent tracking of extraction completeness (no output)" — so a PDF whose text
	// layer failed on some pages reported those pages' content as absent with nothing saying
	// why, which is the same silent-partial-coverage shape case 1 was written to close.
	case c.PagesFailed > 0:
		return fmt.Sprintf(
			"%d of %d pages of %s could not be read, "+
				"so content on those pages was NOT scanned",
			c.PagesFailed, c.PagesScanned, ext), coverage.CauseCutShort

	// 3. NOTHING CAME OUT AT ALL. The file parsed; a scanned-image PDF lands here.
	case strings.TrimSpace(text) == "":
		return fmt.Sprintf(
			"no text extracted from %s: the file parsed but held no document text, "+
				"so page content was NOT scanned", ext), coverage.CauseNoText
	}
	return "", coverage.CauseUnset
}

func (tp *TextPreprocessor) processPDF(filePath string, content *ProcessedContent) (*ProcessedContent, error) {
	pdfContent, err := textextractpdftextlib.ExtractText(filePath)
	if err != nil {
		// Record the failure as an ExtractionWarning, not only as an Error.
		//
		// The Error alone does not reach the operator. pdf_metadata runs on the same
		// file and SUCCEEDS even when the bytes are not a PDF at all, so
		// FileRouter's combine step sees one successful preprocessor, stamps
		// Success: true, and discards this error. Only ExtractionWarning survives
		// that step (it is gathered regardless of pResult.err, precisely for this
		// shape).
		//
		// Measured before this change, on a valid PDF truncated at its xref while
		// still holding a recoverable SSN in a FlateDecode stream:
		//
		//	valid.pdf     -> 1 finding
		//	truncated.pdf -> 0 findings, exit 0, 0 bytes of stderr,
		//	                 still exit 0 under --fail-on-incomplete
		//
		// The same corruption in a .docx correctly printed "NOT FULLY EXAMINED ...
		// cannot parse" and exited 3, because the Office branch below already
		// carries its extractor's note across the error return. This is that same
		// fix for the PDF branch. See #294.
		content.ExtractionWarning = pdfExtractionWarning(filePath, err)
		// The bytes did not parse. Measured before the cause was stated: this string begins "no text
		// extracted from", so the consumer's substring list classified it as no-body-text — which
		// tells an operator the document was read and found empty, when in fact it could not be read
		// at all. The .docx branch below had the same shape.
		content.ExtractionCause = coverage.CauseUnparseable
		content.Error = fmt.Errorf("failed to extract text from PDF: %w", err)
		return content, content.Error
	}

	// Map PDF content to ProcessedContent
	content.Text = pdfContent.Text
	content.Format = "PDF Document"
	content.PageCount = pdfContent.PageCount
	content.PagesScanned = pdfContent.PagesScanned
	content.WordCount = pdfContent.WordCount
	content.CharCount = pdfContent.CharCount
	content.LineCount = pdfContent.LineCount

	// The disclosure decision lives in pdfExtractionDisclosure so it can be tested
	// directly. processPDF calls ExtractText(filePath), which is not injectable, and one of
	// the three branches — pages that were reached and failed — is not reachable from any
	// PDF in the real-file corpus (60 real and 24 deliberately damaged documents produced
	// whole-file failures and budget truncation, never a partial page failure). Shipping an
	// untestable branch on the strength of reading it is how a disclosure ends up wrong in
	// the one case it exists for.
	content.ExtractionWarning, content.ExtractionCause = pdfExtractionDisclosure(
		pdfContent, content.Text, filepath.Ext(filePath))

	content.Success = true

	// Enable position tracking for PDF documents
	content.EnablePositionTracking()
	content.SetPositionConfidence(0.8) // Good confidence for PDF text extraction

	// Create position mappings for PDF content
	tp.createPDFPositionMappings(content, pdfContent)

	return content, nil
}

// processOffice extracts text from Office documents
func (tp *TextPreprocessor) processOffice(filePath string, content *ProcessedContent) (*ProcessedContent, error) {
	officeContent, err := textextractofficetextlib.ExtractText(filePath)
	if err != nil {
		// Carry the extractor's note across the error return. The most consequential
		// empty-extraction case — the archive has no recognizable document body part —
		// is BOTH an error and a warning, and the warning is the half that reaches the
		// user. Returning before copying it meant a .docx whose body was never found
		// reported metadata-only findings at exit 0 with nothing said about the missing
		// body.
		if officeContent != nil {
			content.ExtractionWarning = officeContent.ExtractionWarning
			// An error return means the archive's body could not be read, not that it was empty.
			// The extractor's own cause wins when it set one.
			content.ExtractionCause = officeContent.ExtractionCause
			if !content.ExtractionCause.Known() {
				content.ExtractionCause = coverage.CauseUnparseable
			}
		}
		content.Error = fmt.Errorf("failed to extract text from Office document: %w", err)
		return content, content.Error
	}

	// Map Office content to ProcessedContent
	content.Text = officeContent.Text
	content.Format = officeContent.Format
	content.PageCount = officeContent.PageCount
	content.WordCount = officeContent.WordCount
	content.CharCount = officeContent.CharCount
	content.LineCount = officeContent.LineCount
	content.Paragraphs = officeContent.Paragraphs
	content.ExtractionWarning = officeContent.ExtractionWarning
	// PROPAGATED, not guessed. A first version set CauseNoText here whenever a warning existed, which
	// re-created the bug one layer up: the extractor's warning means either "the body was read and
	// held nothing" or "no body part was found at all", and only it can tell them apart.
	content.ExtractionCause = officeContent.ExtractionCause
	content.Success = true

	// Enable position tracking for Office documents
	content.EnablePositionTracking()
	content.SetPositionConfidence(0.7) // Moderate confidence for Office text extraction

	// Create position mappings for Office content
	tp.createOfficePositionMappings(content, officeContent)

	return content, nil
}

// processSVG extracts the human-readable text from an SVG drawing.
//
// The geometry is not filtered after extraction, it is never collected -- see
// textextractsvgtextlib. That is what makes the false-positive flood unreachable
// rather than merely unlikely: no coordinate is handed to a validator, so no
// validator's numeric patterns matter.
// processRTF extracts the prose from a Rich Text Format document.
//
// Mirrors processSVG deliberately, including the mislabelled-file fallback, because the two solve the
// same problem: a text-shaped markup format whose raw bytes must not reach the validators, and whose
// name must not become a way to lose recall on a file that is not really that format.
func (tp *TextPreprocessor) processRTF(filePath string, content *ProcessedContent) (*ProcessedContent, error) {
	rtfContent, err := textextractrtftextlib.ExtractText(filePath)
	if err != nil {
		// Carry the extractor's note across the error return, as the SVG and Office branches do.
		// Without it an .rtf that could not be read reports zero findings with nothing said.
		if rtfContent != nil {
			content.ExtractionWarning = rtfContent.ExtractionWarning
			content.ExtractionCause = rtfContent.ExtractionCause
		}
		if content.ExtractionCause == coverage.CauseTooLarge {
			// The reader's own size cap, on a file that is well-formed RTF (#1272). The router lists a
			// file that every preprocessor failed on from the bytes it finds ("contents do not match
			// the .rtf format") and drops the cause, so the refusal is returned the way a reader that
			// read a file and found no text returns it: successful, with no text, and with its cause
			// and its note, which the router carries to the report unchanged. The file is listed as
			// too large, with this reader's limit, and nothing is scanned.
			content.Success = true
			content.Format = "Rich Text Format"
			return content, nil
		}
		if !content.ExtractionCause.Known() {
			content.ExtractionCause = coverage.CauseUnparseable
		}
		content.Error = fmt.Errorf("failed to extract text from RTF: %w", err)
		return content, content.Error
	}

	// A file NAMED .rtf with no RTF signature is a mislabelled text file, and prose-only extraction
	// is the wrong reading of it. Measured on the SVG precedent this mirrors: a plain text file
	// holding an SSN renamed to .svg went from 2 findings to 0 once the name routed it to a
	// prose-only reader. Recovering precision on real documents must not cost recall on a renamed
	// one, so the file is scanned as the text it is instead (readMislabelledText).
	if rtfContent.NotRTF {
		text, _, readErr := readMislabelledText(filePath)
		if readErr != nil {
			content.ExtractionCause = coverage.CauseUnreadable
			content.ExtractionWarning = fmt.Sprintf(
				"no text extracted from %s: %v, so file content was NOT scanned",
				filepath.Ext(filePath), readErr)
			content.Error = fmt.Errorf("failed to read mislabelled RTF: %w", readErr)
			return content, content.Error
		}
		content.Text = text
		content.Format = "Text (file named .rtf is not an RTF document)"
	} else {
		content.Text = rtfContent.Text
		content.Format = rtfContent.Format
		content.ExtractionWarning = rtfContent.ExtractionWarning
		content.ExtractionCause = rtfContent.ExtractionCause
	}

	content.WordCount = len(strings.Fields(content.Text))
	content.CharCount = len(content.Text)
	content.LineCount = len(splitLines(content.Text))
	// Without this the router counts the preprocessor as FAILED, and because .rtf now has exactly
	// one preprocessor that can claim it, "all preprocessors failed" becomes the whole file:
	// measured, files_processed went 1 -> 0 and the report read `contents do not match the .rtf
	// format` on a well-formed textutil document. Omitting it is worse than the bug being fixed.
	content.Success = true

	content.EnablePositionTracking()
	// Matches the SVG arm rather than Office's 0.7: this extractor emits prose in document order
	// but drops the control words between runs, so a reported line identifies the paragraph
	// reliably and its offset in the source file only approximately.
	content.SetPositionConfidence(0.6)

	return content, nil
}

// readMislabelledText reads a file that is named for a markup format (.rtf, .svg) and is not in it, as
// the plain-text reader reads the same bytes: through DecodeText, the one decision on how a file's
// bytes are text. Scanning the raw bytes instead left UTF-16 text (what Windows PowerShell 5.1 writes)
// with a NUL byte between its characters, so no validator found anything in it, and a single-byte
// file reached the validators as invalid UTF-8 (#1265).
func readMislabelledText(filePath string) (string, TextDecoding, error) {
	raw, err := os.ReadFile(filepath.Clean(filePath)) // #nosec G304 -- path already vetted by the router
	if err != nil {
		return "", TextDecoding{}, err
	}
	text, dec := DecodeText(raw)
	return text, dec, nil
}

func isUTF16Encoding(e TextEncoding) bool {
	switch e {
	case EncodingUTF16LE, EncodingUTF16BE, EncodingUTF16LENoBOM, EncodingUTF16BENoBOM:
		return true
	}
	return false
}

// xmlDeclEncoding finds the encoding named by an XML declaration at the start of a text.
var xmlDeclEncoding = regexp.MustCompile(`^(\s*<\?xml\s[^>]*?\bencoding\s*=\s*)("[^"]*"|'[^']*')`)

// svgFromUTF16 reads a UTF-16 file named .svg as the drawing it may be. The file is XML, and UTF-16 is
// an encoding every XML reader accepts, but the SVG reader looks for the root element in the bytes and
// cannot find it behind a NUL byte after each character. text is the file as DecodeText read it: UTF-8,
// which no longer matches the encoding its declaration names, so the declaration is read as UTF-8
// (Go's XML parser refuses any other name). ok is false when the text is not an SVG drawing.
func svgFromUTF16(filePath, text string) (*textextractsvgtextlib.TextContent, bool) {
	text = xmlDeclEncoding.ReplaceAllString(text, `${1}"UTF-8"`)
	c, err := textextractsvgtextlib.ExtractFromBytes(filePath, []byte(text))
	if err != nil || c == nil || c.NotSVG {
		return nil, false
	}
	return c, true
}

func (tp *TextPreprocessor) processSVG(filePath string, content *ProcessedContent) (*ProcessedContent, error) {
	svgContent, err := textextractsvgtextlib.ExtractText(filePath)
	if err != nil {
		// Carry the extractor's note across the error return, exactly as the Office
		// branch does. Without it a .svg that could not be read at all reports zero
		// findings with nothing said, which is the silence this change exists to remove.
		if svgContent != nil {
			content.ExtractionWarning = svgContent.ExtractionWarning
			content.ExtractionCause = svgContent.ExtractionCause
			if !content.ExtractionCause.Known() {
				content.ExtractionCause = coverage.CauseUnparseable
			}
		}
		content.Error = fmt.Errorf("failed to extract text from SVG: %w", err)
		return content, content.Error
	}

	// A file NAMED .svg whose root element is not <svg> is a mislabelled text file,
	// and prose-only extraction is the wrong reading of it.
	//
	// Measured before this arm existed, on a plain text file holding an SSN and an
	// email renamed to .svg: 2 findings through the plaintext preprocessor (which
	// claimed it on a byte sniff), and 0 once .svg routed here. Recovering precision on
	// real drawings must not cost recall on a renamed file, so the file is read as text
	// instead -- the same argument plaintext_preprocessor.go's
	// containerExtensions makes for a text file named .docx.
	//
	// A drawing saved as UTF-16 is the exception: it is an SVG, and it is read as one (#1265).
	notSVGText := ""
	if svgContent.NotSVG {
		text, decoding, readErr := readMislabelledText(filePath)
		if readErr == nil && isUTF16Encoding(decoding.Encoding) {
			if drawing, ok := svgFromUTF16(filePath, text); ok {
				svgContent = drawing
			}
		}
		notSVGText = text
		if readErr != nil {
			content.ExtractionCause = coverage.CauseUnreadable
			content.ExtractionWarning = fmt.Sprintf(
				"no text extracted from %s: %v, so file content was NOT scanned",
				filepath.Ext(filePath), readErr)
			content.Error = fmt.Errorf("failed to read mislabelled SVG: %w", readErr)
			return content, content.Error
		}
	}
	if svgContent.NotSVG {
		content.Text = notSVGText
		content.Format = "Text (file named .svg is not an SVG document)"
	} else {
		content.Text = svgContent.Text
		content.Format = svgContent.Format
		content.ExtractionWarning = svgContent.ExtractionWarning
		content.ExtractionCause = svgContent.ExtractionCause
	}

	content.WordCount = len(strings.Fields(content.Text))
	content.CharCount = len(content.Text)
	content.LineCount = len(splitLines(content.Text))
	content.Success = true

	content.EnablePositionTracking()
	// Lower than Office's 0.7: the extractor emits one line per prose node, so a
	// reported line number identifies the NODE reliably and its position within the
	// source file only approximately.
	content.SetPositionConfidence(0.6)
	tp.createSVGPositionMappings(content)

	return content, nil
}

// createSVGPositionMappings creates position mappings for extracted SVG text.
func (tp *TextPreprocessor) createSVGPositionMappings(content *ProcessedContent) {
	tp.createBasicLineMappings(content, "svg_extraction")

	content.AddPositionMetadata("extraction_method", "svg_prose_node_extraction")
	content.AddPositionMetadata("document_format", content.Format)
	content.AddPositionMetadata("confidence_reason", "svg_text_node_extraction")

	if tp.observer != nil && tp.observer.Debug() != nil {
		tp.observer.Debug().LogDetail("text_preprocessor",
			fmt.Sprintf("Created %d position mappings for %s",
				len(content.PositionMappings), content.Format))
	}
}

// createPDFPositionMappings creates position mappings for PDF content
func (tp *TextPreprocessor) createPDFPositionMappings(content *ProcessedContent, _ any) {
	// For now, create basic line-based mappings
	// In a real implementation, this would use the PDF structure information
	tp.createBasicLineMappings(content, "pdf_extraction")

	// Add PDF-specific metadata
	content.AddPositionMetadata("extraction_method", "pdf_text_extraction")
	content.AddPositionMetadata("page_count", content.PageCount)
	content.AddPositionMetadata("confidence_reason", "pdf_text_layer_extraction")

	if tp.observer != nil && tp.observer.Debug() != nil {
		tp.observer.Debug().LogDetail("text_preprocessor",
			fmt.Sprintf("Created %d position mappings for PDF with %d pages",
				len(content.PositionMappings), content.PageCount))
	}
}

// createOfficePositionMappings creates position mappings for Office content
func (tp *TextPreprocessor) createOfficePositionMappings(content *ProcessedContent, _ any) {
	// For now, create basic line-based mappings
	// In a real implementation, this would use the Office document structure
	tp.createBasicLineMappings(content, "office_extraction")

	// Add Office-specific metadata
	content.AddPositionMetadata("extraction_method", "office_document_extraction")
	content.AddPositionMetadata("document_format", content.Format)
	content.AddPositionMetadata("confidence_reason", "office_xml_structure_extraction")

	if tp.observer != nil && tp.observer.Debug() != nil {
		tp.observer.Debug().LogDetail("text_preprocessor",
			fmt.Sprintf("Created %d position mappings for %s document",
				len(content.PositionMappings), content.Format))
	}
}

// createBasicLineMappings creates basic line-based position mappings
func (tp *TextPreprocessor) createBasicLineMappings(content *ProcessedContent, method string) {
	lines := splitLines(content.Text)

	// Precompute each line's absolute offset once.
	//
	// CalculateAbsoluteOffset re-runs splitLines over the ENTIRE text on every
	// call, and this loop called it TWICE per line with identical arguments. On a
	// 10k-row spreadsheet that is 20,000 full-document splits, which made
	// extraction quadratic: measured 166ms / 607ms / 2.79s / 10.15s at 1250 /
	// 2500 / 5000 / 10000 lines — ~3.6-4.6x per doubling where linear is 2x.
	// Nearly all of an .xlsx scan's wall time was spent here.
	//
	// A prefix sum is the same arithmetic the helper performs internally, hoisted
	// out of the loop. The plaintext preprocessor already does exactly this
	// (preCalculateLineOffsets), so this brings the two paths into line.
	//
	// Exactly equal, not approximately: for charPos=0 and 1 <= line <= len(lines),
	// CalculateAbsoluteOffset returns the sum of len(lines[i])+1 for i < line-1.
	// The charPos clamp is a no-op at 0, and the line > len(lines) early return is
	// unreachable because lineNum indexes lines. Both call sites passed the same
	// arguments, so collapsing them to one lookup is also a plain subexpression
	// elimination.
	lineOffsets := make([]int, len(lines))
	offset := 0
	for i, line := range lines {
		lineOffsets[i] = offset
		offset += len(line) + 1 // +1 for the newline separator
	}

	for lineNum, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue // Skip empty lines
		}

		// Create a mapping for each non-empty line
		extractedPos := TextPosition{
			Line:           lineNum + 1,
			StartChar:      0,
			EndChar:        len(line),
			AbsoluteOffset: lineOffsets[lineNum],
		}

		// For extracted documents, we estimate the original position
		// In a real implementation, this would use document structure information
		originalPos := DocumentPosition{
			// The estimator distributes the EXTRACTED text's lines across pages, so its denominator
			// must be the number of pages that text actually spans — PagesScanned when an extractor
			// bounded its work, PageCount otherwise. Passing the document's full count for a
			// truncated PDF would spread 50 pages of text across 60 and put every estimate early.
			//
			// Before the page cap stopped overwriting PageCount this was accidentally right, because
			// the two were the same number. Keeping the real count made the distinction load-bearing.
			Page:       tp.estimatePageNumber(lineNum, content.LineCount, content.scannedPageSpan()),
			CharOffset: lineOffsets[lineNum],
			LineNumber: lineNum + 1,
		}

		mapping := PositionMapping{
			ExtractedPosition: extractedPos,
			OriginalPosition:  originalPos,
			ConfidenceScore:   content.PositionConfidence,
			Context:           tp.getLineContext(lines, lineNum),
			Method:            method,
		}

		content.AddPositionMapping(mapping)
	}
}

// estimatePageNumber estimates which page a line belongs to
func (tp *TextPreprocessor) estimatePageNumber(lineNum, totalLines, pageCount int) int {
	if pageCount <= 1 {
		return 1
	}

	// Simple estimation: distribute lines evenly across pages
	linesPerPage := float64(totalLines) / float64(pageCount)
	estimatedPage := int(float64(lineNum)/linesPerPage) + 1

	estimatedPage = min(estimatedPage, pageCount)

	return estimatedPage
}

// getLineContext returns context around a line for position verification
func (tp *TextPreprocessor) getLineContext(lines []string, lineIndex int) string {
	contextLines := 2 // Lines before and after
	start := lineIndex - contextLines
	end := lineIndex + contextLines + 1

	if start < 0 {
		start = 0
	}
	if end > len(lines) {
		end = len(lines)
	}

	contextLinesSlice := lines[start:end]
	return strings.Join(contextLinesSlice, "\n")
}

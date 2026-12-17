// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractofficetextlib

import (
	"archive/zip"
	"fmt"
	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Decompression-amplification bounds. Office files are zip archives; a small
// archive can expand to gigabytes of XML ("zip bomb" shape), which would then be
// concatenated and fed whole into every regex validator. We cap BOTH the size of
// any single decompressed zip entry and the total decompressed text accumulated
// from one document. These mirror the bounds the metadata office extractor
// already enforces (meta-extract-officelib MaxXMLSize); the text extractor was
// the unprotected sibling (v2 gap 2.4).
//
// The caps are generous — far above any realistic document — so legitimate files
// are unaffected; only hostile decompression amplification is bounded. When a
// bound is hit, extraction returns the text gathered so far (best-effort) rather
// than erroring, consistent with the extractor's existing partial-content
// behavior.
const (
	// MaxZipEntryBytes bounds a single decompressed entry (e.g. document.xml,
	// one sheet's sharedStrings.xml).
	MaxZipEntryBytes = 50 * 1024 * 1024 // 50MB
	// MaxTotalTextBytes bounds the CUMULATIVE extracted text across all entries
	// in one document. The per-entry cap alone doesn't stop a document with many
	// entries (e.g. thousands of slides/sheets, each under 50MB) from summing to
	// tens of GB and then being fed whole to every validator (security finding
	// LOW-1). Consistent with this extractor's truncate-don't-error philosophy,
	// accumulation loops stop appending once the running total exceeds this.
	MaxTotalTextBytes = 200 * 1024 * 1024 // 200MB
)

// spreadsheetTextLimit is the limit the spreadsheet reader applies to the text of one workbook:
// MaxTotalTextBytes, held as a variable so a test can lower it.
var spreadsheetTextLimit = MaxTotalTextBytes

// readZipEntryLimited reads a decompressed zip entry, capped at MaxZipEntryBytes,
// regardless of the entry's claimed/actual uncompressed size. It is a
// drop-in replacement for readZipEntryLimited(rc) (same (content, err) signature) used at
// every zip-entry read in this file. Capping each entry closes the
// decompression-amplification ("zip bomb") vector at the source: a small archive
// can no longer expand to gigabytes of validator text. A capped read returns
// valid (if truncated) content, which is still safe to scan; truncation is not
// an error.
func readZipEntryLimited(rc io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(rc, MaxZipEntryBytes))
}

// TextContent represents the extracted text content from a document
type TextContent struct {
	Filename   string
	Text       string
	Format     string
	PageCount  int
	WordCount  int
	CharCount  int
	LineCount  int
	Paragraphs int

	// BodyParts counts the archive members this extractor identified as document
	// body (the main document, the worksheets, the slides). Zero means the
	// container held nothing recognizable as body content at all — as opposed to a
	// body that was read and turned out to be empty.
	BodyParts int

	// ExtractionWarning is a short, payload-free note set when a container that
	// CAN carry a document body yielded no body text. Nothing used to distinguish
	// that from a genuinely empty document: extraction reported Success with
	// textLen 0, the router stamped Success, and --fail-on-incomplete returned 0,
	// so a file whose body was skipped was indistinguishable from an empty one and
	// the run looked clean. Callers surface this and count it as a coverage gap.
	ExtractionWarning string

	// ExtractionCause classifies ExtractionWarning. noteEmptyExtraction can mean two different
	// things — a body part that was read and held nothing, or no body part in the archive at all —
	// and only this function knows which. Left to a caller they collapse into one label, and the
	// second is not a no-text case: nothing was read.
	ExtractionCause coverage.Cause
}

// ExtractText extracts text from an Office document
func ExtractText(filePath string) (*TextContent, error) {
	// Check if file exists
	_, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("file error: %v", err)
	}

	// Initialize content with basic file info
	content := &TextContent{
		Filename: filepath.Base(filePath),
	}

	// Determine file type based on extension
	ext := strings.ToLower(filepath.Ext(filePath))
	format, read, ok := formatReader(ext)
	if !ok {
		return nil, fmt.Errorf("unsupported file format: %s", ext)
	}
	content.Format = format

	// Open the package (it's a zip archive)
	reader, err := zip.OpenReader(filePath)
	if err != nil {
		err = fmt.Errorf("error opening file: %v", err)
	} else {
		defer reader.Close()
		content, err = read(reader.File, content)
	}

	noteEmptyExtraction(content, ext)
	return content, err
}

// ExtractTextFromFiles reads a package whose members are already open -- an archive held in memory
// -- exactly as ExtractText reads one from disk. name only selects the format by its extension and
// supplies the reported Filename; nothing is read from the filesystem.
//
// It exists for the Office redactor (#914), which must ask what the SCANNER would read out of the
// copy it is about to write. Its own views of a part join text nodes differently from the readers
// below (a slide's runs with a space, a sheet's cells with a tab), and a value the scanner reported
// across such a join was invisible to all of them, so the copy was written with the value in it.
// Calling the readers themselves, rather than a model of them, is what keeps the two from drifting.
func ExtractTextFromFiles(files []*zip.File, name string) (*TextContent, error) {
	ext := strings.ToLower(filepath.Ext(name))
	format, read, ok := formatReader(ext)
	if !ok {
		return nil, fmt.Errorf("unsupported file format: %s", ext)
	}
	content, err := read(files, &TextContent{Filename: filepath.Base(name), Format: format})
	noteEmptyExtraction(content, ext)
	return content, err
}

// formatReader returns the report label and the reader for a lower-cased extension.
func formatReader(ext string) (string, func([]*zip.File, *TextContent) (*TextContent, error), bool) {
	switch ext {
	// The macro-enabled forms share each part layout with their plain counterpart -- the
	// difference is the content type and a vbaProject.bin -- so they dispatch to the same
	// reader rather than to a copy of it (#497).
	case ".docx", ".docm":
		return "Word Document", extractDocxText, true
	case ".xlsx", ".xlsm":
		return "Excel Spreadsheet", extractXlsxText, true
	case ".pptx", ".pptm":
		return "PowerPoint Presentation", extractPptxText, true
	// A template is the same package as its document form, so it reads identically. Its
	// Format is named separately because that string reaches the report (#528).
	case ".odt":
		return "OpenDocument Text", extractOdtText, true
	case ".ods":
		return "OpenDocument Spreadsheet", extractOdsText, true
	case ".odp":
		return "OpenDocument Presentation", extractOdpText, true
	case ".ott":
		return "OpenDocument Text Template", extractOdtText, true
	case ".ots":
		return "OpenDocument Spreadsheet Template", extractOdsText, true
	case ".otp":
		return "OpenDocument Presentation Template", extractOdpText, true
	default:
		return "", nil, false
	}
}

// noteEmptyExtraction records an ExtractionWarning when a container whose format
// carries a document body produced no body text.
//
// This is the visibility half of the part-selection fix. Selecting the body by
// name means a name we do not recognize yields zero text, and zero text used to be
// reported exactly like an empty document — Success=true, textLen=0, exit 0. So
// the failure mode the part-name fix addresses was, by construction, silent: the
// operator had no signal that a 40-page document contributed nothing to the scan.
// The warning fires on the OUTCOME (no body text) rather than on any specific
// cause, so it also covers whatever part-naming trick we have not thought of.
func noteEmptyExtraction(content *TextContent, ext string) {
	if content == nil || content.ExtractionWarning != "" {
		return
	}
	if strings.TrimSpace(content.Text) != "" {
		return
	}
	if content.BodyParts > 0 {
		content.ExtractionWarning = fmt.Sprintf(
			"no text extracted from %s: %d body part(s) were read but held no text",
			ext, content.BodyParts)
		// The body WAS read; it held nothing. An empty document is a real thing.
		content.ExtractionCause = coverage.CauseNoText
		return
	}
	content.ExtractionWarning = fmt.Sprintf(
		"no text extracted from %s: no document body part was found in the archive, "+
			"so document content was NOT scanned", ext)
	// Nothing was read. The archive did not present a body part where its format says one lives, so
	// this is a structural failure and not an empty document — reporting it as "no body text" tells
	// an operator the pages were read and found blank, which is the opposite of what happened.
	content.ExtractionCause = coverage.CauseUnparseable
}

// extractDocxText extracts text from a Word document
func extractDocxText(files []*zip.File, content *TextContent) (*TextContent, error) {
	// Find document content files. Part names are producer-controlled, so the main
	// document is located through the package relationships and by conventional
	// name case-insensitively, then unioned — see ooxml_parts.go for why one
	// capital letter used to drop the entire body.
	pkg := newOOXMLPackage(files)
	documentFiles := unionParts(
		pkg.relatedParts("", "officeDocument"),
		[]*zip.File{pkg.lookup("word/document.xml"), pkg.lookup("word/main.xml")},
	)
	headerFiles := pkg.matching("word/header")
	footerFiles := pkg.matching("word/footer")
	corePropsFile := pkg.lookup("docProps/core.xml")

	// Comments, footnotes and endnotes carry ordinary user prose and were read by nothing.
	//
	// Measured: an SSN planted in word/comments.xml, word/footnotes.xml or word/endnotes.xml was
	// absent from --preprocess-only output, reported by no validator, and therefore written to the
	// "redacted" copy in cleartext at exit 0 with an empty stderr. Under the sink rule an undetected
	// value is an unredacted value, so a part the extractor does not read is a leak and not merely
	// reduced coverage. Header and footer parts on the two lines above were already read and
	// redacted correctly, which is what made the omission invisible — the reviewer's frame of
	// reference was "running text is covered".
	//
	// Not hypothetical parts: across 330 real .docx, word/footnotes.xml appears in 158, endnotes in
	// 150 and comments in 58 — 48%, 45% and 18%. A review comment naming a person is exactly the
	// sort of value this tool exists to find.
	//
	// Located by relationship AND by conventional name, then unioned, for the reason ooxml_parts.go
	// documents: a producer chooses part names, and one capital letter has previously dropped a whole
	// body part. matching() with the "word/comments" prefix also picks up commentsExtended.xml and
	// commentsIds.xml, which is harmless — they hold ids and timestamps, so they contribute nearly
	// nothing, and reading a part with no prose costs less than missing one with prose.
	ownerPart := ""
	if len(documentFiles) > 0 {
		ownerPart = documentFiles[0].Name
	}
	annotationFiles := unionParts(
		pkg.relatedParts(ownerPart, "comments"),
		pkg.relatedParts(ownerPart, "footnotes"),
		pkg.relatedParts(ownerPart, "endnotes"),
		pkg.matching("word/comments"),
		pkg.matching("word/footnotes"),
		pkg.matching("word/endnotes"),
	)

	if len(documentFiles) == 0 {
		return content, fmt.Errorf("document.xml not found in the archive")
	}
	content.BodyParts = len(documentFiles)

	// Extract raw XML content. Where a package names more than one main-document
	// part (relationships pointing somewhere other than the conventional name, or
	// two entries differing only in case) every one is extracted: dropping the
	// ones we did not expect is exactly how content escaped scanning before.
	var rawDoc strings.Builder
	for _, documentFile := range documentFiles {
		if rawDoc.Len() > MaxTotalTextBytes {
			break
		}
		rc, err := documentFile.Open()
		if err != nil {
			continue
		}
		part, err := readZipEntryLimited(rc)
		rc.Close()
		if err != nil {
			continue
		}
		rawDoc.Write(part)
	}

	// First, remove all XML tags that aren't text content, and the character data of every element
	// that is not a text element: a floating drawing's position and size numbers (#1278).
	cleanedXML := keepWordText(rawDoc.String())

	// Handle table cells and tabs - preserve tabular structure
	// Convert table cell boundaries to tabs
	cleanedXML = regexp.MustCompile(`</w:tc>\s*<w:tc[^>]*>`).ReplaceAllString(cleanedXML, "\t")
	cleanedXML = regexp.MustCompile(`<w:tc[^>]*>|</w:tc>`).ReplaceAllString(cleanedXML, "")

	// Handle table rows - convert to line breaks
	cleanedXML = regexp.MustCompile(`</w:tr>\s*<w:tr[^>]*>`).ReplaceAllString(cleanedXML, "\n")
	cleanedXML = regexp.MustCompile(`<w:tr[^>]*>|</w:tr>`).ReplaceAllString(cleanedXML, "")

	// Handle paragraphs - preserve line breaks
	// The paragraph element and nothing else: <w:p[^>]*> also matched w:proofErr, w:position,
	// w:permStart, w:placeholder and w:ptab, which stand inside a line of text (#1279).
	cleanedXML = wordParagraphRe.ReplaceAllString(cleanedXML, "\n")

	// Extract form field content
	formFieldRe := regexp.MustCompile(`<w:fldSimple[^>]*w:instr="[^"]*"[^>]*>(.*?)</w:fldSimple>`)
	// One pass, not one full-document scan per match. Rewriting inside a
	// FindAllStringSubmatch loop makes extraction O(matches x document): each
	// strings.Replace re-scans everything from the start. Measured on a .docx of
	// N form fields, cost grew ~2.5-3.3x per input doubling (linear is 2x) and a
	// 43KB file took 2.85s. ReplaceAllString is byte-identical here -- verified
	// against the loop on duplicate fields, empty values, and values containing
	// "$1"/"${x}", which are NOT re-expanded because template expansion applies
	// to the replacement string, not to the inserted capture.
	cleanedXML = formFieldRe.ReplaceAllString(cleanedXML, "[FORM:$1]")

	// Extract form text input values
	textInputRe := regexp.MustCompile(`<w:instrText[^>]*>(.*?)</w:instrText>`)
	// One pass -- see the note on the form-field replacement above.
	cleanedXML = textInputRe.ReplaceAllString(cleanedXML, "[FORM_INSTR:$1]")

	// Handle tab characters explicitly
	cleanedXML = wordTabRe.ReplaceAllString(cleanedXML, "\t")

	// Remove all remaining XML tags
	cleanedXML = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(cleanedXML, "")

	cleanedXML = decodeXMLEntities(cleanedXML)

	// Clean up whitespace while preserving tabs and structure
	// Convert non-breaking spaces to regular spaces
	cleanedXML = strings.Replace(cleanedXML, "\u00a0", " ", -1)

	// Collapse multiple spaces but preserve tabs
	cleanedXML = regexp.MustCompile(`[ ]+`).ReplaceAllString(cleanedXML, " ")

	// Clean up excessive line breaks but preserve paragraph structure
	cleanedXML = regexp.MustCompile(`\n\s*\n\s*\n+`).ReplaceAllString(cleanedXML, "\n\n")
	cleanedXML = regexp.MustCompile(`\n[ ]+`).ReplaceAllString(cleanedXML, "\n")
	cleanedXML = regexp.MustCompile(`[ ]+\n`).ReplaceAllString(cleanedXML, "\n")

	cleanedXML = strings.TrimSpace(cleanedXML)

	// Combine main document with headers and footers
	var allText strings.Builder

	// Add headers first
	for _, headerFile := range headerFiles {
		// Stop once cumulative extracted text hits the cap (LOW-1).
		if allText.Len() > MaxTotalTextBytes {
			break
		}
		headerText, err := extractWordXMLText(headerFile, true)
		if err == nil && headerText != "" {
			allText.WriteString("--- HEADER ---\n")
			allText.WriteString(headerText)
			allText.WriteString("\n\n")
		}
	}

	// Add main document
	allText.WriteString(cleanedXML)

	// Then comments, footnotes and endnotes, which sit below the body in the reading order a
	// human would use.
	for _, annotationFile := range annotationFiles {
		// Stop once cumulative extracted text hits the cap (LOW-1), the same bound the header and
		// footer loops respect.
		if allText.Len() > MaxTotalTextBytes {
			break
		}
		annotationText, err := extractWordXMLText(annotationFile, true)
		if err == nil && annotationText != "" {
			allText.WriteString("\n\n--- ANNOTATIONS ---\n")
			allText.WriteString(annotationText)
		}
	}

	// Add footers last
	for _, footerFile := range footerFiles {
		// Stop once cumulative extracted text hits the cap (LOW-1).
		if allText.Len() > MaxTotalTextBytes {
			break
		}
		footerText, err := extractWordXMLText(footerFile, true)
		if err == nil && footerText != "" {
			allText.WriteString("\n\n--- FOOTER ---\n")
			allText.WriteString(footerText)
		}
	}

	appendExternalRelationshipTargets(&allText, pkg)

	// Every remaining XML part, minus a justified exclusion list — see ooxml_auxiliary.go. This is
	// what covers word/charts/chartN.xml, whose titles and series labels held PERSON_NAME and VIN on
	// the real corpus, and any part a future producer adds. Only parts whose text was actually
	// extracted above are marked read: a part resolved merely to follow its relationships has not
	// been scanned, and treating the two as the same is how ppt/presentation.xml stayed unread.
	docxRead := make(map[string]bool)
	markRead(docxRead, documentFiles, headerFiles, footerFiles, annotationFiles, []*zip.File{corePropsFile})
	appendAuxiliaryParts(&allText, pkg, docxRead)

	content.Text = allText.String()

	// Extract metadata from core.xml if available
	if corePropsFile != nil {
		extractCoreProps(corePropsFile, content)
	}

	// Count words, characters, and paragraphs
	content.WordCount = countWords(content.Text)
	content.CharCount = len(content.Text)
	content.Paragraphs = strings.Count(content.Text, "\n\n") + 1
	content.LineCount = strings.Count(content.Text, "\n") + 1

	return content, nil
}

// extractXlsxText extracts text from an Excel spreadsheet
func extractXlsxText(files []*zip.File, content *TextContent) (*TextContent, error) {
	// Find shared strings and worksheets. Resolved through the workbook's
	// relationships and by conventional name case-insensitively, then unioned —
	// see ooxml_parts.go. A capitalized "xl/Worksheets/" or "xl/SharedStrings.xml"
	// used to make the whole sheet, or every shared string in it, invisible.
	pkg := newOOXMLPackage(files)
	workbookParts := unionParts(
		pkg.relatedParts("", "officeDocument"),
		[]*zip.File{pkg.lookup("xl/workbook.xml")},
	)

	var relSheets, relShared []*zip.File
	for _, wb := range workbookParts {
		relSheets = append(relSheets, pkg.relatedParts(wb.Name, "worksheet")...)
		relShared = append(relShared, pkg.relatedParts(wb.Name, "sharedStrings")...)
	}

	worksheets := unionParts(relSheets, pkg.matching("xl/worksheets/"))
	sharedStringsFiles := unionParts(relShared, []*zip.File{pkg.lookup("xl/sharedStrings.xml")})
	corePropsFile := pkg.lookup("docProps/core.xml")

	// Cell comments, in both the classic and the threaded form.
	//
	// Measured: an SSN planted in xl/comments1.xml was absent from --preprocess-only output, reported
	// by nothing, and written to the "redacted" copy in cleartext at exit 0. Comments are where a
	// reviewer writes about a row, so they carry names and identifiers by their nature; on the real
	// corpus xl/comments*.xml held PERSON_NAME at confidence 100.
	//
	// Threaded comments live in xl/threadedComments/ with their authors in xl/persons/, which is a
	// separate part holding display names — collected here too, because an author identity is exactly
	// the kind of value the tool reports elsewhere from docProps.
	//
	// Resolved by relationship from each worksheet, unioned with the conventional prefixes, for the
	// reason ooxml_parts.go documents.
	var relComments []*zip.File
	for _, ws := range worksheets {
		relComments = append(relComments, pkg.relatedParts(ws.Name, "comments")...)
		relComments = append(relComments, pkg.relatedParts(ws.Name, "threadedComment")...)
	}
	commentFiles := unionParts(
		relComments,
		pkg.matching("xl/comments"),
		pkg.matching("xl/threadedComments/"),
		pkg.matching("xl/persons/"),
	)

	// Shared strings are referenced by POSITION, so only one table can be
	// authoritative; the relationship-resolved one leads and a conventional-name
	// hit is the fallback. Concatenating two tables would shift every index.
	var sharedStringsFile *zip.File
	if len(sharedStringsFiles) > 0 {
		sharedStringsFile = sharedStringsFiles[0]
	}

	content.BodyParts = len(worksheets)

	// Extract shared strings
	sharedStrings := extractSharedStringsSimple(sharedStringsFile)

	// Process worksheets
	var allText strings.Builder

	// Sort worksheets by name
	sortWorksheets(worksheets)

	// The limit holds for the text as a whole, inside a worksheet as well as between worksheets:
	// each section is written only as far as the room that is left. Anything left out marks the
	// workbook as cut, and the cut is reported below.
	cut := false
	unreadSheets := 0
	for _, worksheet := range worksheets {
		// Get sheet name (case-insensitive trim: a capitalized "xl/Worksheets/"
		// otherwise left the directory in the emitted section label).
		sheetName := trimPartLabel(worksheet.Name, "xl/worksheets/")

		if !writeWithin(&allText, "--- "+sheetName+" ---\n", spreadsheetTextLimit) {
			cut = true
			break
		}

		// Extract text from worksheet
		complete, unread := extractWorksheetCells(&allText, worksheet, sharedStrings, spreadsheetTextLimit)
		if unread {
			unreadSheets++
		}
		if !complete || !writeWithin(&allText, "\n\n", spreadsheetTextLimit) {
			cut = true
			break
		}
	}

	// Comments after the sheets, so a comment cannot be mistaken for cell content.
	for _, commentFile := range commentFiles {
		if allText.Len() > MaxTotalTextBytes {
			break
		}
		// extractWordXMLText is named for Word but is a generic XML-to-text strip: its w:p, w:tab and
		// fldSimple rules simply do not match here, and what remains — remove every tag, decode
		// entities, collapse whitespace — is exactly what a comments part needs.
		commentText, err := extractWordXMLText(commentFile, false)
		if err == nil && commentText != "" {
			allText.WriteString("--- COMMENTS ---\n")
			allText.WriteString(commentText)
			allText.WriteString("\n\n")
		}
	}

	appendExternalRelationshipTargets(&allText, pkg)

	// Every remaining XML part, minus a justified exclusion list — see ooxml_auxiliary.go. This is
	// what covers xl/tables/tableN.xml, whose column headings are user-authored and live in a `name`
	// ATTRIBUTE, and xl/charts/chartN.xml.
	xlsxRead := make(map[string]bool)
	markRead(xlsxRead, worksheets, commentFiles, sharedStringsFiles, []*zip.File{corePropsFile})
	appendAuxiliaryParts(&allText, pkg, xlsxRead)

	content.Text = allText.String()
	if cut {
		content.ExtractionWarning = "Excel Spreadsheet was only partly read (the document text limit " +
			"was reached), so text after the limit was NOT scanned"
		content.ExtractionCause = coverage.CauseCutShort
	} else if unreadSheets > 0 {
		// A worksheet with cells from which no cell text was read is not an empty sheet: the reader
		// did not understand it. The words carry no value and no name.
		content.ExtractionWarning = fmt.Sprintf("Excel Spreadsheet: %d worksheet(s) hold cells from which no cell "+
			"text was read, so their content was NOT scanned", unreadSheets)
		content.ExtractionCause = coverage.CauseUnparseable
	}

	// Extract metadata from core.xml if available
	if corePropsFile != nil {
		extractCoreProps(corePropsFile, content)
	}

	// Count words and characters
	content.WordCount = countWords(content.Text)
	content.CharCount = len(content.Text)
	content.LineCount = strings.Count(content.Text, "\n") + 1

	return content, nil
}

// extractPptxText extracts text from a PowerPoint presentation
func extractPptxText(files []*zip.File, content *TextContent) (*TextContent, error) {
	// Find all presentation content files. Slides come from the presentation's
	// relationships unioned with the conventional name matched case-insensitively
	// (see ooxml_parts.go); pkg also resolves each slide's notes through its own
	// relationships part, rather than guessing by position.
	pkg := newOOXMLPackage(files)
	presentationParts := unionParts(
		pkg.relatedParts("", "officeDocument"),
		[]*zip.File{pkg.lookup("ppt/presentation.xml")},
	)

	var relSlides, relMasters []*zip.File
	for _, pres := range presentationParts {
		relSlides = append(relSlides, pkg.relatedParts(pres.Name, "slide")...)
		relMasters = append(relMasters, pkg.relatedParts(pres.Name, "slideMaster")...)
	}

	slides := unionParts(relSlides, pkg.matching("ppt/slides/slide"))
	masters := unionParts(relMasters, pkg.matching("ppt/slideMasters/"))
	corePropsFile := pkg.lookup("docProps/core.xml")

	content.BodyParts = len(slides) + len(masters)

	// Order slides and masters by their numeric index. zip.OpenReader returns
	// entries in the archive's central-directory order, which the producer
	// controls and is NOT guaranteed to be slideN order — a re-saved or
	// tool-generated deck can interleave them, which would both mislabel
	// "--- Slide N ---" and emit content out of reading order.
	sortByNumericSuffix(slides)
	sortByNumericSuffix(masters)

	// Process slides, notes, and masters
	var allText strings.Builder

	// The notes parts whose text is actually extracted below, so the auxiliary pass does not read
	// them a second time.
	var notesRead []*zip.File

	// Process slides
	for i, slide := range slides {
		// Stop once cumulative extracted text hits the cap (LOW-1).
		if allText.Len() > MaxTotalTextBytes {
			break
		}
		slideNum := i + 1
		allText.WriteString(fmt.Sprintf("--- Slide %d ---\n", slideNum))

		slideText, err := extractTextFromXML(slide, "//a:t")
		if err == nil {
			allText.WriteString(slideText)
		}

		// Attach the notes that actually belong to THIS slide, resolved through
		// the slide's .rels. The previous code paired notes[i] with slides[i] by
		// position, but notesSlideN is not aligned with slideN — decks routinely
		// have notes on only some slides and in a different order — so a slide
		// got another slide's speaker notes (or none), mislabeling where that
		// text, and any PII in it, came from.
		if notesFile := pptxNotesForSlide(slide, pkg); notesFile != nil {
			notesRead = append(notesRead, notesFile)
			notesText, err := extractTextFromXML(notesFile, "//a:t")
			if err == nil && notesText != "" {
				allText.WriteString("\n[SPEAKER NOTES]\n")
				allText.WriteString(notesText)
			}
		}
		allText.WriteString("\n\n")
	}

	// Process master slides
	for i, master := range masters {
		// Stop once cumulative extracted text hits the cap (LOW-1).
		if allText.Len() > MaxTotalTextBytes {
			break
		}
		allText.WriteString(fmt.Sprintf("--- Master %d ---\n", i+1))
		masterText, err := extractTextFromXML(master, "//a:t")
		if err == nil {
			allText.WriteString(masterText)
		}
		allText.WriteString("\n\n")
	}

	appendExternalRelationshipTargets(&allText, pkg)

	// Every remaining XML part, minus a justified exclusion list — see ooxml_auxiliary.go. This
	// covers ppt/comments/modernComment_*.xml (PowerPoint review comments, the direct analogue of the
	// Word and Excel comments already read), ppt/tags/tagN.xml, and ppt/presentation.xml itself.
	//
	// presentationParts is deliberately NOT marked read. Those parts are resolved here only to
	// follow their relationships to the slides and masters; no pass extracts their text, and
	// conflating "resolved" with "scanned" is exactly why presentation-level text was missed (#680).
	pptxRead := make(map[string]bool)
	markRead(pptxRead, slides, masters, notesRead, []*zip.File{corePropsFile})
	appendAuxiliaryParts(&allText, pkg, pptxRead)

	content.Text = allText.String()
	content.PageCount = len(slides)

	// Extract metadata from core.xml if available
	if corePropsFile != nil {
		extractCoreProps(corePropsFile, content)
	}

	// Count words and characters
	content.WordCount = countWords(content.Text)
	content.CharCount = len(content.Text)
	content.LineCount = strings.Count(content.Text, "\n") + 1

	return content, nil
}

// extractOdtText extracts text from an OpenDocument Text file
func extractOdtText(files []*zip.File, content *TextContent) (*TextContent, error) {
	// Find content and style files. ODF has no relationship parts, but the entry
	// names are still producer-controlled, so match them case-insensitively for the
	// same reason the OOXML paths do (ooxml_parts.go).
	pkg := newOOXMLPackage(files)
	contentFile := pkg.lookup("content.xml")
	stylesFile := pkg.lookup("styles.xml")
	metaFile := pkg.lookup("meta.xml")

	if contentFile == nil {
		return content, fmt.Errorf("content.xml not found in the archive")
	}
	content.BodyParts = 1

	// Extract text from content.xml
	docText, err := extractTextFromXML(contentFile, "//text:p")
	if err != nil {
		return content, err
	}

	// Combine content with styles (headers/footers)
	var allText strings.Builder
	allText.WriteString(docText)

	// Extract headers/footers from styles.xml
	if stylesFile != nil {
		stylesText, err := extractTextFromXML(stylesFile, "//text:p")
		if err == nil && stylesText != "" {
			allText.WriteString("\n\n--- STYLES/HEADERS/FOOTERS ---\n")
			allText.WriteString(stylesText)
		}
	}

	content.Text = allText.String()

	// Extract metadata from meta.xml if available
	if metaFile != nil {
		extractOdfMeta(metaFile, content)
	}

	// Count words, characters, and paragraphs
	content.WordCount = countWords(content.Text)
	content.CharCount = len(content.Text)
	content.Paragraphs = strings.Count(content.Text, "\n\n") + 1
	content.LineCount = strings.Count(content.Text, "\n") + 1

	return content, nil
}

// extractOdsText extracts text from an OpenDocument Spreadsheet
func extractOdsText(files []*zip.File, content *TextContent) (*TextContent, error) {
	// Find the content.xml file which contains the spreadsheet data, matched
	// case-insensitively like the other container paths (ooxml_parts.go).
	pkg := newOOXMLPackage(files)
	contentFile := pkg.lookup("content.xml")
	metaFile := pkg.lookup("meta.xml")

	if contentFile == nil {
		return content, fmt.Errorf("content.xml not found in the archive")
	}
	content.BodyParts = 1

	// Extract text from content.xml
	// For ODS, we need to extract cell values
	docText, err := extractTextFromXML(contentFile, "//table:table-cell")
	if err != nil {
		return content, err
	}
	content.Text = docText

	// Extract metadata from meta.xml if available
	if metaFile != nil {
		extractOdfMeta(metaFile, content)
	}

	// Count words and characters
	content.WordCount = countWords(content.Text)
	content.CharCount = len(content.Text)
	content.LineCount = strings.Count(content.Text, "\n") + 1

	return content, nil
}

// extractOdpText extracts text from an OpenDocument Presentation
func extractOdpText(files []*zip.File, content *TextContent) (*TextContent, error) {
	// Find content and style files, matched case-insensitively like the other
	// container paths (ooxml_parts.go).
	pkg := newOOXMLPackage(files)
	contentFile := pkg.lookup("content.xml")
	stylesFile := pkg.lookup("styles.xml")
	metaFile := pkg.lookup("meta.xml")

	if contentFile == nil {
		return content, fmt.Errorf("content.xml not found in the archive")
	}
	content.BodyParts = 1

	// Extract text from content.xml
	docText, err := extractTextFromXML(contentFile, "//text:p")
	if err != nil {
		return content, err
	}

	// Combine content with styles (master slides)
	var allText strings.Builder
	allText.WriteString(docText)

	// Extract master slides from styles.xml
	if stylesFile != nil {
		stylesText, err := extractTextFromXML(stylesFile, "//text:p")
		if err == nil && stylesText != "" {
			allText.WriteString("\n\n--- MASTER SLIDES ---\n")
			allText.WriteString(stylesText)
		}
	}

	content.Text = allText.String()

	// Extract metadata from meta.xml if available
	if metaFile != nil {
		extractOdfMeta(metaFile, content)
	}

	// Count words and characters
	content.WordCount = countWords(content.Text)
	content.CharCount = len(content.Text)
	content.LineCount = strings.Count(content.Text, "\n") + 1

	return content, nil
}

// extractTextFromXML extracts text from an XML file using a simple pattern matching approach
func extractTextFromXML(file *zip.File, pattern string) (string, error) {
	// Open the XML file
	rc, err := file.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()

	// Read the content
	content, err := readZipEntryLimited(rc)
	if err != nil {
		return "", err
	}

	// For simplicity, we'll use regex to extract text
	// This is not a full XML parser but works for basic text extraction
	var result strings.Builder

	// Simplified approach: extract text between tags
	// This works for most Office XML formats where text is in <w:t>, <a:t>, or <text:p> tags
	var re *regexp.Regexp

	if pattern == "//w:t" {
		re = regexp.MustCompile(`<w:t[^>]*>(.*?)</w:t>`)
	} else if pattern == "//a:t" {
		// A run, or the end of a paragraph (#914). The start tag is anchored on whitespace or ">" so that
		// <a:tbl>, <a:tc> and <a:tailEnd/> are not taken for a run and do not swallow the text after them.
		re = regexp.MustCompile(`<a:t(?:\s[^>]*)?>(.*?)</a:t>|(</a:p>)`)
	} else if pattern == "//text:p" {
		re = regexp.MustCompile(`<text:p[^>]*>(.*?)</text:p>`)
	} else if pattern == "//table:table-cell" {
		re = regexp.MustCompile(`<table:table-cell[^>]*>.*?<text:p[^>]*>(.*?)</text:p>.*?</table:table-cell>`)
	} else {
		re = regexp.MustCompile(`<[^>]*>(.*?)</[^>]*>`)
	}

	// Also extract form fields for OpenDocument
	var formRe *regexp.Regexp
	if pattern == "//text:p" {
		formRe = regexp.MustCompile(`<form:text[^>]*form:current-value="([^"]*)"|<form:listbox[^>]*>.*?<form:option[^>]*form:current-selected="true"[^>]*form:value="([^"]*)"|<form:checkbox[^>]*form:current-state="([^"]*)"`)
	}

	matches := re.FindAllSubmatch(content, -1)

	// Runs of one DrawingML paragraph are joined with a space; a paragraph is ended with a newline, which
	// the validators do not read across (#914). An OpenDocument match is a whole paragraph, so it is ended
	// with the newline. Table cells (an ODS) are joined with a space: a cell is not a paragraph boundary.
	sep := " "
	if pattern == "//text:p" {
		sep = "\n"
	}
	for _, match := range matches {
		if len(match) > 2 && len(match[2]) > 0 {
			result.WriteString("\n")
			continue
		}
		if len(match) > 1 {
			text := decodeXMLEntities(string(match[1]))

			// Remove any XML tags that might be inside the text
			text = runTagRe.ReplaceAllString(text, "")

			result.WriteString(text)
			result.WriteString(sep)
		}
	}

	// Extract form field values for OpenDocument
	if formRe != nil {
		formMatches := formRe.FindAllSubmatch(content, -1)
		for _, match := range formMatches {
			for i := 1; i < len(match); i++ {
				if match[i] != nil {
					formValue := string(match[i])
					if formValue != "" {
						result.WriteString("[FORM:" + formValue + "] ")
					}
				}
			}
		}
	}

	// Clean up the text
	text := result.String()

	// Remove multiple spaces
	for strings.Contains(text, "  ") {
		text = strings.Replace(text, "  ", " ", -1)
	}

	// Add paragraph breaks
	if pattern == "//w:t" || pattern == "//text:p" || pattern == "//a:t" {
		text = regexp.MustCompile(`\s*\n\s*`).ReplaceAllString(text, "\n")
	}

	return text, nil
}

// extractSharedStringsSimple extracts shared strings from an Excel file
func extractSharedStringsSimple(file *zip.File) []string {
	if file == nil {
		return nil
	}

	// Open the shared strings file
	rc, err := file.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()

	// Read the content
	content, err := readZipEntryLimited(rc)
	if err != nil {
		return nil
	}

	// Extract strings using regex
	var result []string

	// Match <si> elements. The (?s) flag is mandatory, not cosmetic: a cell whose
	// text contains a line break (very common for multi-line answer lists) has
	// literal newlines inside its <si>, and without (?s) the `.` stops at them so
	// the element does not match at all. Because the shared-string table is
	// referenced *positionally* by <v> indices, a skipped entry does not merely
	// lose one string — it shifts every subsequent index, so unrelated cells
	// silently resolve to the wrong text. Measured on a real 15 KB spreadsheet:
	// 12 of 123 entries were skipped, first divergence at index 89.
	siMatches := sharedStringSiRe.FindAllSubmatch(content, -1)

	for _, siMatch := range siMatches {
		if len(siMatch) < 2 {
			continue
		}

		// Extract text from <t> elements. Same (?s) requirement, same reason.
		result = append(result, joinRuns(siMatch[1]))
	}

	return result
}

// xmlPrefix is the optional namespace prefix of a spreadsheet element's name (`x:` in `<x:c>`), and
// xmlAttrs the optional attributes of a start tag that is not self-closing. A workbook is free to bind
// the spreadsheet namespace to a prefix; ClosedXML and the Open XML SDK write `x:`.
const (
	xmlPrefix = `(?:[\w.-]+:)?`
	xmlAttrs  = `(?:\s(?:[^>]*[^/>])?)?`
)

// Shared-string and worksheet patterns are compiled once at package level rather
// than inside the per-element loops they are used in; the previous code rebuilt
// them for every <si> and every <row>.
var (
	sharedStringSiRe = regexp.MustCompile(`(?s)<` + xmlPrefix + `si>(.*?)</` + xmlPrefix + `si>`)
	sharedStringTRe  = regexp.MustCompile(`(?s)<` + xmlPrefix + `t` + xmlAttrs + `>(.*?)</` + xmlPrefix + `t>`)

	worksheetRowRe = regexp.MustCompile(`(?s)<` + xmlPrefix + `row` + xmlAttrs + `>(.*?)</` + xmlPrefix + `row>`)

	// Cells are matched in two stages because Go's RE2 has no lookahead and a
	// self-closing `<c r="B2"/>` must not be treated as an opening tag. The
	// attribute group deliberately requires the last character before `>` to not
	// be `/`, which is the RE2-compatible way to say "not self-closing".
	worksheetCellRe = regexp.MustCompile(`(?s)<` + xmlPrefix + `c(` + xmlAttrs + `)>(.*?)</` + xmlPrefix + `c>`)

	// Value extraction inside a single cell body. A formula result is written
	// `<v xml:space="preserve">` when it starts or ends with a space, so <v> takes
	// attributes as <t> does; `<v/>` holds nothing and is not a value.
	cellValueRe = regexp.MustCompile(`(?s)<` + xmlPrefix + `v` + xmlAttrs + `>(.*?)</` + xmlPrefix + `v>`)
	// An inline string is read whole: group 1 is the body of <is>, whose runs are joined with
	// sharedStringTRe as a shared string's are.
	cellInlineRe = regexp.MustCompile(`(?s)<` + xmlPrefix + `is>(.*?)</` + xmlPrefix + `is>`)
	cellTextRe   = regexp.MustCompile(`(?s)<` + xmlPrefix + `t` + xmlAttrs + `>(.*?)</` + xmlPrefix + `t>`)

	// phoneticRunRe is a phonetic run (<rPh>, a reading guide written after the text it reads). An
	// inline string is read without it: the reader used to take the first <t> of an inline string,
	// which is never a phonetic run, so a value followed by a guide in Latin letters
	// (`<t>VALUE</t><rPh><t>ABC</t></rPh>`) was reported, and joining the guide to it
	// (`VALUEABC`) would stop a check from seeing it. The shared-string reader still joins it, as it
	// always has.
	phoneticRunRe = regexp.MustCompile(`(?s)<` + xmlPrefix + `rPh` + xmlAttrs + `>.*?</` + xmlPrefix + `rPh>`)

	// worksheetRowAnyRe and worksheetCellAnyRe find a row and a cell with a body in a worksheet by
	// looser rules than the patterns above (any prefix that is a name, any attributes), so that a
	// worksheet the patterns above could not read from is still seen to have held cells.
	worksheetRowAnyRe = regexp.MustCompile(`<(?:[^\s<>/:]+:)?row[\s>]`)
	// A cell counts only when an element starts inside it: `<c r="A1" s="1"></c>` is a blank styled
	// cell written with an end tag, as some writers do, and holds nothing to read.
	worksheetCellAnyRe = regexp.MustCompile(`<(?:[^\s<>/:]+:)?c(?:\s(?:[^>]*[^/>])?)?>\s*<[^/]`)

	worksheetFormControlRe = regexp.MustCompile(`<formControlPr[^>]*defaultValue="([^"]*)"|<dataValidation[^>]*formula1="([^"]*)"`)

	sharedStringTypeRe = regexp.MustCompile(`\bt="s"`)

	// Named entities and numeric character references, matched in one alternation
	// so decodeXMLEntities can resolve each in a single non-overlapping pass.
	entityRe = regexp.MustCompile(`&(?:lt|gt|quot|apos|amp|#x[0-9a-fA-F]+|#[0-9]+);`)

	// runTagRe strips any markup left inside one extracted run. It was compiled inside the loop, once per
	// run: 0.26s of a 1.80s redaction of a 4 MiB slide (two profiled runs), now that the Office redactor
	// reads every copy back through this reader before writing it (#914).
	runTagRe = regexp.MustCompile(`<[^>]*>`)
)

// decodeXMLEntities expands the XML entities that appear in OOXML text runs.
//
// Every entity is decoded in a SINGLE pass, because any two-pass scheme
// re-reads its own output and invents markup that was never in the document.
// Both orderings are wrong in the same way:
//
//	`&amp;lt;`  is the encoded *literal* "&lt;" — expanding &amp; first, then
//	            &lt;, yields "<".
//	`&#38;lt;`  is the same literal written with a numeric reference —
//	            expanding numeric refs first, then &lt;, also yields "<".
//
// A single left-to-right pass that consumes each reference exactly once and
// never revisits the text it just wrote gets both cases right.
func decodeXMLEntities(s string) string {
	if !strings.ContainsRune(s, '&') {
		return s
	}

	return entityRe.ReplaceAllStringFunc(s, func(m string) string {
		switch m {
		case "&lt;":
			return "<"
		case "&gt;":
			return ">"
		case "&quot;":
			return "\""
		case "&apos;":
			return "'"
		case "&amp;":
			return "&"
		}

		// Numeric character reference: &#NNN; or &#xHHH;. Excel emits these for
		// characters outside the sheet's encoding.
		body := m[2 : len(m)-1]
		base, digits := 10, body
		if body[0] == 'x' || body[0] == 'X' {
			base, digits = 16, body[1:]
		}
		cp, err := strconv.ParseInt(digits, base, 32)
		// Leave anything unparseable or outside the valid Unicode scalar range
		// as written rather than emitting U+FFFD, so the raw form still reaches
		// the validators instead of becoming an unsearchable placeholder.
		if err != nil || cp <= 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) {
			return m
		}
		return string(rune(cp))
	})
}

// extractWorksheetText extracts text from a worksheet
func extractWorksheetText(file *zip.File, sharedStrings []string) string {
	var text strings.Builder
	extractWorksheetTextInto(&text, file, sharedStrings, spreadsheetTextLimit)
	return text.String()
}

// writeWithin appends s to b as far as b stays within limit bytes, and reports whether all of s
// was written. A cut never splits a character.
func writeWithin(b *strings.Builder, s string, limit int) bool {
	room := limit - b.Len()
	if len(s) <= room {
		b.WriteString(s)
		return true
	}
	if room < 0 {
		room = 0
	}
	for room > 0 && !utf8.RuneStart(s[room]) {
		room--
	}
	b.WriteString(s[:room])
	return false
}

// extractWorksheetTextInto appends the text of a worksheet to dst, as far as dst stays within
// limit bytes, and reports whether all of it was written. The text is written once, in place: a
// shared string shown by many cells is cut where the limit falls, not built in full and copied.
func extractWorksheetTextInto(dst *strings.Builder, file *zip.File, sharedStrings []string, limit int) bool {
	complete, _ := extractWorksheetCells(dst, file, sharedStrings, limit)
	return complete
}

// extractWorksheetCells is extractWorksheetTextInto, and also reports whether the worksheet held rows
// with cells in them from which no cell was read at all. That is the outcome of a worksheet written in
// a shape the patterns above do not know, whatever the shape is, and the caller reports it as not
// fully examined instead of as an empty sheet.
func extractWorksheetCells(dst *strings.Builder, file *zip.File, sharedStrings []string, limit int) (complete, unread bool) {
	if file == nil {
		return true, false
	}

	// Open the worksheet file
	rc, err := file.Open()
	if err != nil {
		return true, false
	}
	defer rc.Close()

	// Read the content
	content, err := readZipEntryLimited(rc)
	if err != nil {
		return true, false
	}

	// cellsRead counts the cells from which a value, an inline string or a text run was found, empty or not.
	cellsRead := 0

	// Extract rows
	// Find rows
	rowMatches := worksheetRowRe.FindAllSubmatch(content, -1)

	for _, rowMatch := range rowMatches {
		if len(rowMatch) < 2 {
			continue
		}

		rowStart := dst.Len()
		rowContent := rowMatch[1]

		// Find cells. This is a two-stage match: locate each non-self-closing
		// <c>…</c> first, then pull the value out of its body. The previous
		// single-pattern approach had two defects on real spreadsheets:
		//
		//  1. `<c[^>]*>` also matched a self-closing `<c r="B2"/>` (an empty,
		//     styled cell — 16 of 52 cells in one real sheet). Having consumed
		//     it as an opening tag, `.*?</c>` then ran on to the *next* cell's
		//     closing tag and reported that neighbour's value under the empty
		//     cell, dropping cells in the process.
		//  2. The inline-string and direct-text branches used a bare `<t>`,
		//     which does not match the attributed `<t xml:space="preserve">`
		//     Excel writes whenever a value has leading or trailing spaces.
		cellMatches := worksheetCellRe.FindAllSubmatch(rowContent, -1)

		// Also look for form controls in Excel
		formMatches := worksheetFormControlRe.FindAllSubmatch(rowContent, -1)

		for _, cellMatch := range cellMatches {
			if len(cellMatch) < 3 {
				continue
			}

			attrs, body := cellMatch[1], cellMatch[2]

			// Check if it's a shared string. Matched on a word boundary so a
			// different attribute ending in `t="s"` cannot be mistaken for the
			// cell type.
			isSharedString := sharedStringTypeRe.Match(attrs)

			// The first of the three shapes the cell holds. Each pattern runs once: a match is
			// kept, not tested and then run again.
			var cellText string
			if m := cellValueRe.FindSubmatch(body); m != nil {
				cellsRead++
				value := string(m[1])
				if isSharedString && len(sharedStrings) > 0 {
					// Shared strings are referenced positionally.
					index, err := strconv.Atoi(strings.TrimSpace(value))
					if err == nil && index >= 0 && index < len(sharedStrings) {
						cellText = sharedStrings[index]
					}
				} else {
					cellText = decodeXMLEntities(value)
				}
			} else if m := cellInlineRe.FindSubmatch(body); m != nil {
				cellsRead++
				cellText = joinRuns(phoneticRunRe.ReplaceAll(m[1], nil))
			} else if m := cellTextRe.FindSubmatch(body); m != nil {
				cellsRead++
				cellText = decodeXMLEntities(string(m[1]))
			}

			if cellText != "" {
				if !writeWithin(dst, cellText, limit) || !writeWithin(dst, "\t", limit) {
					return false, false
				}
			}
		}

		// Add form control values
		for _, formMatch := range formMatches {
			for i := 1; i < len(formMatch); i++ {
				if formMatch[i] != nil {
					formValue := string(formMatch[i])
					if formValue != "" {
						if !writeWithin(dst, "[FORM:"+formValue+"]\t", limit) {
							return false, false
						}
					}
				}
			}
		}

		// Add row to result
		if dst.Len() > rowStart {
			if !writeWithin(dst, "\n", limit) {
				return false, false
			}
		}
	}

	if cellsRead == 0 && worksheetRowAnyRe.Match(content) && worksheetCellAnyRe.Match(content) {
		return true, true
	}
	return true, false
}

// joinRuns returns the text of a shared-string entry or an inline string: the text of every <t> of its
// body, joined with nothing between, as the shared-string reader has always done. The text of a
// phonetic run (<rPh>) is a <t> of the body and is joined with the rest; the inline reader removes
// phonetic runs before it calls this (phoneticRunRe).
func joinRuns(body []byte) string {
	var b strings.Builder
	for _, m := range sharedStringTRe.FindAllSubmatch(body, -1) {
		b.WriteString(decodeXMLEntities(string(m[1])))
	}
	return b.String()
}

// numericSuffixRe pulls the trailing integer out of an OOXML part name such as
// "ppt/slides/slide12.xml" (→ 12) so parts can be ordered by index rather than
// by the archive's central-directory order.
var numericSuffixRe = regexp.MustCompile(`(\d+)\.xml$`)

// partNumber returns the trailing numeric index of a part name, or a large
// sentinel for non-standard names so they sort to the end deterministically.
func partNumber(name string) int {
	if m := numericSuffixRe.FindStringSubmatch(name); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return 1 << 30
}

// sortByNumericSuffix orders zip parts by their trailing numeric index (slide2
// before slide10), then by name as a stable tiebreak.
func sortByNumericSuffix(files []*zip.File) {
	sort.SliceStable(files, func(i, j int) bool {
		ni, nj := partNumber(files[i].Name), partNumber(files[j].Name)
		if ni != nj {
			return ni < nj
		}
		return files[i].Name < files[j].Name
	})
}

// pptxNotesForSlide resolves the notesSlide part that belongs to the given slide
// through the slide's own relationships, which is the authoritative link. Returns
// nil if the slide has no notes or its rels part is missing/unreadable. This
// replaces the previous positional pairing of notes[i] with slides[i], which
// mis-attached notes because notesSlideN is not aligned with slideN.
//
// Relationship lookup now goes through ooxmlPackage, so the slide's .rels part is
// found regardless of the case the producer used and the target is resolved by the
// shared relative-target rules rather than by trimming "../" by hand.
func pptxNotesForSlide(slide *zip.File, pkg *ooxmlPackage) *zip.File {
	notes := pkg.relatedParts(slide.Name, "notesSlide")
	if len(notes) == 0 {
		return nil
	}
	return notes[0]
}

// sortWorksheets sorts worksheets by sheet number
func sortWorksheets(worksheets []*zip.File) {
	// Extract sheet number from filename
	getSheetNumber := func(filename string) int {
		re := regexp.MustCompile(`sheet(\d+)\.xml`)
		matches := re.FindStringSubmatch(filename)
		if len(matches) >= 2 {
			num, err := strconv.Atoi(matches[1])
			if err == nil {
				return num
			}
		}
		return 9999 // Default high number for non-standard sheet names
	}

	// Sort worksheets by sheet number
	for i := 0; i < len(worksheets); i++ {
		for j := i + 1; j < len(worksheets); j++ {
			if getSheetNumber(worksheets[i].Name) > getSheetNumber(worksheets[j].Name) {
				worksheets[i], worksheets[j] = worksheets[j], worksheets[i]
			}
		}
	}
}

// extractCoreProps extracts metadata from the core.xml file
func extractCoreProps(file *zip.File, content *TextContent) {
	// Open the core properties file
	rc, err := file.Open()
	if err != nil {
		return
	}
	defer rc.Close()

	// Read the content
	xmlContent, err := readZipEntryLimited(rc)
	if err != nil {
		return
	}

	// Extract page count
	pageCountRe := regexp.MustCompile(`<Pages>(\d+)</Pages>`)
	pageCountMatch := pageCountRe.FindSubmatch(xmlContent)
	if len(pageCountMatch) > 1 {
		content.PageCount, _ = strconv.Atoi(string(pageCountMatch[1]))
	}

	// Extract word count
	wordCountRe := regexp.MustCompile(`<Words>(\d+)</Words>`)
	wordCountMatch := wordCountRe.FindSubmatch(xmlContent)
	if len(wordCountMatch) > 1 {
		wordCount, _ := strconv.Atoi(string(wordCountMatch[1]))
		if wordCount > 0 {
			content.WordCount = wordCount
		}
	}

	// Extract character count
	charCountRe := regexp.MustCompile(`<Characters>(\d+)</Characters>`)
	charCountMatch := charCountRe.FindSubmatch(xmlContent)
	if len(charCountMatch) > 1 {
		charCount, _ := strconv.Atoi(string(charCountMatch[1]))
		if charCount > 0 {
			content.CharCount = charCount
		}
	}
}

// extractOdfMeta extracts metadata from the meta.xml file in OpenDocument formats
func extractOdfMeta(file *zip.File, content *TextContent) {
	// Open the meta file
	rc, err := file.Open()
	if err != nil {
		return
	}
	defer rc.Close()

	// Read the content
	xmlContent, err := readZipEntryLimited(rc)
	if err != nil {
		return
	}

	// Extract page count
	pageCountRe := regexp.MustCompile(`<meta:page-count>(\d+)</meta:page-count>`)
	pageCountMatch := pageCountRe.FindSubmatch(xmlContent)
	if len(pageCountMatch) > 1 {
		content.PageCount, _ = strconv.Atoi(string(pageCountMatch[1]))
	}

	// Extract word count
	wordCountRe := regexp.MustCompile(`<meta:word-count>(\d+)</meta:word-count>`)
	wordCountMatch := wordCountRe.FindSubmatch(xmlContent)
	if len(wordCountMatch) > 1 {
		wordCount, _ := strconv.Atoi(string(wordCountMatch[1]))
		if wordCount > 0 {
			content.WordCount = wordCount
		}
	}

	// Extract character count
	charCountRe := regexp.MustCompile(`<meta:character-count>(\d+)</meta:character-count>`)
	charCountMatch := charCountRe.FindSubmatch(xmlContent)
	if len(charCountMatch) > 1 {
		charCount, _ := strconv.Atoi(string(charCountMatch[1]))
		if charCount > 0 {
			content.CharCount = charCount
		}
	}
}

// wordParagraphRe matches the paragraph element w:p, as a start tag, an empty tag or an end tag, and
// no other element whose name starts with "w:p".
var wordParagraphRe = regexp.MustCompile(`<w:p(?:\s[^>]*)?/?>|</w:p>`)

// wordTabRe matches a tab character: w:tab and the absolute position tab w:ptab.
var wordTabRe = regexp.MustCompile(`<w:p?tab[^>]*/?>`)

// extractWordXMLText extracts text from Word XML files (headers/footers). wordPart is true for a part
// of a Word document and false for the comments part of a spreadsheet.
func extractWordXMLText(file *zip.File, wordPart bool) (string, error) {
	rc, err := file.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()

	docContent, err := readZipEntryLimited(rc)
	if err != nil {
		return "", err
	}

	// Apply same cleaning as main document
	cleanedXML := string(docContent)
	if wordPart {
		// A Word part: text elements only (#1278). A spreadsheet's comments part is read with every
		// element's character data, as before: its author names are in <author>.
		cleanedXML = keepWordText(cleanedXML)
	}
	cleanedXML = wordParagraphRe.ReplaceAllString(cleanedXML, "\n")

	// Extract form fields from headers/footers
	formFieldRe := regexp.MustCompile(`<w:fldSimple[^>]*w:instr="[^"]*"[^>]*>(.*?)</w:fldSimple>`)
	// One pass, not one full-document scan per match. Rewriting inside a
	// FindAllStringSubmatch loop makes extraction O(matches x document): each
	// strings.Replace re-scans everything from the start. Measured on a .docx of
	// N form fields, cost grew ~2.5-3.3x per input doubling (linear is 2x) and a
	// 43KB file took 2.85s. ReplaceAllString is byte-identical here -- verified
	// against the loop on duplicate fields, empty values, and values containing
	// "$1"/"${x}", which are NOT re-expanded because template expansion applies
	// to the replacement string, not to the inserted capture.
	cleanedXML = formFieldRe.ReplaceAllString(cleanedXML, "[FORM:$1]")

	cleanedXML = wordTabRe.ReplaceAllString(cleanedXML, "\t")
	cleanedXML = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(cleanedXML, "")

	cleanedXML = decodeXMLEntities(cleanedXML)

	// Clean up whitespace
	cleanedXML = regexp.MustCompile(`[ ]+`).ReplaceAllString(cleanedXML, " ")
	cleanedXML = regexp.MustCompile(`\n\s*\n\s*\n+`).ReplaceAllString(cleanedXML, "\n\n")
	cleanedXML = strings.TrimSpace(cleanedXML)

	return cleanedXML, nil
}

// countWords counts the number of words in a text
func countWords(text string) int {
	// Split by whitespace and count non-empty words
	words := strings.Fields(text)
	return len(words)
}

// appendExternalRelationshipTargets writes the package's external relationship targets, if any, to
// the extracted text.
//
// Shared by all three OOXML formats because a hyperlink is stored the same way in each. Emitted under
// their own label rather than inline, so a URL cannot appear to be part of a sentence in the body and
// shift a validator's context judgement — several validators weigh surrounding words, and splicing
// link targets into prose would change the scoring of the prose.
//
// Nothing is written when there are no external links, so a document without them extracts
// byte-identically to before and no golden output moves.
func appendExternalRelationshipTargets(allText *strings.Builder, pkg *ooxmlPackage) {
	targets := pkg.externalRelationshipTargets()
	if len(targets) == 0 {
		return
	}
	if allText.Len() > MaxTotalTextBytes {
		return
	}
	allText.WriteString("\n\n--- LINK TARGETS ---\n")
	for _, t := range targets {
		if allText.Len() > MaxTotalTextBytes {
			break
		}
		allText.WriteString(t)
		allText.WriteString("\n")
	}
}

// customXml/item*.xml is deliberately NOT scanned, and this note records the measurement so the
// decision is not re-litigated from first principles.
//
// It looks like it should be: it is USER content (the Word document information panel, SharePoint
// content-type columns, any structured data an organisation binds to a template), it appears in 207 of
// 402 real Office documents, and nothing reads it — so a value there is a silent leak by the same
// argument that justified adding comments, footnotes, endnotes and hyperlink targets above.
//
// It was implemented, measured against 422 real containers, and REMOVED. It added 403 findings of which
// 337 were LOW and 34 MEDIUM, and sampling every type showed them to be false positives essentially
// throughout:
//
//	PHONE 210            "00372960...", "0011874.", "00125.37" — zero-padded record ids and decimal
//	                     amounts, not telephone numbers
//	DRIVERS_LICENSE 99   "00103566", "00109484" — sequential zero-padded row ids
//	SSN 27               nine-digit record ids
//	PERSON_NAME 30       "Hong Kong", "Saudi Arabia", "Amazon Web Services" — places and companies,
//	                     at confidence 93-100, i.e. in the band a reviewer actually reads
//
// The reason is structural rather than fixable by tuning: customXml holds a column-per-element schema
// dump, so it is mostly bare identifiers with no surrounding words, and every validator that leans on
// context has nothing to lean on. That is the opposite of a comment or a footnote, which is prose.
//
// An earlier estimate was positive and wrong, which is why this note exists: dumping each part's
// character data to a .txt and scanning THAT reported EMAIL, GMAIL and GOVERNMENT at confidence 100 and
// looked like a clear win. Scanning through the real pipeline is what showed the truth. Measure the
// channel you are changing, not a proxy for it.
//
// The part is still covered for REMOVAL — recordCoverageForRemainingParts rewrites a reported value
// wherever it physically appears, customXml included — so this is a detection gap and not a redaction
// leak. Reconsidering it needs a precision story for bare identifiers first, not another extraction
// call.

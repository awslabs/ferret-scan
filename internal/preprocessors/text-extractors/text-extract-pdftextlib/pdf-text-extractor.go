// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ledongthuc/pdf"
)

// TextContent represents the extracted text content from a PDF document
type TextContent struct {
	Filename string
	Text     string

	// PageCount is the document's REAL page count, always, even when only some of those pages were
	// read. It used to be overwritten with the page cap, which made it a lie in output the operator
	// reads: pdf_metadata_preprocessor formats PageCount as a reported field, so a 200-page document
	// was described as having 50 pages.
	PageCount int

	// PagesScanned is how many pages were actually visited. Equal to PageCount for a document under
	// the cap; below it when maxScannedPages fired.
	//
	// A separate field rather than a bool, because the disclosure has to be able to say WHICH numbers
	// it is talking about — "50 of 200" is actionable and "truncated" is not.
	PagesScanned int

	// PagesFailed is how many of the PagesScanned pages yielded no text because their
	// extraction returned an error or panicked.
	//
	// A separate field from PagesScanned for the reason PagesScanned is separate from
	// PageCount: the disclosure has to name WHICH numbers it is talking about. A page the
	// budget never reached and a page that was reached and failed are different facts with
	// different remedies — raise the budget, versus investigate or repair the file.
	//
	// This count previously existed as a local `failedPages` and was DISCARDED, under a
	// comment reading "Silent tracking of extraction completeness (no output)". Measured on
	// 60 real PDFs, whole-file extraction failed for 7 of them, so per-page failure is not
	// a hypothetical shape.
	PagesFailed int

	WordCount int
	CharCount int
	LineCount int
}

// Truncated reports that the page cap stopped extraction before the end of the document, so any
// value on a later page was never seen — and under this project's sink rule, never redacted either.
func (c *TextContent) Truncated() bool { return c.PagesScanned < c.PageCount }

// maxScannedPages bounds how many pages one PDF costs.
//
// The number is unchanged at 50. What changed is that it no longer destroys the page count and no
// longer applies in silence: measured before this, a 60-page PDF with an SSN on page 1 and six more
// on pages 55-60 reported exactly ONE finding, at exit 0, with files_skipped: 0, no
// files_not_examined, and an empty stderr. Six cleartext SSNs, unreported and unredacted, with
// nothing anywhere saying the scan had stopped.
//
// It is deliberately still a constant and still 50: raising it is a cost decision that wants a
// measurement behind it (see #626), and disclosure is correct at any value. The old comment called it
// "configurable", which it never was -- no config key, no flag, no override.
const maxScannedPages = 50

// ExtractText extracts text from a PDF document using ledongthuc/pdf.
//
// # The Flate-header fallback (#944)
//
// The library panics on a FlateDecode stream whose 2-byte zlib header is invalid. On a page content
// stream that costs one page; on a cross-reference stream or an object stream it costs the whole
// document, because nothing can be resolved without them — measured on main, a document whose page
// streams were intact reported 0 findings and "PDF library panic ... zlib: invalid header". So when
// the first attempt fails, the file is read into memory, every FlateDecode stream whose header is
// invalid gets a valid one written over those same 2 bytes (repairFlateHeaders), and extraction
// runs once more on that copy. The copy is never written anywhere. Offsets and /Length do not move,
// so the cross-reference data stays correct, and the deflate body and its Adler-32 trailer are
// untouched, so a stream whose body is also damaged still fails exactly as it did before.
func ExtractText(filePath string) (*TextContent, error) {
	name := filepath.Base(filePath)
	f, err := os.Open(filePath)
	if err != nil {
		return &TextContent{Filename: name}, fmt.Errorf("error opening PDF: %v", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return &TextContent{Filename: name}, fmt.Errorf("error opening PDF: %v", err)
	}

	content, err := extract(name, f, fi.Size())
	if err == nil {
		return content, nil
	}

	// Fallback only on failure, so a readable document is never touched by the repair.
	data := make([]byte, fi.Size())
	if _, rerr := f.ReadAt(data, 0); rerr != nil && rerr != io.EOF {
		return content, err
	}
	if repairFlateHeaders(data) == 0 {
		return content, err
	}
	if repaired, rerr := extract(name, bytes.NewReader(data), int64(len(data))); rerr == nil {
		return repaired, nil
	}
	// The first attempt's error names the original cause; report that one.
	return content, err
}

// extract runs one extraction over ra. A library panic is recovered here and reported by the
// phase it happened in, so the disclosure says WHICH part of the document was unreadable instead
// of "library panic": the cross-reference section (pdf.NewReader), the catalog or page tree
// (NumPage; on an object-stream document both live inside an object stream), or the form fields.
func extract(name string, ra io.ReaderAt, size int64) (content *TextContent, err error) {
	content = &TextContent{Filename: name}

	phase := "cross-reference section"
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s unreadable in %s: %v", phase, name, r)
		}
	}()

	r, err := pdf.NewReader(ra, size)
	if err != nil {
		return content, fmt.Errorf("error opening PDF: %v", err)
	}

	// The document's real page count, kept whether or not all of it is read.
	phase = "document catalog or page tree"
	content.PageCount = r.NumPage()

	// Bound the work, WITHOUT overwriting the count above. Every loop below iterates PagesScanned.
	content.PagesScanned = content.PageCount
	if content.PagesScanned > maxScannedPages {
		content.PagesScanned = maxScannedPages
	}

	// Pages are read in parallel by at most maxPageReaders goroutines, so the memory one document
	// costs is that of a few pages at a time and not of every page at once.
	resultChan := make(chan pageResult, content.PagesScanned)
	pages := make(chan int, content.PagesScanned)
	for i := 1; i <= content.PagesScanned; i++ {
		pages <- i
	}
	close(pages)
	readers := runtime.GOMAXPROCS(0)
	if readers > maxPageReaders {
		readers = maxPageReaders
	}
	// Each page may write its share of the text one document may write (maxDocumentText).
	share := maxDocumentText / max(1, content.PagesScanned)
	for g := 0; g < readers; g++ {
		go func() {
			for pageNum := range pages {
				func() {
					// readPage recovers a panic of its own. This recover keeps a result coming for
					// the page should anything else here panic, so the collection below never
					// waits for a page that will not arrive.
					defer func() {
						if rec := recover(); rec != nil {
							resultChan <- pageResult{pageNum: pageNum, err: fmt.Errorf("pdf page %d panicked: %v", pageNum, rec)}
						}
					}()
					resultChan <- readPage(r, pageNum, share)
				}()
			}
		}()
	}

	// Collect results in order
	pageTexts := make(map[int]string)
	failedPages := 0

	for i := 0; i < content.PagesScanned; i++ {
		result := <-resultChan
		if result.err != nil {
			failedPages++
			continue
		}
		pageTexts[result.pageNum] = result.text
	}

	// Assemble pages in correct order
	var buf bytes.Buffer
	for i := 1; i <= content.PagesScanned; i++ {
		if text, exists := pageTexts[i]; exists {
			// Preserve page structure with clear page boundaries
			if buf.Len() > 0 {
				buf.WriteString("\n--- PAGE BREAK ---\n")
			}
			buf.WriteString(text)
		}
	}

	// Extraction completeness is now REPORTED, not tracked silently. The caller turns a
	// non-zero PagesFailed into a coverage disclosure; see text_preprocessor.go.
	content.PagesFailed = failedPages

	// Extract form data (AcroForm fields)
	phase = "form fields (AcroForm)"
	formData, err := extractFormData(r)
	if err == nil && formData != "" {
		buf.WriteString("\n--- PDF Form Data ---\n")
		buf.WriteString(formData)
		buf.WriteString("\n")
	}
	// Silent handling of form data extraction errors

	// Set the extracted text
	content.Text = buf.String()

	// Clean up the text while preserving structure
	content.Text = cleanTextPreservingStructure(content.Text)

	// Validate extraction quality (silent check)
	validateExtractionQuality(content.Text)

	// Count words, characters, and lines
	content.WordCount = len(strings.Fields(content.Text))
	content.CharCount = len(content.Text)
	content.LineCount = strings.Count(content.Text, "\n") + 1

	return content, nil
}

// pageResult is the text of one page, or why it could not be read.
type pageResult struct {
	pageNum int
	text    string
	err     error
}

// maxPageReaders is how many pages of one document are read at once.
const maxPageReaders = 8

// readPage reads one page's text.
//
// A panic here would end the PROCESS, not the page: the recover in extract cannot see it, because a
// Go panic does not cross a goroutine boundary. The library panics on malformed input, so this
// recover turns that into a page that could not be read. Measured before it existed, 323 real PDFs
// and 24 deliberately damaged ones produced no such panic, so it is defence in depth; it is still
// worth having, because the alternative is a run that stops mid-way with no report at all.
func readPage(r *pdf.Reader, pageNum, textLimit int) (res pageResult) {
	defer func() {
		if rec := recover(); rec != nil {
			res = pageResult{pageNum: pageNum, err: fmt.Errorf("pdf page %d panicked: %v", pageNum, rec)}
		}
	}()
	p, err := pageAt(r, pageNum)
	if err != nil {
		return pageResult{pageNum: pageNum, err: err}
	}
	if p.V.IsNull() {
		return pageResult{pageNum: pageNum, err: fmt.Errorf("null page")}
	}
	text, err := extractPageText(p, textLimit)
	return pageResult{pageNum: pageNum, text: text, err: err}
}

// maxPageTreeNodes is how many page tree entries finding one page may look at.
const maxPageTreeNodes = 1 << 16

// pageAt is the library's Reader.Page: the page numbered num, counting from 1, found by walking down
// the page tree with each node's /Count, or a null page when there is none. It looks at most
// maxPageTreeDepth levels and maxPageTreeNodes entries deep; a page past them, as in a tree that
// refers to itself, is reported as not read.
func pageAt(r *pdf.Reader, num int) (pdf.Page, error) {
	num-- // now 0-indexed
	page := r.Trailer().Key("Root").Key("Pages")
	visited := 0
Search:
	for depth := 0; page.Key("Type").Name() == "Pages"; depth++ {
		if depth >= maxPageTreeDepth {
			return pdf.Page{}, limitError("the page tree is more than %d levels deep", maxPageTreeDepth)
		}
		count := int(page.Key("Count").Int64())
		if count < num {
			return pdf.Page{}, nil
		}
		kids := page.Key("Kids")
		for i := 0; i < kids.Len(); i++ {
			if visited++; visited > maxPageTreeNodes {
				return pdf.Page{}, limitError("more than %d page tree entries", maxPageTreeNodes)
			}
			kid := kids.Index(i)
			if kid.Key("Type").Name() == "Pages" {
				c := int(kid.Key("Count").Int64())
				if num < c {
					page = kid
					continue Search
				}
				num -= c
				continue
			}
			if kid.Key("Type").Name() == "Page" {
				if num == 0 {
					return pdf.Page{V: kid}, nil
				}
				num--
			}
		}
		break
	}
	return pdf.Page{}, nil
}

// extractFormData extracts form field data from PDF AcroForms
func extractFormData(r *pdf.Reader) (string, error) {
	var buf bytes.Buffer

	// Try to access the document catalog
	root := r.Trailer().Key("Root")
	if root.IsNull() {
		return "", fmt.Errorf("no document catalog found")
	}

	// Look for AcroForm dictionary
	acroForm := root.Key("AcroForm")
	if acroForm.IsNull() {
		return "", nil // No forms in this PDF
	}

	// Try to extract form fields
	fields := acroForm.Key("Fields")
	if fields.IsNull() {
		return "", nil
	}

	// Process form fields array
	if fields.Kind() == pdf.Array {
		array := fields
		for i := 0; i < array.Len(); i++ {
			field := array.Index(i)
			if !field.IsNull() {
				name, value := extractFieldNameValue(field)
				if name != "" && value != "" {
					// Include both field name and value for context and PII detection
					buf.WriteString(fmt.Sprintf("Name: %s Value: %s\n", name, value))
				}
			}
		}
	}

	return buf.String(), nil
}

// extractFieldNameValue extracts name and value from a single form field
func extractFieldNameValue(field pdf.Value) (string, string) {
	if field.Kind() != pdf.Dict {
		return "", ""
	}

	var fieldName, fieldValue string

	// Get field name
	t := field.Key("T")
	if !t.IsNull() && t.Kind() == pdf.String {
		fieldName = t.Text()
	}

	// Get field value - try different value keys
	v := field.Key("V")
	if !v.IsNull() {
		switch v.Kind() {
		case pdf.String:
			fieldValue = v.Text()
		case pdf.Name:
			fieldValue = v.Name()
		}
	}

	// If no value in V, try DV (default value)
	if fieldValue == "" {
		dv := field.Key("DV")
		if !dv.IsNull() {
			switch dv.Kind() {
			case pdf.String:
				fieldValue = dv.Text()
			case pdf.Name:
				fieldValue = dv.Name()
			}
		}
	}

	return fieldName, fieldValue
}

// cleanTextPreservingStructure cleans text while maintaining logical structure for PII detection
func cleanTextPreservingStructure(text string) string {
	// Split into lines for processing
	lines := strings.Split(text, "\n")
	var cleanedLines []string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			cleanedLines = append(cleanedLines, line)
		}
	}

	// Preserve line structure instead of flattening to spaces
	// This maintains context for validators (e.g., "SSN: 123-45-6789" stays on separate line)
	result := strings.Join(cleanedLines, "\n")

	// Remove tabs and replace with spaces (but keep line breaks)
	result = strings.ReplaceAll(result, "\t", " ")

	// Clean up excessive spaces within lines (but preserve line breaks)
	lines = strings.Split(result, "\n")
	for i, line := range lines {
		// Replace multiple spaces with single space within each line
		for strings.Contains(line, "  ") {
			line = strings.ReplaceAll(line, "  ", " ")
		}
		lines[i] = strings.TrimSpace(line)
	}

	return strings.Join(lines, "\n")
}

// validateExtractionQuality performs basic validation on extracted text
func validateExtractionQuality(text string) bool {
	if len(text) == 0 {
		return false
	}

	// Count printable vs non-printable characters
	printableCount := 0
	totalCount := len(text)

	for _, r := range text {
		// Allow standard printable characters, spaces, tabs, and newlines
		if (r >= 32 && r <= 126) || r == '\n' || r == '\r' || r == '\t' {
			printableCount++
		}
	}

	// If less than 80% of characters are printable, consider it potentially corrupted
	printableRatio := float64(printableCount) / float64(totalCount)
	if printableRatio < 0.8 {
		return false
	}

	// Check for reasonable word patterns (basic heuristic)
	words := strings.Fields(text)
	if len(words) == 0 {
		return false
	}

	// If average word length is extremely long or short, might indicate corruption
	totalWordLength := 0
	for _, word := range words {
		totalWordLength += len(word)
	}
	avgWordLength := float64(totalWordLength) / float64(len(words))

	// Reasonable average word length is between 2 and 15 characters
	if avgWordLength < 2 || avgWordLength > 15 {
		return false
	}

	return true
}

// extractPageText extracts a page's text in reading order.
//
// # Why this no longer reconstructs rows
//
// It used to call GetTextByRow, re-sort the rows by average Y, and rebuild each row from its text
// elements with gap-based spacing — about 90 lines whose stated purpose was "better spacing". Measured
// against `pdftotext -layout` on 40 real PDFs, that reconstruction was worse than the library's own
// plain text on every axis it was supposed to improve:
//
//	                              row reconstruction   GetPlainText
//	reading order correct                12 of 40         32 of 40
//	reading order INVERTED               15 of 40          3 of 40
//	expected token absent entirely       13 of 40          5 of 40
//	word recall vs pdftotext                88.1%            94.2%
//	adjacent words glued together           6.41%            5.49%
//	findings across the corpus                231              254
//
// So it inverted reading order on 15 of 40 documents, dropped text outright on 13, and glued MORE
// words than the code it was preferred over. GetPlainText was already the fallback for when
// GetTextByRow errored; it is now simply the path.
//
// # Why reading order is not cosmetic here
//
// Several detections are cross-line: a label above its value (the passport and medicalid validators
// both rely on it), the before/after window that drives keyword proximity and therefore confidence,
// and table header to data row association. On an inverted page every one of those reads the document
// backwards, so a label follows its value instead of preceding it. That is a recall loss, and an
// invisible one — the findings that survive look normal. The corpus measurement above bears it out:
// +23 findings from ordering and completeness alone.
//
// # Why not simply flip the comparator
//
// Because the sort was not uniformly backwards. Sorting descending, or not sorting at all, both moved
// the corpus from 15 inverted to 5 — fixing the 15 and breaking 5 that had been correct. The Y values
// reaching that comparator are not consistently oriented: a producer may emit a flipped CTM, so
// ascending Y is reading order for some pages and reverse order for others. Any single comparator is
// therefore wrong for one population, which is why the fix is to stop deciding order from Y at all and
// take the content-stream order the library already produces.
//
// # Why it walks the content stream itself
//
// GetPlainText drops the word gaps a TJ array states and every line move, so a TeX-style page reads
// as one glued run and reports nothing (#1113). walkPageText is GetPlainText's own operator switch,
// in the same content-stream order, plus a space for a TJ gap or for a run a little above or below
// the one before it, and a newline for a run on another line; see page_walk.go.
func extractPageText(p pdf.Page, textLimit int) (string, error) {
	return walkPage(p, true, textLimit)
}

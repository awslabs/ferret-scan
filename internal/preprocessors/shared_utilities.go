// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MetadataFormatter provides common metadata formatting functions
type MetadataFormatter struct{}

// NewMetadataFormatter creates a new metadata formatter
func NewMetadataFormatter() *MetadataFormatter {
	return &MetadataFormatter{}
}

// FormatMetadataField formats a metadata field with proper key-value formatting
func (mf *MetadataFormatter) FormatMetadataField(key, value string) string {
	if value == "" {
		return ""
	}
	return fmt.Sprintf("%s: %s\n", key, value)
}

// FormatDateField formats a date field with consistent formatting
func (mf *MetadataFormatter) FormatDateField(key string, date time.Time) string {
	if date.IsZero() {
		return ""
	}
	return fmt.Sprintf("%s: %s\n", key, date.Format("2006:01:02 15:04:05-07:00"))
}

// FormatNumericField formats a numeric field, only including it if greater than zero
func (mf *MetadataFormatter) FormatNumericField(key string, value int) string {
	if value <= 0 {
		return ""
	}
	return fmt.Sprintf("%s: %d\n", key, value)
}

// FormatBooleanField formats a boolean field, only including it if true
func (mf *MetadataFormatter) FormatBooleanField(key string, value bool) string {
	if !value {
		return ""
	}
	return fmt.Sprintf("%s: true\n", key)
}

// FormatPropertiesMap formats a map of additional properties
func (mf *MetadataFormatter) FormatPropertiesMap(properties map[string]string, excludeKeys []string) string {
	var result strings.Builder

	// Create exclusion map for faster lookup
	exclude := make(map[string]bool)
	for _, key := range excludeKeys {
		exclude[key] = true
	}

	// Emit in sorted key order. Ranging the map directly would follow Go's
	// randomized iteration order, so the extracted-text payload — and therefore
	// the line number every finding below it is reported against — would differ
	// between two scans of the same file.
	keys := make([]string, 0, len(properties))
	for key := range properties {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		if value := properties[key]; !exclude[key] && value != "" {
			result.WriteString(mf.FormatMetadataField(key, value))
		}
	}

	return result.String()
}

// CalculateTextMetrics calculates word count, character count, and line count for text
func (mf *MetadataFormatter) CalculateTextMetrics(text string) (wordCount, charCount, lineCount int) {
	wordCount = len(strings.Fields(text))
	charCount = len(text)
	lineCount = len(strings.Split(text, "\n"))
	return
}

// FileExtensionValidator provides common file extension validation functions
type FileExtensionValidator struct {
	imageExtensions    map[string]bool
	pdfExtensions      map[string]bool
	officeExtensions   map[string]bool
	audioExtensions    map[string]bool
	videoExtensions    map[string]bool
	vectorExtensions   map[string]bool
	richTextExtensions map[string]bool
	archiveExtensions  map[string]bool
}

// NewFileExtensionValidator creates a new file extension validator
func NewFileExtensionValidator() *FileExtensionValidator {
	return &FileExtensionValidator{
		imageExtensions: map[string]bool{
			".jpg":  true,
			".jpeg": true,
			".tiff": true,
			".tif":  true,
			".png":  true,
			".gif":  true,
			".bmp":  true,
			".webp": true,
			// HEIF family (#1158). The iPhone's default photo format was skipped as an unsupported
			// type, so a folder synced from a phone reported nothing: the same picture and the same
			// EXIF block read "GPS 100" as .jpg and 0 findings as .heic. The Exif and XMP live in
			// ITEMS of the ISO base media container, which the exiflib HEIF reader follows; .avif
			// is the same container and the same reader (measured on a Pillow-written file).
			".heic": true,
			".heif": true,
			".avif": true,
		},
		pdfExtensions: map[string]bool{
			".pdf": true,
		},
		officeExtensions: map[string]bool{
			".docx": true,
			".xlsx": true,
			".pptx": true,
			// Macro-enabled OOXML. Absent from this map, the router's isBinaryDocument
			// -- which derives from IsOfficeFile here -- said no, so .docm/.xlsm/.pptm
			// were never routed to a preprocessor at all: 0 findings at exit 0 for
			// content an identically-built .docx reports (#497). They are the same ZIP
			// container with a different content type plus a vbaProject.bin, so the
			// existing readers handle them unchanged.
			".docm": true,
			".xlsm": true,
			".pptm": true,
			".odt":  true,
			".ods":  true,
			".odp":  true,
			// ODF TEMPLATES. Absent from this map, a template was refused as an
			// unsupported type before any preprocessor was consulted, so its meta.xml
			// was never read -- while the identical value in a .odt is reported. ODF 1.3
			// §3.3 gives templates their own media types, but the package layout,
			// including meta.xml, is unchanged, so the existing ODF reader handles them
			// as-is. Measured on 6 real .ott files: 6 of 6 carry meta.xml, holding
			// meta:initial-creator, dc:creator and dc:title -- a CV template with its
			// author's name reported 0 findings (#528). Same shape as the .docm/.xlsm/
			// .pptm omission above.
			".ott": true,
			".ots": true,
			".otp": true,
			// Legacy OLE compound-file formats. Absent from this map, the router
			// rejected them at CanProcessFile ("no files to preprocess") before any
			// preprocessor was consulted, so nothing in a .doc was ever scanned --
			// not its body text and not its author, company or template path.
			".doc": true,
			".xls": true,
			".ppt": true,
		},
		audioExtensions: map[string]bool{
			".mp3":  true,
			".flac": true,
			".wav":  true,
			".m4a":  true,
		},
		videoExtensions: map[string]bool{
			".mp4": true,
			".m4v": true,
			".mov": true,
			// The same ISO base media container as .mp4 with a 3GPP brand. Their absence here was a
			// SILENT miss, not a refusal: a .3gp carrying an SSN in its description reported
			// "No matches found." at exit 0 and disclosed nothing even under --fail-on-incomplete,
			// so the value was neither reported nor redacted. Much older phone and MMS footage is
			// still this format. See videoContainerExtensions in meta-extract-videolib, which this
			// has to agree with for the file to reach the extractor at all.
			".3gp": true,
			".3g2": true,
		},
		// VECTOR graphics whose text is extracted by an SVG-AWARE reader, not by
		// handing the file to the byte-sniffing plaintext path.
		//
		// The distinction this map exists to make is not "which extractor is nicer" but
		// WHICH VALIDATOR INPUT IS PRODUCED. An .svg sniffs as text, so the plaintext
		// preprocessor claimed it and handed over the whole document -- geometry
		// included. Measured at 9046dae on a 75KB SVG of integer-coordinate glyph
		// paths, the shape real icon and font SVGs carry: 1,313 findings, 1,143 of them
		// PHONE (122 HIGH), every one a path coordinate. Because the router runs EVERY
		// preprocessor that claims a file and concatenates the successes, an SVG-aware
		// extractor alone would not have fixed that -- the plaintext claim had to go,
		// or both texts would be scanned.
		//
		// Listing it here is what withdraws that claim: plaintext_preprocessor.go's
		// claimedByAnotherPreprocessor delegates to IsVectorFile, so one map decides
		// both who owns .svg and who must not. Same single-source-of-truth argument as
		// officeExtensions above, which the router's isBinaryDocument derives from.
		//
		// .svg is NOT added to isBinaryDocument: its bytes are text, so the router's
		// text branch is the correct gate, and a file named .svg holding binary is
		// still refused as an unsupported type rather than promised to a preprocessor.
		//
		// .emf, .wmf and .wdp are absent DELIBERATELY. They are binary metafiles with
		// no text reader in this tool, so they stay excluded from the embedded text
		// pipeline (embedded.SkipTextPipeline) rather than being claimed here and
		// reported as scanned-and-clean. See #314.
		vectorExtensions: map[string]bool{
			".svg": true,
		},
		// RICH TEXT whose prose is extracted by an RTF-AWARE reader rather than by handing the
		// markup to the byte-sniffing plaintext path.
		//
		// Same argument as vectorExtensions above, and the same measurement shape. An .rtf is ASCII
		// markup, so the plaintext preprocessor claimed it and handed over the control words too.
		// Measured at f91ad60 on a file produced by macOS `textutil` — the TextEdit and Pages
		// engine — holding an SSN and a card number: 0 findings, against 2 for the identical
		// content decoded to .txt, at exit 0 even under --fail-on-incomplete. A real producer
		// splits a value across formatting runs, `452-11-\f1\b 9384`, and no pattern matches
		// across that.
		//
		// The router runs EVERY preprocessor that claims a file and concatenates the successes, so
		// an RTF-aware extractor alone would not fix it — the plaintext claim has to go, or the raw
		// markup is scanned as well. Listing it here is what withdraws that claim, through the same
		// claimedByAnotherPreprocessor path, so one map decides both who owns .rtf and who must not.
		//
		// NOT added to isBinaryDocument: an RTF document is text except inside a \binN run, so the
		// router's text branch is the gate, with one RTF rule in it (#1252). A file named .rtf whose
		// first bytes carry the RTF signature is text whatever follows it: a picture stored as raw
		// bytes after \binN near the top made the byte-by-byte sniff call a real document binary,
		// and the file was skipped unread. Without the signature the sniff decides, as for any file:
		// text goes to the extractor, which scans a file that is not RTF as text rather than
		// returning it as empty (which would read as scanned-and-clean), and anything else is
		// refused with a reason and counted as not examined.
		richTextExtensions: map[string]bool{
			".rtf": true,
		},
		// Archives whose text members the archive preprocessor extracts.
		// .tar.gz/.tgz resolve through .gz/.tgz here; the extractor
		// distinguishes tar.gz from a single-file gzip by full suffix.
		archiveExtensions: map[string]bool{
			".zip": true,
			".tar": true,
			".tgz": true,
			".gz":  true,
		},
	}
}

// IsRichTextFile reports whether the file is rich text handled by the RTF-aware reader.
//
// The single source of truth for .rtf ownership: text_preprocessor.go claims it and dispatches to
// textextractrtftextlib, and plaintext_preprocessor.go withdraws its claim through this same
// predicate, so the two cannot drift about who owns the extension. The router's text sniff asks it
// too, before it takes the RTF signature as proof that a file is text (#1252).
func (fev *FileExtensionValidator) IsRichTextFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.richTextExtensions[ext]
}

// IsImageFile checks if the file is an image file
func (fev *FileExtensionValidator) IsImageFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.imageExtensions[ext]
}

// IsPDFFile checks if the file is a PDF file
func (fev *FileExtensionValidator) IsPDFFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.pdfExtensions[ext]
}

// IsOfficeFile checks if the file is an Office document
func (fev *FileExtensionValidator) IsOfficeFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.officeExtensions[ext]
}

// IsAudioFile checks if the file is an audio file
func (fev *FileExtensionValidator) IsAudioFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.audioExtensions[ext]
}

// IsVideoFile checks if the file is a video file
func (fev *FileExtensionValidator) IsVideoFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.videoExtensions[ext]
}

// IsArchiveFile checks if the file is an archive handled by the archive preprocessor
func (fev *FileExtensionValidator) IsArchiveFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.archiveExtensions[ext]
}

// IsVectorFile checks if the file is a vector graphic handled by an SVG-aware reader
func (fev *FileExtensionValidator) IsVectorFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	return fev.vectorExtensions[ext]
}

// GetImageExtensions returns all supported image extensions
func (fev *FileExtensionValidator) GetImageExtensions() []string {
	return fev.getExtensionsFromMap(fev.imageExtensions)
}

// GetPDFExtensions returns all supported PDF extensions
func (fev *FileExtensionValidator) GetPDFExtensions() []string {
	return fev.getExtensionsFromMap(fev.pdfExtensions)
}

// GetOfficeExtensions returns all supported Office extensions
func (fev *FileExtensionValidator) GetOfficeExtensions() []string {
	return fev.getExtensionsFromMap(fev.officeExtensions)
}

// GetAudioExtensions returns all supported audio extensions
func (fev *FileExtensionValidator) GetAudioExtensions() []string {
	return fev.getExtensionsFromMap(fev.audioExtensions)
}

// GetVideoExtensions returns all supported video extensions
func (fev *FileExtensionValidator) GetVideoExtensions() []string {
	return fev.getExtensionsFromMap(fev.videoExtensions)
}

// GetVectorExtensions returns all supported vector-graphic extensions
func (fev *FileExtensionValidator) GetVectorExtensions() []string {
	return fev.getExtensionsFromMap(fev.vectorExtensions)
}

// getExtensionsFromMap converts a map of extensions to a slice
func (fev *FileExtensionValidator) getExtensionsFromMap(extMap map[string]bool) []string {
	var extensions []string
	for ext := range extMap {
		extensions = append(extensions, ext)
	}
	return extensions
}

// GetFileExtension returns the lowercase file extension
func (fev *FileExtensionValidator) GetFileExtension(filePath string) string {
	return strings.ToLower(filepath.Ext(filePath))
}

// GetFileName extracts the filename from a file path
func (fev *FileExtensionValidator) GetFileName(filePath string) string {
	return filepath.Base(filePath)
}

// ProcessedContentBuilder helps build ProcessedContent structures consistently
type ProcessedContentBuilder struct {
	formatter *MetadataFormatter
}

// NewProcessedContentBuilder creates a new processed content builder
func NewProcessedContentBuilder() *ProcessedContentBuilder {
	return &ProcessedContentBuilder{
		formatter: NewMetadataFormatter(),
	}
}

// BuildSuccessContent creates a successful ProcessedContent structure
func (pcb *ProcessedContentBuilder) BuildSuccessContent(filePath, text, format, processorType string, pageCount int) *ProcessedContent {
	wordCount, charCount, lineCount := pcb.formatter.CalculateTextMetrics(text)

	return &ProcessedContent{
		OriginalPath:  filePath,
		Filename:      filepath.Base(filePath),
		Text:          text,
		Format:        format,
		WordCount:     wordCount,
		CharCount:     charCount,
		LineCount:     lineCount,
		PageCount:     pageCount,
		ProcessorType: processorType,
		Success:       true,
		Metadata:      make(map[string]interface{}),
	}
}

// BuildErrorContent creates a failed ProcessedContent structure
func (pcb *ProcessedContentBuilder) BuildErrorContent(filePath, format, processorType string, err error) *ProcessedContent {
	return &ProcessedContent{
		OriginalPath:  filePath,
		Filename:      filepath.Base(filePath),
		Text:          "",
		Format:        format,
		WordCount:     0,
		CharCount:     0,
		LineCount:     0,
		ProcessorType: processorType,
		Success:       false,
		Error:         err,
		Metadata:      make(map[string]interface{}),
	}
}

// RouterIntegrationHelper provides utilities for router integration
type RouterIntegrationHelper struct{}

// NewRouterIntegrationHelper creates a new router integration helper
func NewRouterIntegrationHelper() *RouterIntegrationHelper {
	return &RouterIntegrationHelper{}
}

// CreateEmbeddedMediaPath creates a path showing the relationship between original file and embedded media
func (rih *RouterIntegrationHelper) CreateEmbeddedMediaPath(originalFilePath, embeddedFileName string) string {
	return fmt.Sprintf("%s -> %s", filepath.Base(originalFilePath), embeddedFileName)
}

// FormatEmbeddedMediaSection formats embedded media content for inclusion in
// metadata text.
//
// The "--- Embedded Media N (name) ---" line is now DISPLAY ONLY: it tells a
// human reading the extracted text where an embedded item begins, and nothing
// parses it back. Two readers used to, and both let a document author choose the
// reported source of a finding just by typing this line as body text — the
// content router's extractEmbeddedMediaPath (deleted with the rest of the
// text-sniffing read side) and the METADATA validator's line loop. The real
// provenance travels out of band in ContentSection.SourceFile, set by the
// preprocessor that actually opened the archive member.
//
// So do not reintroduce a parser for this text, and do not "fix" a wrong
// attribution by escaping the parentheses or the name: an author still controls
// whatever a parser would read, and the structure carries the answer already.
func (rih *RouterIntegrationHelper) FormatEmbeddedMediaSection(index int, mediaName, content string) string {
	var result strings.Builder
	result.WriteString(fmt.Sprintf("\n--- Embedded Media %d (%s) ---\n", index+1, mediaName))
	result.WriteString(content)
	return result.String()
}

// SharedUtilities provides a centralized access point for all shared utilities
type SharedUtilities struct {
	Formatter          *MetadataFormatter
	ExtensionValidator *FileExtensionValidator
	ContentBuilder     *ProcessedContentBuilder
	RouterHelper       *RouterIntegrationHelper
}

// NewSharedUtilities creates a new shared utilities instance
func NewSharedUtilities() *SharedUtilities {
	return &SharedUtilities{
		Formatter:          NewMetadataFormatter(),
		ExtensionValidator: NewFileExtensionValidator(),
		ContentBuilder:     NewProcessedContentBuilder(),
		RouterHelper:       NewRouterIntegrationHelper(),
	}
}

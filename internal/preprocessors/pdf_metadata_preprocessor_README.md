# PDFMetadataPreprocessor

The PDFMetadataPreprocessor is a specialized preprocessor that extracts metadata from PDF documents. It's part of the refactored metadata preprocessing system that replaced the monolithic MetadataPreprocessor.

## Overview

This preprocessor focuses exclusively on PDF document metadata extraction, providing:
- Document properties and metadata extraction
- PDF version and structure information
- Comprehensive error handling for PDF-specific scenarios
- Support for encrypted and password-protected PDFs
- Resource management and timeout handling
- Observability and debug logging

## Supported File Types

The PDFMetadataPreprocessor supports:

- **PDF** (`.pdf`) - All PDF versions and variants

## ProcessorType

When processing files, this preprocessor sets the `ProcessorType` field to `"pdf_metadata"`. This identifier allows validators to determine which preprocessor was used and make appropriate processing decisions.

## Usage

### Basic Usage

The preprocessor is automatically registered with the router system and doesn't require direct instantiation in most cases:

```go
// The preprocessor is automatically available through the router
// PDF files are automatically routed to this preprocessor
```

### Direct Usage

For direct usage or testing:

```go
import "ferret-scan/internal/preprocessors"

// Create a new PDF metadata preprocessor
processor := preprocessors.NewPDFMetadataPreprocessor()

// Check if it can process a file
if processor.CanProcess("document.pdf") {
    // Process the file
    result, err := processor.Process("document.pdf")
    if err != nil {
        // Handle error
    }

    // Use the extracted metadata
    fmt.Printf("Extracted text: %s\n", result.Text)
    fmt.Printf("Processor type: %s\n", result.ProcessorType) // "pdf_metadata"
}
```

## Where the values come from (#1157)

Title, Author, Subject, Keywords, Creator, Producer and the two dates are read through a PDF parser
(`github.com/ledongthuc/pdf`), from two places:

1. **The trailer's Info dictionary.** How the dictionary is laid out in the file (one line or many,
   no space after `obj`, parentheses in a value, an object stream, a UTF-16 hex or octal-escaped
   string, an appended revision) does not matter: the parser follows the trailer's `/Info`
   reference. Strings are decoded as PDF text strings: UTF-16BE or UTF-16LE by byte order mark,
   UTF-8 with a byte order mark, UTF-8 without one when the bytes are valid multi-byte UTF-8, and
   PDFDocEncoding otherwise. A file encrypted with an empty user password is decrypted; the PKCS#7
   padding the parser leaves on an AES-encrypted string is removed.
2. **The catalog's XMP packet** (`/Metadata`), read with `internal/xmpmeta`: `dc:creator` is the
   Author, `dc:title` the Title, `dc:description` the Subject, `pdf:Keywords` the Keywords,
   `xmp:CreatorTool` the Creator and `pdf:Producer` the Producer. A value equal to the one already
   held for the field is reported once; a different one (a file re-saved by a tool that updated
   only one of the two) follows as one more line with the same label, so both are reported.

When the parser cannot open the file, the older byte-scanning path runs instead. It never runs on a
file the parser opened, and it reports no value for an encrypted file the parser could not decrypt:
those strings are ciphertext. A string the tool itself wrote is never reported (the placeholder
`[Encrypted or malformed data]` is gone).

Limits, each still true after #1157:

- `PageCount`, `Version` and `Encrypted` are still derived from the raw bytes.
- The values of a superseded revision (an incremental update's old author) are not reported once the
  current one is.
- The parser rejects a header other than `%PDF-1.0` to `%PDF-1.7`, a file whose last 100 bytes lack
  `%%EOF`, and an encryption it does not implement (AES-256). Those files take the byte-scanning
  path, or, when encrypted, are disclosed as below.
- A 40-bit or 64-bit RC4 file opens, but the parser derives the wrong string keys for it, so its
  values are not read and the file is disclosed.
- Other XMP properties (`dc:rights`, `dc:publisher`, ...) are not surfaced here.

A loss is disclosed, not silent: `pdf metadata may be incomplete: ...` for an encrypted file whose
document information could not be decrypted, an XMP packet that could not be decoded, and an XMP
packet cut at its size or value limit. See `docs/COVERAGE_DISCLOSURE.md`.

## Pictures (#1197)

A picture stored as an image XObject with `/Filter /DCTDecode` and no other filter is a JPEG file
byte for byte. `metaextractpdflib.ExtractPicturesForProcessing` walks every page's resources with
`github.com/pdfcpu/pdfcpu`, and the resources of every form they draw, writes each such picture to a
temporary file, and this preprocessor hands the files to the router as embedded parts, as the Office
preprocessor does with `word/media/`. The image reader's findings are attributed
`file.pdf -> page1-Im1.jpg` (the page the picture is first drawn on and the resource names leading
to it), and its text is a section with the image metadata rule set. A picture drawn twice is read
once. A PDF without a picture is processed exactly as before, with no declared sections.

The limits are the Office reader's: 50 MB per picture, 4,096 pictures, the 200 MB budget for the
file and the budget of the top-level file it belongs to. A picture a limit keeps out is named in the
file's note only when it holds an Exif, XMP or IPTC block. At the nesting bound nothing is written.
A JPEG behind a second filter, a JPEG 2000 stream and an inline image are not read and not noted.
There is no PDF redactor: a finding in a picture is left in cleartext, as every PDF finding is.

## Extracted Metadata

The preprocessor extracts comprehensive metadata from PDF documents:

### Document Properties
- Title, Author, Subject, Keywords
- Creator application and Producer
- Creation and modification dates
- Document version and PDF version

### Technical Information
- Page count and document structure
- Security settings and permissions
- Encryption status and password protection
- File size and optimization information

### Content Information
- Form fields and interactive elements
- Embedded fonts and resources
- Color space and image information
- Bookmarks and navigation structure

## Error Handling

The preprocessor implements comprehensive error handling for PDF-specific scenarios:

### Recoverable Errors
- **Encrypted PDFs**: Attempts to extract available metadata without decryption
- **Corrupted PDF structure**: Extracts partial metadata when possible
- **Version compatibility**: Handles older and newer PDF versions gracefully

### Non-Recoverable Errors
- **Severely corrupted files**: Fails with detailed error information
- **File size limits exceeded**: Respects configured resource limits
- **Unsupported PDF variants**: Returns appropriate error message

### Error Recovery Strategies
- **Retry**: Temporary file access issues, network problems
- **Graceful Degradation**: Extract available metadata when some data is corrupted
- **Skip**: Files that exceed size limits or are completely unreadable

## Resource Management

The preprocessor implements resource management for PDF processing:

### File Size Limits
- Standard PDF files: 100MB limit (configurable)
- Large document handling with streaming
- Automatic validation before processing

### Timeout Handling
- Processing timeout: 60 seconds (configurable for large documents)
- Context-based cancellation for long operations
- Graceful cleanup on timeout

### Memory Management
- Efficient memory usage for large PDFs
- Streaming processing for oversized documents
- Automatic cleanup after processing

## Observability

The preprocessor provides comprehensive observability features:

### Debug Logging
When debug logging is enabled, the preprocessor logs:
- PDF characteristics (version, page count, encryption status)
- Processing steps and timing information
- Error details and recovery attempts
- Resource usage statistics

### Performance Metrics
- Processing time per document
- Success/failure rates
- Document size distribution
- Error type frequency

### Structured Logging
All logs follow a consistent JSON structure:
```json
{
  "timestamp": "2024-01-15T10:30:45Z",
  "component": "pdf_metadata_preprocessor",
  "operation": "metadata_extraction",
  "file_path": "/path/to/document.pdf",
  "file_size": 5242880,
  "page_count": 25,
  "processing_time_ms": 300,
  "success": true,
  "encrypted": false,
  "pdf_version": "1.7"
}
```

## Integration with Validators

The `ProcessorType` field set to `"pdf_metadata"` allows validators to:
- Identify PDF-specific metadata content
- Apply document-specific validation rules
- Make processing decisions based on the source preprocessor
- Implement specialized handling for PDF metadata

## Configuration

The preprocessor respects global configuration settings:

### Resource Limits
- File size limits (configurable via environment variables)
- Processing timeouts (configurable via environment variables)
- Memory usage limits

### Observability
- Debug logging level (controlled by `--debug` flag)
- Performance metrics collection
- Error reporting verbosity

## Dependencies

The preprocessor uses the following internal libraries:
- `meta-extract-pdflib`: PDF metadata extraction library
- `observability`: Debug logging and metrics collection
- `shared_utilities`: Common file validation and formatting functions

## Testing

The preprocessor has comprehensive test coverage including:
- Unit tests for PDF processing and metadata extraction
- Error handling scenario testing (encrypted PDFs, corrupted files)
- Resource limit enforcement testing
- Observability integration testing
- Performance and timeout testing

Test files are located at:
- `tests/unit/preprocessors/pdf_metadata_preprocessor_test.go`
- Integration tests in `tests/integration/specialized_preprocessors_*_test.go`

## Migration from MetadataPreprocessor

This preprocessor replaces the PDF processing functionality from the monolithic `MetadataPreprocessor`. The migration maintains full backward compatibility:

- Same `Preprocessor` interface implementation
- Identical `ProcessedContent` output format
- Same error handling behavior
- Preserved observability features

## Performance Characteristics

### Typical Processing Times
- Small PDFs (< 1MB): 50-200ms
- Medium PDFs (1-10MB): 200-800ms
- Large PDFs (10-100MB): 800-3000ms

### Memory Usage
- Minimal memory footprint for metadata extraction
- No full document loading required
- Efficient cleanup after processing

## Special Considerations

### Encrypted PDFs
- Limited metadata extraction without password
- Graceful handling of password-protected documents
- Clear error messages for access restrictions

### Large Documents
- Streaming processing for oversized files
- Progressive timeout handling
- Memory-efficient metadata extraction

## Limitations

- Cannot extract metadata from severely corrupted PDFs
- Password-protected PDFs have limited metadata availability
- Some proprietary PDF variants may not be fully supported
- Processing time increases significantly with document size and complexity
- Embedded multimedia content metadata may not be fully extracted: of the pictures, only a JPEG
  stored under `/DCTDecode` alone is read (see Pictures above)

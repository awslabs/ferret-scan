# Preprocess-Only Mode User Guide

[← Back to Documentation Index](../README.md)

## Overview

The preprocess-only mode (`--preprocess-only` or `-p`) allows you to extract and view preprocessed text content from various file types without performing any sensitive data validation. This is useful for:

- **Content Inspection**: Understanding what text will be analyzed during validation
- **Debugging**: Troubleshooting preprocessing issues with specific file types
- **Text Extraction**: Using Ferret Scan as a text extraction tool for documents
- **Integration Testing**: Verifying that files can be properly processed before validation

## Supported File Types

### Text Files
- **Plain Text**: `.txt`, `.md`, `.json`, `.yaml`, `.yml`, `.xml`, `.csv`
- **Code Files**: `.py`, `.js`, `.go`, `.java`, `.cpp`, `.c`, `.h`, etc.
- **Configuration Files**: `.conf`, `.ini`, `.cfg`, `.env`

### Document Files
- **PDF Documents**: `.pdf` (text extraction, not OCR)
- **Microsoft Office**: `.docx`, `.xlsx`, `.pptx`
- **OpenDocument**: `.odt`, `.ods`, `.odp` — and their templates `.ott`, `.ots`, `.otp`

### Image Files (Metadata Only)
- **JPEG Images**: `.jpg`, `.jpeg` (EXIF metadata extraction)
- **Other Formats**: `.png`, `.gif`, `.bmp`, `.tiff`, `.webp` (metadata when available)

### Audio Files (Metadata Only)
- **Audio Formats**: `.mp3`, `.flac`, `.wav`, `.m4a` (metadata extraction, e.g. ID3 tags)

## Basic Usage

### Extract Text from a Single File

```bash
# Long form
ferret-scan --file document.pdf --preprocess-only

# Short form
ferret-scan --file document.pdf -p
```

### Extract Text from Multiple Files

```bash
# Process all files in a directory
ferret-scan --file documents/ --preprocess-only

# Process specific file types
ferret-scan --file "*.pdf" --preprocess-only

# Recursive processing
ferret-scan --file documents/ --recursive --preprocess-only
```

**Note**: Preprocessors are enabled by default (`--enable-preprocessors=true`). If you've disabled them with `--enable-preprocessors=false`, preprocess-only mode will not work since it requires preprocessors to extract content from files.

## Output Format

The preprocess-only mode outputs structured information for each file:

```
=== FILE: document.pdf ===
Processor: PDF Text Extractor
Status: Success
Content: 1,234 words, 7,890 characters, 5 pages

[Extracted text content appears here]

=== FILE: image.jpg ===
Processor: Metadata Extractor
Status: Success
Content: 15 words, 89 characters

Camera: Canon EOS 5D Mark IV
DateTime: 2024:01:15 14:30:22
GPS Latitude: 37.7749
GPS Longitude: -122.4194
```

### Summary Output (Multiple Files)

When processing multiple files, a summary is displayed:

```
=== SUMMARY ===
Files processed: 12
Files with errors: 2
```

## Advanced Usage

### Verbose Mode

Add `--verbose` to see additional processing details:

```bash
ferret-scan --file document.pdf --preprocess-only --verbose
```

### Debug Mode

Add `--debug` to see detailed preprocessing flow:

```bash
ferret-scan --file document.pdf --preprocess-only --debug
```

### Configuration Files

Use configuration files to customize preprocessing behavior:

```bash
ferret-scan --file document.pdf --preprocess-only --config ferret.yaml
```

Example configuration:
```yaml
defaults:
  enable_preprocessors: true

preprocessors:
  text_extraction:
    enabled: true
```

The 10MB per-part extraction limit is a compile-time constant (`officelib.MaxXMLSize`), not a
config key. An earlier version of this example showed `max_file_size: 10485760` under
`text_extraction`; that key does not exist, and supplying it prints
`Warning: unknown config key "max_file_size" — ignored (check for a typo)`. See
[Quotas and Limits](../reference/quotas-and-limits.md).

### Profile-Based Processing

Use profiles for different preprocessing scenarios:

```bash
ferret-scan --file documents/ --preprocess-only --config ferret.yaml --profile text-extraction
```

## Error Handling

### Common Error Messages

#### No Files to Preprocess
```
No files to preprocess
```
**Cause**: No supported files found in the specified path
**Solution**: Check file paths and ensure files have supported extensions

#### All Available Preprocessors Failed
```
=== FILE: corrupted.pdf ===
Status: Error - All available preprocessors failed to process this file
```
**Cause**: File is corrupted, encrypted, or in an unsupported format
**Solution**: Verify file integrity and format

#### Unsupported File Type
```
=== FILE: unknown.xyz ===
Status: Error - No suitable preprocessor found for this file type
```
**Cause**: File extension is not supported by any preprocessor
**Solution**: Use supported file types or convert the file

#### Permission Denied
```
=== FILE: restricted.pdf ===
Status: Error - Permission denied reading file
```
**Cause**: Insufficient file system permissions
**Solution**: Check file permissions and access rights

#### Preprocessors Disabled
```
Error: --preprocess-only requires preprocessors to be enabled
Remove --enable-preprocessors=false or use --enable-preprocessors=true
```
**Cause**: Preprocessors have been explicitly disabled with `--enable-preprocessors=false`
**Solution**: Remove the `--enable-preprocessors=false` flag or change it to `--enable-preprocessors=true` (which is the default)

### Empty Content Handling

Files with no extractable content are handled gracefully:

```
=== FILE: empty.pdf ===
Processor: PDF Text Extractor
Status: Success

[No text content found - PDF may contain only images or be empty]
```

## Integration with Other Tools

### Shell Scripting

```bash
#!/bin/bash
# Extract text from all PDFs in a directory
for file in *.pdf; do
    echo "Processing: $file"
    ferret-scan --file "$file" --preprocess-only --quiet
    echo "---"
done
```

### Pipeline Processing

```bash
# Extract text and pipe to other tools
ferret-scan --file document.pdf --preprocess-only | grep -i "confidential"

# Save extracted text to file
ferret-scan --file document.pdf --preprocess-only > extracted_text.txt
```

## Limitations

### What Preprocess-Only Mode Does NOT Do

- **No Validation**: Does not detect sensitive data patterns
- **No Redaction**: Does not redact or modify files
- **No OCR**: Does not perform optical character recognition on images
- **No Audio Speech-to-Text**: Audio files are processed for metadata only; speech content is not converted to text

### File Size Limits

- Default maximum file size: 10MB per file
- Configurable via configuration files
- Large files may require increased memory allocation

### Memory Considerations

- Text content is loaded into memory during processing
- Large documents may require significant memory
- Memory is automatically cleaned after processing

## Incompatible Flags

The following flags cannot be used with `--preprocess-only`:

- `--enable-redaction`: Redaction requires validation results
- `--output`: Preprocess-only outputs directly to stdout
- `--show-match`: No matches are generated in preprocess-only mode
- `--generate-suppressions`: No validation results to suppress
- `--suppression-file`: No validation performed
- `--show-suppressed`: No validation results to suppress

## Troubleshooting

### Performance Issues

If preprocessing is slow:
1. Check file sizes and reduce if necessary
2. Use `--debug` to identify bottlenecks
3. Process files individually to isolate issues

### Memory Issues

If you encounter out-of-memory errors:
1. Process files individually instead of in batches
2. Increase available memory for the process
3. Check for very large files that may need special handling

### Encoding Issues

If text appears garbled:
1. Ensure files are in supported character encodings (UTF-8 preferred)
2. Check if files are corrupted or encrypted
3. Try processing with `--debug` to see detailed error messages

## Examples by File Type

### PDF Documents
```bash
# Extract text from PDF
ferret-scan --file report.pdf --preprocess-only

# Process multiple PDFs
ferret-scan --file "*.pdf" --preprocess-only
```

#### Word gaps and line breaks in PDF text

A PDF does not always store the spaces between its words. TeX, and many other typesetters, draw each
word and then move the pen right by a gap written as a number between the words, and start a new
line by moving the pen down. The extracted text turns those moves back into white space:

- A gap of at least 0.15 em between two words becomes one space. Smaller gaps are kerning between
  letters and add nothing.
- The height between the baseline of a run of text and the baseline of the run before it is
  measured against the font size, the larger of the two runs' sizes. Under half the font size, the
  run is on the same line, a little raised or lowered (a superscript, a footnote mark, a value drawn
  as a run of its own a little apart from its label), and one space is written. At half the font
  size or more, the run is on another line, and one newline is written, as it is for a change of
  writing direction and for the next-line operators `T*`, `'` and `"`. A run raised or lowered with
  the text rise (`Ts`) is measured the same way.
- Two runs whose baselines are at most 0.05 apart are on one baseline, and nothing is written: that
  is rounding in the page's numbers. The 0.05 is in the page's text space units, not in em. With the
  font size set in the text matrix, as Acrobat Distiller writes it, it is 0.05 em; with the size set
  with the font and an unscaled matrix, it is 0.05 pt, about 0.004 em at 12 pt.

A space or newline is added only where the page's own text has none, so a PDF whose text already
carries its spaces (most word processors and browsers write them) extracts exactly as before. The
text comes out in the order the page draws it, never sorted by position on the page.

Up to v2.9.0, a TeX-style PDF extracted as one run of words with no space between them, so values on
it were not found ([#1113](https://github.com/awslabs/ferret-scan/issues/1113)). Some layouts still
extract words joined: a word placed on exactly the same baseline by its own position move, without a
gap number, needs the font's letter widths to tell a word gap from kerning, and the extractor does
not read them yet. If `--preprocess-only` shows such joined words, the values on those pages may go
unreported. The other way round, a value whose own characters are drawn as runs whose baselines are
more than 0.05 apart now has a space inside it, and may go unreported.

### Office Documents
```bash
# Extract text from Word document
ferret-scan --file document.docx --preprocess-only

# Process Excel spreadsheet
ferret-scan --file data.xlsx --preprocess-only
```

### Image Metadata
```bash
# Extract EXIF data from photos
ferret-scan --file photo.jpg --preprocess-only

# Process all images in directory
ferret-scan --file photos/ --recursive --preprocess-only --checks METADATA
```

### Configuration Files
```bash
# Extract content from JSON config
ferret-scan --file config.json --preprocess-only

# Process YAML files
ferret-scan --file "*.yaml" --preprocess-only
```

## Best Practices

1. **Test with Single Files First**: Before processing large batches, test with individual files
2. **Use Appropriate Flags**: Combine with `--verbose` or `--debug` for troubleshooting
3. **Check File Permissions**: Ensure read access to all files before processing
4. **Monitor Memory Usage**: For large files or batches, monitor system memory
5. **Validate File Integrity**: Ensure files are not corrupted before processing

## Related Documentation

- [Configuration Guide](../configuration.md) - Setting up preprocessing options
- [Architecture Overview](../architecture-diagram.md) - Understanding the preprocessing pipeline
- [Test Plan](../testing/TEST_PLAN.md) - How the suites are organised and what each covers
- [Main README](../../README.md) - General usage and examples

# PDF Text Extractor

This library extracts text content from PDF documents using the ledongthuc/pdf Go library.

## Features

- Extracts text from PDF documents
- Provides document statistics (page count, word count, etc.)
- Handles various PDF versions and formats
- Preserves basic text structure

## Dependencies

- [github.com/ledongthuc/pdf](https://github.com/ledongthuc/pdf) - A pure Go library for reading PDF files

## Usage

```go
import "Go-Metadata/pdftextlib"

// Extract text from a PDF document
content, err := pdftextlib.ExtractText("path/to/document.pdf")
if err != nil {
    // Handle error
}

// Access text content and metadata
fmt.Println("Page count:", content.PageCount)
fmt.Println("Word count:", content.WordCount)
fmt.Println("Text content:", content.Text)
```

## Content Fields

The extractor provides the following fields:

| Field | Description |
|-------|-------------|
| `Filename` | Name of the file |
| `Text` | Extracted text content |
| `PageCount` | Number of pages in the PDF |
| `WordCount` | Number of words in the text |
| `CharCount` | Number of characters in the text |
| `LineCount` | Number of lines in the text |

## Implementation Details

The extractor uses the ledongthuc/pdf library to:

1. Open and parse the PDF document
2. Extract text from each page
3. Clean and format the extracted text
4. Calculate document statistics

## Text Cleaning

The extractor performs the following text cleaning operations:

- Writes the word gaps and line breaks the page states with its operators, where the text has no
  white space of its own (`page_walk.go`, #1113): a TJ gap of 0.15 em or more becomes a space; a run
  whose baseline is more than 0.05 text space units and less than half the font size from the
  previous run's (a superscript, a footnote mark, a label drawn as a run of its own) is on the same
  line and gets a space; half the font size or more, another writing direction, and T*, ' and "
  start a new line
- Removes duplicate spaces
- Replaces tabs with spaces
- Trims whitespace
- Adds paragraph breaks at appropriate places

## Limitations

- Complex PDF layouts may not be perfectly preserved
- PDFs with scanned images require OCR (not supported by this extractor)
- Some PDF features (forms, annotations) are not processed
- Encrypted PDFs may not be fully supported
- Text extraction quality depends on how the PDF was created

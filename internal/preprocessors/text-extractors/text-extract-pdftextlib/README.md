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

## How much of a page is read

A page's content is read by this package (`content_read.go`), with the library's tokenizer, and
the streams of its `/Contents` array as one stream: a string divided between two streams is read
whole, any other token ends with its stream. A page is read up to these limits:

| Limit | Value | Past it |
|---|---|---|
| decoded content of one page | 64 MiB | the page is not read |
| one token: a string, a name or a keyword | 4 MiB | the page is not read |
| values held between two operators | 524,288 | the page is not read |
| text the pages of one document write | 32 MiB together; each page its share, 32 MiB divided by the pages read | the page is not read |
| text one string could decode to (three bytes a byte; more through a CMap that maps a code to several characters) | 4 MiB | the string is not decoded and the page is not read |
| arrays and dictionaries inside one another | 1,000 levels | the deeper part is skipped, as it holds no text the reader shows; the page is read |
| one font's ToUnicode CMap | 4 MiB | the page is not read |
| the ToUnicode CMaps one page reads | 8 MiB | the page is not read |
| one font's `/Differences` array | 65,536 entries | the page is not read |
| the `/Differences` arrays one page reads | 262,144 entries | the page is not read |
| dictionaries opened with `begin` | 8 | the page is not read |
| row of a stream with a PNG predictor | 1 MiB, the library's own limit | the page is not read |
| levels of the page tree, and of `/Parent` above a page | 1,024 | the page is not read |
| page tree entries looked at to find one page | 65,536 | the page is not read |

A page that is not read is counted as a page that could not be read: the scan says so, none of its
text is scanned, and `--fail-on-incomplete` exits non-zero. The first 50 pages of a document are
read.

## Limitations

- Complex PDF layouts may not be perfectly preserved
- PDFs with scanned images require OCR (not supported by this extractor)
- Some PDF features (forms, annotations) are not processed
- Encrypted PDFs may not be fully supported
- Text extraction quality depends on how the PDF was created

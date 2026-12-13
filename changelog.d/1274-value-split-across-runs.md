### 🐛 Bug Fixes

- **redaction (Office):** a value that a `.docx`, `.pptx` or `.xlsx` stores across two text runs is
  now removed from the redacted copy also when the redactor's own reading of the text sees it whole:
  when the run boundary is next to a space, when the value is in a header, a footer, a footnote or
  another part after the first text part, or when the same value is also written whole in that part.
  Such a document was refused (`still present in the document's own parts`, exit 3 under
  `--fail-on-incomplete`), or, when a shorter reported value such as the author's first name sat
  inside one of the runs, a copy was written at exit 0 that kept the rest of the value (the surname),
  under all three strategies; an OpenDocument text got the same partial copy. On 1,548 public Word
  documents, 10 of the 34 refused with those words now get a copy and 1 is refused for another value
  instead; of the 1,403 copies written before, one changes (it no longer keeps two letters of a
  value) and the others are byte for byte the same. The public corpus gives the same 272 copies, one
  of which, a presentation, no longer keeps a surname
  ([#1274](https://github.com/awslabs/ferret-scan/issues/1274)). Under `format_preserving`, such a
  value in a slide or an OpenDocument file that was already removed now has its mask whole in the
  first run instead of cut at the run boundary, as a split value in a Word file already had.

### 🐛 Bug Fixes

- **redaction (a document whose pictures share a reported value):** `--enable-redaction` now writes
  a redacted copy of a Word, PowerPoint, Excel or OpenDocument file in which two or more pictures
  (or audio clips, or attached documents) carry the same reported value, such as one GPS position,
  one `Artist` name or one software name ([#1266](https://github.com/awslabs/ferret-scan/issues/1266)).
  The overlap pass identified a line by its number and its text, and the metadata of every part is
  numbered from line 1, so two parts with one value were taken for two findings on one line and the
  document was refused with "an overlapping group of N findings ... could not be located". The
  finding's file, which names the part (`<file> -> <part>`), is now part of the line's identity.
  Findings of one part still group as before. On the issue's files, the five documents that got no
  copy under every strategy now get one that a scan reports nothing from; a document whose pictures
  are TIFF files is still refused, now with the reason that no redactor rewrites a TIFF. In the
  public corpus, `poi--WordWithAttachments.docx` and `poi--PPTWithAttachments.pptm` get a copy
  under `simple` and `format_preserving`; under `synthetic` they, and `poi--tika-2605.pptx` under
  every strategy, are refused for another reason that is named.
  ⚠ A run with `--enable-redaction` on such a document now exits 0 and writes a copy where it
  refused before (exit 3 with `--fail-on-incomplete`).

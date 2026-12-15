### 🐛 Bug Fixes

- **redaction (embedded parts):** a picture or an attached document inside an Office or OpenDocument
  file is no longer copied through unchanged when it stores a reported value in another form than
  the one the scan reports. The decision to leave a part alone searched the part's bytes for the
  reported text, so a GPS position (EXIF fractions, reported as decimal degrees), the UTF-16LE text
  of an attached `.doc`, `.xls` or `.ppt`, a deflated PNG `zTXt` or `iTXt` chunk, Latin-1 or
  percent-encoded PNG text, RTF escapes, a UTF-16 `.txt` or `.csv` attachment and a PDF inside an
  attached document were reported at 100, left in the copy at exit 0, and reported again by a scan
  of the copy. The container now also reads itself back through the scan's own reader, rewrites a
  part whose text there holds a reported value, and checks a rewritten part the same way; a picture
  that holds nothing reported still comes out byte for byte. Measured on 40 synthetic part kinds in
  `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods` and `.odp` under the three strategies: 25 kinds were
  left in the copy before and none are now. The 107 Office and OpenDocument files of the public
  corpus redact to the same outcome under every strategy, in 5.9 s instead of 5.7 s; a document with
  200 plain pictures and one finding in its body takes 1.16 s of CPU instead of 0.98 s
  ([#1251](https://github.com/awslabs/ferret-scan/issues/1251)).
  ⚠ A document is now refused instead of written when such a part cannot be rewritten: a TIFF
  picture that holds a position, a legacy attachment whose value is UTF-16LE under `synthetic`, a
  PDF inside an attached document. No copy is written and the file is named under
  `redaction incomplete`; none of the 107 public files is.

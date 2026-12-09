### 🐛 Bug Fixes

- **pdf:** the document information (Title, Author, Subject, Keywords, Creator, Producer) is read
  through a PDF parser instead of a regular expression over raw bytes, so the author is found
  whatever the layout of the Info dictionary (a dictionary over several lines, no space after `obj`,
  parentheses in the value, UTF-16 hex or octal-escaped text, an object stream, an appended
  revision) and in the XMP packet (`dc:creator`, `dc:title`, `dc:description`, `pdf:Keywords`).
  Measured on the 61 public corpus PDFs, the validator receives the Info author for 20 of 21 files
  (11 before; the 21st is a 40-bit RC4 file that is now disclosed) and an author for both XMP-only
  files (0 before); on 359 private PDFs, 130 of 134 authors (58 before). A value that XMP repeats is
  reported once; a different one is reported as well. `internal/xmpmeta` now reads the text of
  `rdf:li` entries as the property that holds them, so the MP4, MOV and M4A extractors also read
  `dc:creator` and similar array-form values. The extractor's own placeholder
  `[Encrypted or malformed data]` (8 of 61 public and 37 of 356 private PDFs) and the ciphertext of
  an encrypted Info dictionary are no longer reported as findings; an encrypted file whose
  information could not be decrypted, an undecodable XMP packet and an XMP packet cut at its limit
  are disclosed as `coverage cut short`. Non-ASCII values (UTF-16, UTF-8) are reported as readable
  text. ([#1157](https://github.com/awslabs/ferret-scan/issues/1157))

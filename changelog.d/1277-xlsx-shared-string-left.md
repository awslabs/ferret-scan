### 🐛 Bug Fixes

- **redaction (Excel):** a value the scanner reads across the cells of a worksheet, such as a first
  name in one column and a last name in the next (`Margaret<TAB>Thompson`), a house number and its
  street, or a copyright notice read together with the next cell, is now removed from
  `xl/sharedStrings.xml` of the redacted copy too. The redactor masked the cells and left the
  original text in the shared string they had pointed to, in a copy written at exit 0 under every
  strategy, with nothing on stderr, and a scan of the copy reported nothing. A shared string that no
  cell points to after the redaction now takes the text its cell was given; the entry stays, so no
  cell index changes, and a shared string that another cell still shows keeps its text. On the public
  corpus one of 22 workbooks (`poi--Tables.xlsx`) changes, from two reported values left in
  `xl/sharedStrings.xml` to none, and the other 271 copies are byte for byte the same
  ([#1277](https://github.com/awslabs/ferret-scan/issues/1277)).
  ⚠️ A workbook in which cells were rewritten across a boundary and another sheet cannot be parsed
  is now refused (`could not locate ... reported value(s)`) where a copy that kept the text was
  written before.

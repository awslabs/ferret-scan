### 🐛 Bug Fixes

- **redaction (Office custom properties):** a custom document property of a `.docx`, `.xlsx` or
  `.pptx` is now reported as the value Office shows and removed from the redacted copy. A property
  whose name holds a colon (`Records:Owner`) was reported as `Owner: <value>`, a value written with
  `&`, `<`, a character reference or a CDATA section was reported in its stored spelling
  (`Okonkwo &amp; Brandt`), and a value of 989 bytes or more was not read at all. Each was left in
  the copy at exit 0, with `--fail-on-incomplete` and under all three strategies, and a scan of the
  copy reported it again. The reader now decodes the value and reads it whole, a colon in the name
  is shown as `꞉` (U+A789) so the value stays the value, and a custom property finding whose text
  the property part does not hold refuses the document instead of being written past. The 357
  files with findings of the public corpus redact to the same 272 copies, byte for byte, under
  `simple` and `format_preserving` ([#1262](https://github.com/awslabs/ferret-scan/issues/1262)).
  ⚠ For such a property the reported text changes (`Owner: Tobias Achterberg` becomes
  `Tobias Achterberg`, `&amp;` becomes `&`), so a suppression rule written for it has to be
  regenerated. A long value is now scanned, so what it holds is reported: an SSN in a 989-byte
  property takes ferret-scan run with the published hook's arguments from exit 0 to exit 1. Each
  line of a multi-line value, and each element of a `vt:vector`, is now its own `CUSTOM_PROPERTY`
  finding.

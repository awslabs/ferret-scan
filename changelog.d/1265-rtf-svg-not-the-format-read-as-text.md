### 🐛 Bug Fixes

- **rtf, svg:** a file named `.rtf` or `.svg` that is not in that format is now read as the text it
  is, the way the same bytes named `.txt` are, instead of as raw bytes. UTF-16 text (what Windows
  PowerShell 5.1 writes with `Out-File report.rtf`) and a drawing saved as UTF-16 reported nothing,
  with no word about it, at exit 0 also under `--fail-on-incomplete`; they now report the Social
  Security number at 100 as the `.txt` twin does, and a UTF-16 drawing is read as a drawing, as the
  UTF-8 one is. A UTF-8 or Windows-1252 text file named `.rtf` was reported but its redaction was
  refused (`produced bytes that are no longer RTF`); each strategy now writes a copy, in the file's
  own encoding, byte for byte the copy of the `.txt` twin. A real RTF document is read and redacted
  as before. A document that starts with a line break before `{\rtf` is still read as text; that is
  left for a decision ([#1265](https://github.com/awslabs/ferret-scan/issues/1265)).
  ⚠ A scan, or a commit that ferret-scan run with the published hook's arguments checks, can now
  report values in UTF-16 `.rtf` and `.svg` files that it passed before.

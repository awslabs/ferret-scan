### 🐛 Bug Fixes

- **rtf (fields, text boxes, comments):** the RTF reader now reads the result of a field (the shown
  text of a hyperlink, a mail-merge value, what was typed into a Word form field), the text of a text
  box (`\shptxt`) and the text of a comment (`\*\annotation`), as the `.docx` reader reads them. All
  three were dropped, so a Social Security number typed into a form field, merged into a letter or
  written in a text box or a comment gave `SSN` 100 HIGH in the `.docx` and no finding in the `.rtf`,
  and an e-mail address typed in Word, which Word turns into a hyperlink, was never reported. The
  result of a generated field (`PAGE`, `NUMPAGES`, `SECTIONPAGES`, `PAGEREF`, `DATE`, `TIME`,
  `CREATEDATE`, `SAVEDATE`, `PRINTDATE`, `EDITTIME`, `TOC`) is still not read, since a table of
  contents repeats the headings of the body, and neither are a field's instruction, the shape
  properties and the Word 95 copy of a text box, which would report its text twice. The text of a
  text box and of a comment is set off from the text around it by a line break. Public corpus, 17 RTF
  files: no finding added, lost or moved, and no suppression rule changes. 588 RTF files from the
  LibreOffice, Tika and pandoc test suites: 2 findings added (`PERSON_NAME` 92 HIGH and
  `DATE_OF_BIRTH` 5 LOW, both in a field result) and 3 moved to another line in 2 files, so 5
  suppression rules there stop matching and 7 new ones are generated
  ([#1270](https://github.com/awslabs/ferret-scan/issues/1270), steps 1 to 4; the document
  properties are step 5).
  ⚠ An RTF file can now report values it did not: ferret-scan run with the published hook's arguments
  exits 1 on a file whose SSN is in a field result, a text box or a comment, where it exited 0.
  Regenerate the suppression rules for findings in RTF files that hold such text
  (`--generate-suppressions`), since their line numbers change.
- **rtf (redaction):** a redacted RTF copy is now refused when it still holds a reported value in any
  group. The check of the copy read only what the scan reads, so a value reported in the body and
  written again somewhere else was left in the copy, which was written at exit 0: a name with a
  letter outside ASCII (`Jos\'e9`) in the author and last editor of the properties, a repeat written
  in two formatting runs in a text box or a comment (now redacted, since that text is read), the Word
  95 copy of a text box, a style name, or the target of a `mailto:` link that writes `@` as `%40`.
  The check now also reads every group except pictures, embedded objects and other hex or binary
  data, field instructions included, and reads percent-escapes in them. Such a copy is not written;
  the run says which type is left, as it does for any value the redactor cannot remove, and exits 3
  under `--fail-on-incomplete`. In the issue's files, `repeat.rtf` and `letter.rtf` now get a copy
  without the number with every strategy, and `author.rtf` is refused, where all three were written
  with a value in them.
  ⚠ A run that wrote such a copy now writes none and says so. Public corpus and test-suite files:
  no copy that was written is refused.

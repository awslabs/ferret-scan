### 🐛 Bug Fixes

- **rtf (characters):** the RTF reader now reads the characters an RTF file writes as control words,
  control symbols and `\'hh` bytes, as the `.docx` and `.txt` readers read them: typographic dashes,
  quotes and the bullet (`\emdash`, `\endash`, `\bullet`, `\lquote`, `\rquote`, `\ldblquote`,
  `\rdblquote`) as those characters, `\~` and the em, en and quarter-em spaces as a space, `\_` as a
  non-breaking hyphen, and `\tab` as a tab instead of a line break. They were deleted, so a value
  beside one joined the next word (an SSN followed by `\emdash on file` gave no finding where the
  `.docx` and `.txt` twins gave `SSN` 100 HIGH), and a label and its value typed with a tab between
  them landed on two lines (`SSN` 60 MEDIUM and `DATE_OF_BIRTH` 5 LOW instead of 100 and 90 HIGH). A
  `\'hh` byte, and a byte above 0x7F written as itself, now reads in the code page of its font
  (`\fcharsetN` or `\cpgN` in the font table) or of the document (`\ansicpgN`), else 1252, instead of
  as Latin-1, so `\'96` is an en dash and `\'99` a trademark sign; the four double-byte code pages
  keep a lead byte and its trail byte together and read the pair as U+FFFD. `\ucN` now ends with its
  group, and a `\uN` escape's fallback is redacted with it. A value that holds one of these
  characters, a tab included (a first name, `\tab` and a last name are one `PERSON_NAME`, as in the
  `.docx` and `.txt` twins), is redacted with it. Public corpus, 17 RTF files: no finding
  added or lost, but 58 of their 59 findings move to another line or column in the 4 files that hold
  tabs, so 58 of the 59 suppression rules generated for them stop matching. 588 RTF files from the
  LibreOffice, Tika and pandoc test suites: 4 `INTELLECTUAL_PROPERTY` HIGH added (a `\'99`), 2
  `PERSON_NAME` MEDIUM gone (a Cyrillic company name that was read as Latin-1 letters), 2 `PHONE`
  findings from 70 to 85, both MEDIUM, and 8 moved
  ([#1276](https://github.com/awslabs/ferret-scan/issues/1276)).
  ⚠ An RTF file can now report values it did not, and higher: ferret-scan run with the published
  hook's arguments exits 1 on such a file with an SSN beside a tab, a dash or a bullet where it exited
  0. Regenerate the suppression rules for findings in RTF files that hold tabs
  (`--generate-suppressions`), since their line numbers change.
- **rtf (unclosed groups):** a group the RTF reader skips (the font table, the document properties, a
  picture) whose `}` is missing no longer takes the rest of the document with it. Such a file ends
  with a group open, and a paragraph mark inside a group that cannot hold one shows where the group
  was meant to end, so the reader now reads on from there; a hex escape cut to one digit no longer
  swallows the `}` after it. One `}` deleted from the font table read 0 of a 32-word document, with
  the SSN unreported and exit 0 under `--fail-on-incomplete`; it now reads all 32 words and reports
  the SSN. A file that ends inside a group, cut short or missing a `}`, is now reported as not fully
  examined (coverage cut short) with a note that says so. Public corpus: 0 of the 17 RTF files get
  the note; of the 588 test-suite files, 1 gets it that did not (a `\bin10` whose ten bytes include
  the picture's closing brace) ([#1264](https://github.com/awslabs/ferret-scan/issues/1264)).
  ⚠ A run over such a file now exits 3 under `--fail-on-incomplete` where it exited 0, and the
  Python package's `scan_file`, which always passes that flag, raises `IncompleteScanError` for it.

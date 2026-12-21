### 🐛 Bug Fixes

- **office (docx):** a value written with non-breaking hyphens in a Word document is now read, reported
  and redacted as it is typed ([#1295](https://github.com/awslabs/ferret-scan/issues/1295)). A
  non-breaking hyphen (Ctrl+Shift+Hyphen) is an empty element, `<w:noBreakHyphen/>`, between two pieces
  of text, and the reader wrote nothing for it: a hyphenated surname was read with its hyphen gone,
  and a date written `1984-07-19` as `19840719`. On the issue's seven values, each beside a twin typed with
  ordinary hyphens, the hyphenated name (`PERSON_NAME` 91 HIGH) and the labelled date of birth
  (`DATE_OF_BIRTH` 90 HIGH) were not reported at all and got no redacted copy, an SSN with no label was
  reported at 50 LOW instead of 60 MEDIUM, and the labelled SSN, the card number, the phone number and
  the e-mail address were reported with a text the document does not show (`498627315`). All seven
  are now reported with the same type, confidence and text as their typed twins, and under the simple,
  format-preserving and synthetic strategies, with and without `--fail-on-incomplete`, each gets a
  redacted copy in which the value is masked, the elements inside it are removed, and a scan of the copy
  does not report it again. The Office redactor's view of the text holds the same hyphen where the
  element stands, so a value across it is located and masked (a reader change alone would have turned
  the redaction of every such document into a refusal). `w:softHyphen` still reads as nothing.
  ⚠ A Word document written with non-breaking hyphens can report findings it did not report before, a
  hook that runs a check on one can start to block, and a suppression written for the text the old
  reader showed (`498627315`) stops matching: write it for the value as typed (`498-62-7315`).

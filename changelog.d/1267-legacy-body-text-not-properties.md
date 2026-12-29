### 🐛 Bug Fixes

- **metadata (the text of a legacy `.doc`, `.xls` or `.ppt` is no longer read as document
  properties):** the METADATA check reads a line as a field when it holds a field word anywhere, and the
  legacy reader handed it the document's text among the properties, so the sentence
  `Contact the site manager before the visit` was `MANAGER_INFO` 90 HIGH and a heading `Comments` was
  `DOCUMENT_COMMENTS` 90 HIGH, ranked above the file's real properties
  ([#1267](https://github.com/awslabs/ferret-scan/issues/1267)). The text is now declared as the
  document's body: every other check reads it as before, and the extracted text and every line number
  are unchanged byte for byte. A redaction no longer overwrites those sentences and headings. On the
  public corpus (639 files) 647 METADATA findings in legacy files are gone (0 new, 0 changed), in 49
  files; the findings of the properties and of every other check are unchanged. A `.docx` or any other
  format was never read this way.
  ⚠ A line of a legacy file's text that only this route reported (a name after `Author:` that no other
  check knows, a user name in a folder path that holds the word `application`) is no longer reported,
  as the same text in a `.docx` or a `.txt` is not. A hook that runs the METADATA check no longer blocks
  a legacy file for its text alone, and suppression rules written for those findings stop matching.

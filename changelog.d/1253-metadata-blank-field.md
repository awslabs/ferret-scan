### 🐛 Bug Fixes

- **metadata (blank fields):** a metadata field that holds no value is no longer reported. A field
  is blank when nothing but white space and ASCII quote marks follows its `:` or `=`: one space, a
  tab, a no-break space, an ideographic space, `""`, `''` or `" "`. Before, such a field was
  reported with its label as the text, and the label collected the field's boost: a Word file whose
  Manager property held one space gave `MANAGER_INFO` 100 HIGH `Manager:`, while the same property
  holding a name gives 65 MEDIUM, so a hook that runs the METADATA check blocked the empty file,
  passed the full one, and a redacted copy of the empty file reported the same findings again
  ([#1253](https://github.com/awslabs/ferret-scan/issues/1253)). Measured sources: Office
  properties (`.docx`, `.xlsx`), MP3 and WAV tags, PNG text chunks, Exif fields (reported with a
  blank text), any field holding `""`, and the text of a legacy `.doc` or `.ppt`, where a form line
  such as `Reviewer's Comments:` was reported at 100 HIGH. A placeholder (`-`, `N/A`, `none`,
  `unknown`) and a zero-width character are values and are reported as before, and so is a line
  with no separator, which is all value. Measured on the 639-file public corpus: 27 findings in 12
  files are gone, 9 of them HIGH, each a field with nothing after its separator; the other 1,565
  METADATA findings keep their type, text and confidence, and nothing is new. The published
  pre-commit hook does not run METADATA and is not affected. **Suppression hashes:** no finding gets
  a new text or hash. A rule written for one of the findings that are gone matches nothing, and a
  run with every check names it in the `matched no finding` note.

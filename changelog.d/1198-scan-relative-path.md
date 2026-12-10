### 🐛 Bug Fixes

- **pkg/scan (`ScanFile`, `RedactFile`, `RedactFileContext`):** an Office or OpenDocument file named by a
  path that climbs above the working directory (`../in.docx`) is now scanned by its absolute path. Before,
  the Office reader refused the path on its own, the document properties and every embedded part were
  dropped, and the result said the file was fully examined (`Incomplete` false, `NotExamined` empty): a
  `.docx` holding a geotagged picture gave 0 findings by `../in.docx` and 3 by its absolute path. The
  names in the result stay the string passed. Any other path is used as given
  ([#1198](https://github.com/awslabs/ferret-scan/issues/1198))
- **scan (Office metadata reader):** when the Office metadata reader refuses a file's path while the text
  reader succeeds, the file is now reported as not fully examined (cause `coverage cut short`, naming
  `office_metadata`) instead of as complete. A file the reader merely fails to parse is reported as before
  ([#1198](https://github.com/awslabs/ferret-scan/issues/1198))

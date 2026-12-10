### 🐛 Bug Fixes

- **odf (pictures):** a picture stored in an OpenDocument file (`.odt`, `.ods`, `.odp` and the
  template forms) is now read, and redacted under `--enable-redaction`
  ([#1195](https://github.com/awslabs/ferret-scan/issues/1195)). The part test knew the OOXML folders
  only (`/media/`, `/embeddings/`), and an OpenDocument package keeps its pictures under `Pictures/`,
  so every picture was skipped without a note and the file read as fully examined. A JPEG with a GPS
  position and an Artist reported `GPS 100` on its own and inside a `.docx`, and nothing inside an
  `.odt`. The package type now decides, read from the `mimetype` entry: a `Pictures/` entry is
  admitted only in an OpenDocument package, and `embedded.Kind` and the router still decide what is
  read. The redactor admits the same parts, so a reported value is rewritten in the copy. The
  per-part size limit and the part-count limit apply to these parts and are disclosed as not
  examined, as in OOXML. ⚠ An OpenDocument file that holds pictures can newly report image metadata
  findings (the public corpus: 4 LOW findings in 3 of its 40 OpenDocument files, `IMAGE_SOFTWARE` 3
  and `AUTHOR_INFO` 1, each attributed to its part as `file.odt -> part.png`), and a finding that
  was never reported before can now trip a gate on findings.

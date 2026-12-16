### 🐛 Bug Fixes

- **office (xlsx):** an inline rich-text cell is now read in every run, not only the first
  ([#1299](https://github.com/awslabs/ferret-scan/issues/1299)). A cell that holds an SSN in its
  second run, after a first run that reads `SSN on file: `, gave the checks the first run and
  nothing else; the same text in one run, or the same two runs in the shared-string table, reported
  an `SSN` 100 HIGH, and a copy made with `--enable-redaction` kept the second run at exit 0. An
  inline string now joins every `<t>` of its `<is>` with the function the shared-string reader uses,
  so the two cannot differ; the text of a phonetic run (`<rPh>`) is joined as it already was for a
  shared string. Of 1,093 public test workbooks, 3 hold such a cell and no finding changes in any of
  them.
  ⚠ A workbook with such a cell can report findings it did not report before.

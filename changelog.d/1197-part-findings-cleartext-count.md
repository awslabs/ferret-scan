### 🐛 Bug Fixes

- **redaction (values left in cleartext):** a file that could not be redacted now counts the
  findings of its parts as values left in cleartext, under `VALUES LEFT IN CLEARTEXT`, in
  `unredacted[].reported_values` and in `stats.values_not_redacted`: a picture a PDF stores, and a
  picture or an attached document of an Office file the redactor refused
  ([#1197](https://github.com/awslabs/ferret-scan/issues/1197)). The count matched findings to
  files by path, and a part finding is attributed `file.pdf -> page1-Im1.jpg`, so a PDF whose only
  finding was in one of its pictures was left out of the section, and `--fail-on-incomplete` exited
  0 while stderr said the values remained in cleartext. Measured with `--enable-redaction` under all
  three strategies: a PDF whose picture holds a GPS position, and a `.docx` whose attached PDF does,
  each go from no entry and exit 0 under `--fail-on-incomplete` to one entry with 1 value and exit
  3; a `.docx` refused for its attached PDF, with two of its three findings in its picture, goes
  from 1 value to 3. A part finding names only its file's base name, so a part finding of either of
  two refused files with one base name in two folders is counted for both. ⚠ A run with
  `--enable-redaction --fail-on-incomplete` can now exit 3 where it exited 0, and the count of
  values left in cleartext can grow.

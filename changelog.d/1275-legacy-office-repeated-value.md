### 🐛 Bug Fixes

- **redaction (legacy Word, Excel and PowerPoint):** a `.doc`, `.xls` or `.ppt` file that gives one
  value twice to two checks now gets a redacted copy
  ([#1275](https://github.com/awslabs/ferret-scan/issues/1275)). Author and Last saved by holding
  one name, which a second check also reports, or one passport number written twice, made the
  redactor refuse the file with "an overlapping group ... was not found verbatim in any stream"
  after it had already overwritten the value. A Word document with such a group in its body and a
  legacy attachment was refused whole for the same reason. A group reported in this file whose text
  is in none of its streams is still refused with the same words, and the copy is still checked for
  every value it would keep. On the public corpus (`--enable-redaction`, `simple` and
  `format_preserving`) 275 files get a copy where 269 did, and a re-scan of the copies finds no
  reported value again. ⚠ Files that were refused before now exit 0 with a copy under
  `--fail-on-incomplete`. `synthetic` is still not supported for legacy files.

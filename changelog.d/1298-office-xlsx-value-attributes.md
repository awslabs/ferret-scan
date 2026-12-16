### 🐛 Bug Fixes

- **office (xlsx):** the cached result of a formula that starts or ends with a space, which Excel
  writes as `<v xml:space="preserve">`, is now read ([#1298](https://github.com/awslabs/ferret-scan/issues/1298)).
  The reader took a cell's value only from a bare `<v>`, so such a cell was read as empty: a value that
  exists only as that result was not scanned, was not redacted, and was not disclosed, and a copy
  made with `--enable-redaction` kept it at exit 0. The `<v>` pattern now takes attributes, as the
  pattern for `<t>` has since the same attribute was fixed there, and a self-closing `<v/>` is still
  not a value. The issue's three workbooks with an attribute now report the `SSN` at 100 HIGH, as the
  one without an attribute does, and their copies hold `***-**-7801`. Of 1,093 public test workbooks, 6 hold such a cell and
  no finding changes in any of them.
  ⚠ A workbook with such a cell can report findings it did not report before.

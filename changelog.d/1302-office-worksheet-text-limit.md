### 🐛 Bug Fixes

- **office (spreadsheets):** the limit on the text read from one document (200 MB) now holds while a
  worksheet is read, not only between worksheets, so the text of one worksheet can no longer pass it.
  A workbook cut at the limit is now reported as not fully examined (coverage cut short), as other
  cut documents are. ⚠ A workbook whose text passes the limit can newly end a run at exit 3 with
  `--fail-on-incomplete`; before, the cut was not reported. The text of a workbook under the limit is
  unchanged byte for byte, and the findings on 1,110 public workbooks are identical.
- **office (old formats):** the text recovered from a `.doc`, `.xls` or `.ppt` file is held to the same
  limit.

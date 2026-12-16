### 🐛 Bug Fixes

- **office (xlsx):** a workbook that writes every element under a namespace prefix (`<x:worksheet>`,
  `<x:c>`, as ClosedXML and the Open XML SDK do) is now read, and a worksheet that holds cells from
  which no cell text is read is reported as not fully examined
  ([#1297](https://github.com/awslabs/ferret-scan/issues/1297)). The reader's spreadsheet patterns
  named each element without a prefix, so such a workbook was read as a sheet with no cells: the
  issue's three cells (`SSN`, `VISA`, `PERSON_NAME`, all HIGH when written without a prefix) reported
  nothing, `--fail-on-incomplete` exited 0, and a redacted copy kept the values. Every element the
  patterns name now takes an optional prefix on its start and end tag, and the Office redactor's tests
  for a shared-string entry and its text accept it too, so a value read across two cells of such a
  workbook is written as a copy instead of refused; what the redactor writes into a prefixed part
  carries that part's prefix. A worksheet with cells and no cell read is reported as not fully
  examined, whatever the cause. Of 1,093 public test workbooks (LibreOffice, Apache POI, ClosedXML),
  151 are now read differently, all with a prefix; findings change in 32 of them, from 4,758 to 4,894,
  15 of them HIGH, and 6 workbooks get their first HIGH. 2 of the 1,093 are newly reported as not
  fully examined (a sheet of formulas that hold no cached result). The public corpus (639 files) and a
  private set of 1,853 files report the same findings, the same files not examined and the same
  redaction outcome as before. Reading a 100,000-row workbook takes 7% longer (3.04 s against 2.83 s
  with `--preprocess-only`, memory unchanged).
  ⚠ A workbook written with a prefix can report findings it did not report before, a hook that runs
  a check on one can start to block, and `--fail-on-incomplete` exits 3 for a worksheet with cells
  from which no cell text was read.

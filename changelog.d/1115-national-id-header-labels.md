### 🚀 Features

- **national ID (column headers and keys):** a `NATIONAL_ID` value is now reported, and redacted
  under `--enable-redaction`, when its label heads its column in a CSV, TSV or Markdown table, or is
  spelled as an identifier key ([#1115](https://github.com/awslabs/ferret-scan/issues/1115),
  [#1118](https://github.com/awslabs/ferret-scan/issues/1118)). The label search read only a label
  printed as prose before the value on its own line, so a PESEL under a `pesel` column, an NRIC under
  an `nric` column and the keys `{"steuerIdNr": ...}`, `tax_file_number: ...`, `"employeePesel": ...`
  and `peselNumber: ...` reported nothing and stayed in cleartext in a redacted copy. A header cell is
  now read as the key of every value in its column, from the table the other label-gated checks read,
  and a key may join a label's words with `_`, `-` or nothing, end a camelCase key, or carry a camelCase
  filler word (`No`, `Nr`, `Number`). A value the prose label already reads keeps its label and its
  score, so its suppression hash does not change. Under a header, as beside an inline label, a value
  whose check digit fails is LOW (`checksum_valid=false`). A strict acronym (`NAS`, `FIN`, `EPIC`) as a
  header names nothing, and neither does Chile's `RUN` as a key or a header, since `run` is an everyday
  word there (`lastRun`, `dryRun`, a `test run` column); beside the value it is read as before. A
  generic header (`tax_id`) names nothing either: that is the generic-label tier, still open. On the
  public corpus (639 files, 542.6 MB) no finding is new, lost or changed. ⚠
  A table or a structured file holding national IDs can newly report `NATIONAL_ID` findings, and a
  finding never reported before can trip a gate on findings.

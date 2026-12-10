### 🐛 Bug Fixes

- **output:** the `json`, `yaml`, `csv`, `text` and `junit` formats now report the within-line
  column that #331 computes, so two findings for the same value on one line are no longer
  identical (#321, #1126). `json` and `yaml` gain `start_column` and `end_column` (1-based byte
  columns into the decoded line, end exclusive, omitted when a finding has no literal span).
  `csv` adds `Start Column` and `End Column` after `Text`, `text` prints `line 1:62`, and `junit`
  prints `Line 1, column 62:`. Columns are position and length only, so they appear without
  `--show-match`. Finding counts, suppression hashes and `gitlab-sast` ids are unchanged, and
  `sarif` and `gitlab-sast` output is untouched.

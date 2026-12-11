### 📚 Documentation

- **output (columns):** the README's Output formats section now says where each format puts a
  finding's column (`start_column` / `end_column` in `json` and `yaml`, `Start Column` /
  `End Column` in `csv`, `line N:C` in `text`, `Line N, column C` in `junit`, the region in
  `sarif`; none in `gitlab-sast` or in the `--pre-commit-mode` `csv` and `text` layouts), that a
  column counts UTF-8 bytes from 1 with an exclusive end, and that a finding with no literal span
  has none. The README example output shows `line:column`, and the metadata guide's result example
  uses the keys a result has instead of `file`, `line` and `column` (#1126).
- **README (pip):** the exit-code table lists `4`, which only the pip package's launcher returns
  (no binary, a failed download or checksum check, or a binary it could not start), and the install
  table names the Python API (#1116).

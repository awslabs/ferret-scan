### 🐛 Bug Fixes

- **nationalid (Chile's RUN):** a number after a key that ends in `run` is no longer reported as
  `CL_RUT` ([#1219](https://github.com/awslabs/ferret-scan/issues/1219)). Every 8 or 9 digit number
  after `last_run:`, `dry_run=`, `test_run:`, a JSON `"last_run":` or `run:` was a `CL_RUT` finding:
  of 200 random nine-digit numbers per form, 22 HIGH (the ones whose last digit happens to pass the
  check digit) and 178 LOW, so a pre-commit hook that runs the `NATIONAL_ID` check failed on CI and
  job files (the published hook's built-in profile does not run that check). The label `run` now
  counts only as a word of its own, so a snake_case name ending in it (`last_run`, `LAST_RUN=`,
  `BUILD_RUN=`) names nothing, and in lower or mixed case only before a colon, `=`, `#` or an
  ordinal sign and a RUT written with its dots (`run: XX.XXX.XXX-D`). Those forms now report
  nothing, and so do date-stamped run ids (`run: YYYYMMDD-N`: 12 HIGH and 188 LOW of 200 before).
  `RUN` in capitals counts as before in every form (`RUN:` before a bare number still gives 22 HIGH
  and 178 LOW of 200), and so do `RUT`, `rut` and the long forms; their confidence and suppression
  hashes do not change. No longer reported: a RUT after a lower-case `run` with only its dash
  (`run: XXXXXXXX-D`), a RUT after a key that ends in `run`, and a lower-case `run:` before a bare
  digit run; a redacted copy now leaves those in cleartext. `sin` is unchanged. On the public
  corpus (639 files, 542.6 MB) no finding is new, lost or changed, and the Go 1.27.5 source tree
  reports no `NATIONAL_ID` finding before or after.

### 🐛 Bug Fixes

- **redaction (--stdin):** `--stdin --enable-redaction` now prints the note the `--file` run prints
  when a suppression rule kept a value out of redaction, `Note: N suppressed finding(s) were left in
  the redacted output ...`, on stderr. The suppressed value was already written to stdout in
  cleartext, as it stays in the `--file` run's redacted copy, but nothing said so: with every finding
  suppressed stderr was empty in every format. The note is printed in every format, under `--quiet`
  and in pre-commit mode, after the findings document when stderr carries one; stdout and the exit
  code are unchanged ([#1211](https://github.com/awslabs/ferret-scan/issues/1211))

### 🐛 Bug Fixes

- **A long source file is no longer typed Configuration on a marginal share of `key = value` lines:**
  the document-type guess typed a file Configuration at a share of 0.30, which adds 15 to every
  secrets finding in it. Appending three helper functions to `internal/validators/secrets/validator_test.go`
  took its share from 0.284 to 0.301 and lifted 33 findings from MEDIUM to HIGH. A file with a
  programming-language extension (`.go`, `.py`, `.js`, `.ts`, `.java`, `.c`, `.cs`, `.rs`, `.rb`,
  `.php` and the other extensions listed in `sourceExtensions`) and at least 20 configuration lines
  now needs a share of 0.60 to be typed Configuration, and is Unknown below it. Short files, shell
  scripts, SQL, Terraform and every configuration format keep the 0.30 bar.
  **⚠ Finding confidences change in long source files:** a secrets finding in a source file whose
  share was between 0.30 and 0.60 loses the +15 Configuration boost it was getting. No confidence
  rises, and nothing changes in a file at 0.60 or above, in a short file or in a file of another
  type ([#1100](https://github.com/awslabs/ferret-scan/issues/1100)).

### 🐛 Bug Fixes

- **A source file's document type no longer depends on its content:** a file with a programming-language
  extension (`.go`, `.py`, `.js`, `.ts`, `.java`, `.c`, `.cs`, `.rs`, `.rb`, `.php` and the other
  extensions listed in `sourceExtensions`) is typed `Source` from its path, before the content
  heuristic runs. The heuristic typed 712 of 9,344 Go files Configuration, 154 CSV, 6 FixedWidth and
  2 TSV, and a Configuration share near its 0.3 threshold flipped on an unrelated edit: appending
  three helper functions to `internal/validators/secrets/validator_test.go` took the share from 0.284
  to 0.301 and lifted 33 secrets findings from MEDIUM to HIGH through the +15 Configuration boost.
  Shell, batch, SQL, Terraform and every configuration format keep the content heuristic.
  **⚠ Finding confidences change in source files:** a finding in a file the heuristic used to type
  Configuration loses 15 (secrets), one in a file it typed CSV, TSV or FixedWidth loses the +20
  tabular boost (every validator), and a file it left Unknown or Code keeps its score or loses 8
  (secrets). No confidence rises. Measured over `GOROOT/src` (1,078 of 37,631 findings, 130 HIGH to
  MEDIUM, 618 MEDIUM to LOW, 5 drop out), this repository (68 of 17,275) and the public corpus
  (1 of 15,758) ([#1100](https://github.com/awslabs/ferret-scan/issues/1100)).

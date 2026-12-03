### 🚀 Features

- **python-package:** `ferret_scan` now has a structured API: `scan_text`, `scan_file` and
  `redact_text` return frozen `ScanResult` / `RedactResult` dataclasses of `Finding`s and raise
  `FerretScanError` (with `returncode` and `stderr`) or, on exit 3, `IncompleteScanError` (with the
  `partial` result). Each call runs the binary once with the built-in configuration, no suppression
  file, every confidence level, `FERRET_PRECOMMIT=0` and `--fail-on-incomplete`, and returns matched
  text only with `include_match_text=True`. The package ships `py.typed` and `python -m ferret_scan`
  works. `FERRET_SCAN_BINARY` names a binary to run instead of the bundled or downloaded one. (#1116)

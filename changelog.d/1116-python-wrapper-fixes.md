### 🐛 Bug Fixes

- **python-package:** `FerretScanCLI().run()` no longer returns 2 without starting the binary when
  `sys.stdout`, `sys.stderr` or `sys.stdin` is an `io.StringIO` (or any object without a file
  descriptor); the stream is piped through. The wheel's own binary is used when `--version` names the
  installed package version, instead of always downloading one. The tracked `__pycache__` file and the
  `python-package/.pre-commit-hooks.yaml` that declared 8 hook ids pre-commit never read are gone.
  ⚠ A failure of the wrapper itself (no binary, download or checksum failure, could not start it) now
  exits 4 instead of 2, which the binary also uses for an undefined flag. (#1116)
- **docs:** the stdin subprocess recipe no longer recommends `--pre-commit-mode` to learn whether
  anything matched: the flag, like `PRE_COMMIT=1` in the environment, applies the 6-check `precommit`
  profile and left a MEDIUM AWS ARN in cleartext at exit 0. The recipe now sets `FERRET_PRECOMMIT=0`,
  `--fail-on-incomplete` and pinned config and suppression files, and states the per-call cost. (#1116)

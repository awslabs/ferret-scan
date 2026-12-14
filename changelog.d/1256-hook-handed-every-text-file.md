### 🐛 Bug Fixes

- **pre-commit (published hook):** the hook is handed every staged text file, whatever its name
  (`types: [text]`), instead of only files with one of 31 extensions
  ([#1256](https://github.com/awslabs/ferret-scan/issues/1256)). `.env`, key files with no extension
  (`id_rsa`), `.pem`, `.key`, `.tfvars`, `.tf`, `.properties`, `.ini`, `.conf`, `.toml`, `.csv`,
  `.log`, `.html`, `Dockerfile`, `Makefile`, `.ipynb` and the like never reached the scanner, and
  the hook reported Passed. Its arguments now end with `--`, so a staged file whose name starts
  with a dash is read as a file name; it used to exit 2 and block the commit. Documents, pictures,
  audio and video are not handed over yet: the time the scanner needs to read a PDF at commit time
  is not bounded yet, so PDFs follow in a second step, once reading one has a bound, and Office and
  OpenDocument files, which can carry other documents inside them, follow in the same step.
  ⚠ A configuration that sets its own `files` pattern keeps it, and `types: [text]` now applies
  with it. If that pattern names documents (`files: '\.(pdf|docx)$'`), the hook is no longer
  handed them after the upgrade, and a commit of a PDF it used to block goes through: add
  `types: [file]` next to the pattern to keep handing them over.
  ⚠ A commit that passed can now be blocked by a finding in a file the hook did not see before.
  Measured with real commits through pre-commit, one hook process at a time: the first commit of
  the Go 1.27.5 source tree hands 9,354 names instead of 7,561 and takes 50.7 s instead of 47.4 s,
  and 85 more files would block it (31 `.pem`, 11 `.s`, 9 `.patch`); caddy hands 581 instead of 297
  (4.9 s instead of 4.3 s, 12 more files would block, among them two test private keys);
  terraform-aws-eks 182 instead of 62 (1.3 s instead of 1.1 s, 3 more); the Python Data Science
  Handbook 188 instead of 16 (42.5 s instead of 0.4 s, 11 more: notebooks, two `.csv`, a
  `Makefile`). A notebook whose cells hold pictures is the slowest kind: 21 s for one 2.1 MB
  notebook. A commit of four changed files takes 0.7 s or less in all four trees, as before.

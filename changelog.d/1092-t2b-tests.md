### ✅ Tests

- **redactors, router, web, platform:** the 125 functions in `internal/redactors/...`,
  `internal/router`, `internal/web` and `internal/platform` that no test of their own package
  executed (platform 23, redactors 79, router 14, web 9: the output manager's copy and path
  helpers, the audit-log accessors, the image/office/PDF/RTF/plain-text redactor accessors and
  `RedactContent`, the position correlator's heuristic path, card-track synthesis, the web UI's
  static handlers and `/health`, `/config-info`) now run under real assertions, so the package
  count of 0.0% functions goes from 125 to 0 ([#1092](https://github.com/awslabs/ferret-scan/issues/1092)).

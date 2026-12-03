### ✅ Tests

- **gitlab-sast, preprocessors:** the 22 functions in `internal/formatters/gitlab-sast` and
  `internal/preprocessors` that no test executed (18 in the formatter: error types, validator
  helpers, `EnsureNoSensitiveData`, `ToJSON`; 4 in the extractors: EXIF `Walk` and
  `GetSortedKeys`, `extractCoreProps`, PDF `Truncated`) now run under real assertions, so the
  package count of 0.0% functions goes from 22 to 0 ([#1092](https://github.com/awslabs/ferret-scan/issues/1092)).

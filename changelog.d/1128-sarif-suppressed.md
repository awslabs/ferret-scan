### 📚 Documentation

- **sarif:** `internal/formatters/README.md` now states the suppressed-result representation that
  v2.7.0 emits: `kind: "external"`, `status: "accepted"`, the rule reason as `justification`, and
  `"suppressions": []` on every active result of a run that holds a suppressed one
  ([#1128](https://github.com/awslabs/ferret-scan/issues/1128)).

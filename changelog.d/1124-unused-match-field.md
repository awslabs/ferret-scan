### 📦 Code Refactoring

- **output:** reports no longer write a `SecureText` key. It was always null, and appeared in a
  suppressed finding (`--show-suppressed`: JSON and YAML) and in a cluster's members
  (`--show-match`: JSON, YAML and SARIF, and CSV with `--verbose`). The field behind it had no
  writer since the initial commit and is deleted
  ([#1124](https://github.com/awslabs/ferret-scan/issues/1124)).

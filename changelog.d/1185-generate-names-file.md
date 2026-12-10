### 🐛 Bug Fixes

- **suppressions (--generate-suppressions):** the second stderr line now names the rule file that was
  written, `Edit <path> to enable specific rules by setting 'enabled: true'`, in `--file` and
  `--stdin` modes, whether the path came from `--suppression-file`, from `suppressions.file` or from
  the default in the config directory; the first line (`Updated suppression rules: ...`) is
  unchanged ([#1185](https://github.com/awslabs/ferret-scan/issues/1185))

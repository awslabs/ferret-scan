### 🔨 Internal

- **`staticcheck ./...` is clean:** the deprecated `strings.Title` (gitlab-sast fallback names) is replaced by
  a word-boundary helper that matches it byte for byte, `net.Error.Temporary` is dropped from the
  resilience network-error check, local `min`/`max`/`close` helpers and variables no longer shadow the
  builtins, and a set of redundant `if`/`return` forms, `fmt.Sprintf` calls without verbs and ineffectual
  assignments are simplified. No scan output changes (the one behaviour edge: an error whose only network trait was `Temporary()` without `Timeout()` is no longer classed as a network error; a local-file scanner does not produce one). The intentional test sites carry `//lint:ignore` with a
  reason ([#1090](https://github.com/awslabs/ferret-scan/issues/1090)).

### 🔨 Internal

- **ci (Go Tests):** the complexity guards run once per runner instead of twice
  ([#1155](https://github.com/awslabs/ferret-scan/issues/1155)). The gate step now passes `-v`, so
  it prints every ratio and margin line itself; the report step that repeated the same command to
  add `-v` (60-91 s on each of the three runners) keeps only the detector guards' reading under
  `-race`. A newer push to a pull request cancels the test matrix of the head it replaced; a run
  on `main` is never cancelled.

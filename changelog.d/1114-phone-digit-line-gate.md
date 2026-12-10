### ⚡ Performance

- **phone (line gate):** PHONE no longer runs its patterns on a line that holds no ASCII digit.
  Measured CPU of its pass: 1 MiB of this repository's documentation (86% of its lines hold no digit)
  1.16 s to 0.35 s, a tree of 3,000 source files of 1 KB 2.85 s to 1.40 s, a file with a number on
  every line unchanged. The gate is derived from the compiled patterns (a `regexp/syntax` walk in the
  new `internal/validators/patterngate`), once per pattern set: every pattern must be shown to need a
  digit, and a pattern added later that can match a digit-free line switches the gate off by itself.
  No finding, confidence or suppression hash changes (part of
  [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).

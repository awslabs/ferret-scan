### ⚡ Performance

- PHONE no longer runs its patterns on a line that holds no ASCII digit. The gate is derived from the compiled patterns (a `regexp/syntax` walk in the new `internal/validators/patterngate`): every pattern must be shown to need a digit, and a pattern added later that can match a digit-free line switches the gate off by itself. No finding, confidence or suppression hash changes (part of #1114).

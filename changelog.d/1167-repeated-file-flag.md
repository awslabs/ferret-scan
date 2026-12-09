### 🐛 Bug Fixes

- **cli:** a repeated `--file` kept only the last value, so `--file a --file b --file c` scanned `c`
  alone and exited 0. `--file` now repeats and every value is scanned, as the positional form is;
  `--file -` (stdin) mixed with another `--file` is refused instead of dropping one side
  ([#1167](https://github.com/awslabs/ferret-scan/issues/1167)).

### 🔨 Internal

- **Two timing tests no longer fail on a loaded runner:** the kwmatch separator-scan growth guard
  measures CPU time through `internal/perfguard` (GC off, ratio of minimums, inputs sized above the
  clock floor) instead of a wall-clock ratio over a 257 µs base reading, and the pkg/scan mid-scan
  cancellation test calibrates its deadline from an unbounded run of the same call instead of a fixed
  20 ms that a slow runner spends on setup. Both failed on `main`'s macos-latest job on 2026-12-01
  (0b3b1bc1, a17dec17) for correct code; neither assertion is weakened
  ([#1103](https://github.com/awslabs/ferret-scan/issues/1103)).

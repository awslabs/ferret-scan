### 🔨 Internal

- The fixed-line match-count guard in `TestAssignLineColumnsComplexityDistinctValues` is measured on the CPU clock through `internal/perfguard`, not a wall-clock best of 3. Test-only; no behaviour change (#1147).

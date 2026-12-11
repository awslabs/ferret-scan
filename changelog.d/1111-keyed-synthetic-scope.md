### 🔨 Internal

- **redaction (keyed synthetic scope):** `internal/redactors` gains `NewKeyedSyntheticScope`, the
  library half of the `synthetic_keyed` strategy that `docs/proposals/SYNTHETIC_KEYED_SCOPE.md`
  decides ([#1111](https://github.com/awslabs/ferret-scan/issues/1111)). A value's fake is drawn once,
  at attempt 0, from a stream derived from `HMAC-SHA256(key, "ferret-scan/synthetic-keyed/v1")` and
  the value, and never re-drawn, so one key gives the same bytes in two processes, with 1 or 8
  workers and in any file order; two values that draw one fake keep it, and the scope counts them per
  family. Nothing reaches it yet: there is no flag, config key or strategy name, a guard test allows
  the constructor in `cmd/` only, and every existing strategy writes what it wrote before.

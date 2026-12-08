### 📚 Documentation

- **suppressions:** `docs/suppression-system.md` no longer claims that rules are hashed "for privacy" or
  that confidence is filtered once in the scanner, its rule example matches a generated rule (no
  `created_by`, no 7-day expiry, with `last_seen_at`), and the web response example drops the
  `suppressed_count` field no code emits. The 620 ns lookup table and the contradictory file-size limits are
  replaced by what was measured, the regex "Pattern Suppressions" plan is retired with its reason, and
  the hash section gains a worked example whose hash a test recomputes. The proposal
  `AI_ENHANCEMENT_FERRET_EXPLAIN.md` points at the current `suppression.go` lines, and the documented
  suppression-file guard also extracts and checks value rules. (#1122)

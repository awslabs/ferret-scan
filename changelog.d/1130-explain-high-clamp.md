### 🔨 Internal

- **explain (HIGH clamp):** `explain.Annotate` now enforces at the seam that a finding with
  confidence 90 or more never carries a verdict other than `likely_real`, whatever the explainer
  returned; the default `SignalSynthesizer` already answers that, so its output is byte-identical
  and no golden or `make score` figure moves. The comments above `Annotate` and in
  `internal/core/scanner.go` no longer say the suppression hash depends on Confidence
  ([#1130](https://github.com/awslabs/ferret-scan/issues/1130)).

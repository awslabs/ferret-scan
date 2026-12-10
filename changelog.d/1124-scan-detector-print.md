### 🔒 Security

- **pkg/scan, detector (fmt, slog):** `pkg/scan` and the internal detector no longer print matched
  values through `fmt` or `log/slog` ([#1124](https://github.com/awslabs/ferret-scan/issues/1124),
  finishing what #1137 started for `pkg/redact`). `scan.Finding`, `scan.Result`,
  `scan.RedactFileResult`, `scan.RedactCoverage`, `scan.RedactConfigWarnings`, `detector.Match`,
  `detector.ContextInfo` and `detector.SuppressedMatch` now implement `fmt.Formatter` and
  `slog.LogValuer`, so `%v %+v %#v %s %q %x`, `fmt.Errorf`, `log.Printf` and both slog handlers show
  counts, byte lengths, type, line, confidence, a quoted filename and metadata key names, never
  `Text`, `ClusterMembers`, `Rationale`, the `json:"-"` context fields or a metadata value.
  `json.Marshal` output and the CLI's reports are unchanged. Read `Finding.Text` or `Match.Text`
  directly when you need the value. A bare `[]scan.Finding` or `[]Match` handed to slog's JSON handler
  still marshals `Text`, as `json.Marshal` does: log the `scan.Result` or `len(findings)`. `%p` is
  outside `fmt.Formatter`: given a value instead of a pointer, fmt prints the raw fields in its
  bad-verb diagnostic. That holds for `redact.Result` and `redact.Request` too, and the three
  packages' comments now say so.

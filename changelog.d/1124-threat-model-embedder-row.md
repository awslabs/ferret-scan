### 📚 Documentation

- **threat model (library embedders):** `THREAT_MODEL.md` gains TM-14, a Go program that imports
  `pkg/scan` or `pkg/redact` and logs a value the library returned. It records the `fmt.Formatter`
  and `slog.LogValuer` methods that keep matched values out of such a log (measured: 0 of 3 planted
  values under `%v %+v %#v %s %q %x %X %d`, `fmt.Errorf`, `log.Printf` and both slog handlers) and
  the four routes that still print them: `%p` of a value, a struct that holds one in an unexported
  field, slog's JSON handler given one inside a container (a bare `[]scan.Finding`, for one), and
  a logger or test helper that reflects over fields (`zap.Any`, logrus's JSON formatter, testify's
  `assert.Equal`). The `ScanConfig.LogWriter` comment now names the CLI gate,
  `cmd/no_payload_in_output_test.go`, and `internal/payloadguard`
  ([#1124](https://github.com/awslabs/ferret-scan/issues/1124)).

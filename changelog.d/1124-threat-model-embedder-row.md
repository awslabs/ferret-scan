### 📚 Documentation

- **threat model (library embedders):** `THREAT_MODEL.md` gains TM-14, a Go program that imports
  `pkg/scan` or `pkg/redact` and logs a value the library returned. It records the `fmt.Formatter`
  and `slog.LogValuer` methods that keep matched values out of such a log (measured: 0 of 3 planted
  values under `%v %+v %#v %s %q %x %X %d`, `fmt.Errorf`, `log.Printf` and both slog handlers) and
  the three routes that still print them: `%p` of a value, a struct that holds one in an unexported
  field, and slog's JSON handler given a bare `[]scan.Finding`. The `ScanConfig.LogWriter` comment
  now names the CLI gate, `cmd/no_payload_in_output_test.go`, and `internal/payloadguard`
  ([#1124](https://github.com/awslabs/ferret-scan/issues/1124)).

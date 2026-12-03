### 🔒 Security

- `pkg/redact`: `Result` and `Request` no longer print their payload through `fmt` and `slog`. Both now implement `fmt.Formatter` and `slog.LogValuer`, so `%v`, `%+v`, `%#v`, `%s`, `%q`, `%x`, `fmt.Errorf` and slog's text handler show counts and byte lengths (and `Incomplete`) instead of every matched value and the redacted body. `Findings()`, `AuditRecord()` and `FindingsWithMatchText()` are unchanged. ([#1124](https://github.com/awslabs/ferret-scan/issues/1124)).

### 🐛 Bug Fixes

- **secrets (quoted values):** a quoted value that holds a quote is now reported whole, as its raw
  bytes, instead of stopping at that quote (part of
  [#1112](https://github.com/awslabs/ferret-scan/issues/1112), Resolution 4). A double-quoted value
  ends at the first unescaped `"`, so an escaped `\"` and a `'` are part of it; a single-quoted value
  ends at the next `'`, so a `"` is part of it; what neither closes, such as mixed quotes, is matched
  as before. A JSON password of 10 characters, an escaped quote and 11 more was reported as its first
  10 characters and the backslash, and `--enable-redaction` left the other 11 in cleartext and wrote
  a copy that did not parse, under `simple`, `format_preserving` and `synthetic` alike; now the whole
  value is redacted and the copy parses. A value with fewer than 8 bytes before an escaped quote was
  not reported at all and now is. The new reading only adds: where the inner quote really closed the
  value (a backslash before a quote in PowerShell, a mixed quote) and the long value runs into a later
  assignment to the same key on the line, that assignment is still reported and redacted as before,
  and the old reading of the first value is reported as before when the long value scores under the
  threshold. **Suppression hashes:** only a finding whose value holds a quote, and that is reported
  whole, gets a new Text and hash, so a rule written for its old, truncated Text stops matching and
  the run lists it in the `matched no finding` note; every other finding keeps its hash. Measured: no
  existing golden case and no finding of the 639-file public corpus changes (15,790 findings before
  and after).

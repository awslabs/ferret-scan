### ⚡ Performance

- **secrets (line gate from the patterns):** SECRETS runs its keyword patterns only on a line that
  holds a provider prefix, a JWT or PEM marker, or a keyword stem beside an `=` or a `:`, which is
  what every one of those patterns needs. Three looser admits are gone: a hand list of substrings
  (`key`, `api`, `pass`, `auth`) beside an `=` or `:`, and any line of 20 bytes or more with a quote,
  or with an `=` or `:`. They sent 27% of the lines of 1 MiB of this repository's documentation, 33%
  of 1 MiB of its Go source and every line of a 1 MiB `key=value` log through those patterns, which
  found nothing on them; now 0.8%, 0.3% and none. Measured CPU of a scan with only SECRETS: 2.48 s to
  0.77 s on the documentation, 2.31 s to 0.63 s on the Go source, 3.89 s to 0.53 s on the log and
  2.60 s to 0.63 s on a 1 MiB JSON catalog. With every check: 7.17 s to 5.27 s of CPU on the
  documentation, and 3.10 s to 1.38 s of wall time on 16 cores, where SECRETS had been the longest
  check; one `10–12` line in that file now costs 1.12x the CPU of the file without it, down from 1.35x.
  The gate is built from the stem lists the patterns are compiled from, so a pattern added later is
  gated with no second edit, and a test walks every pattern's syntax tree to prove each one needs
  what the gate checks. No finding, confidence or suppression hash changes (part of
  [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).

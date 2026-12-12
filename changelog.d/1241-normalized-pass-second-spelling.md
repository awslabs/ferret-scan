### 🐛 Bug Fixes

- **normalized second pass (two spellings on one line):** a value written twice on one line, once in
  ASCII and once with a character the pass folds (an en dash, a non-breaking hyphen, a figure dash, a
  minus sign, a no-break space, a fullwidth digit, a zero-width space), is now two findings, and the
  redacted copy masks both under `simple`, `format_preserving` and `synthetic`
  ([#1241](https://github.com/awslabs/ferret-scan/issues/1241)). The pass counted the second spelling
  as a duplicate of the first because both fold to the same text, so only the ASCII copy was reported
  and the other stayed in cleartext in the redacted copy, with exit 0 under `--fail-on-incomplete`. A
  match of the pass is now a duplicate only when a first-pass finding is on the same bytes. The pass
  also placed a value on the first copy of its text on the line, so when that copy was the digits of a
  token the check rejects (the value's ASCII digits glued to another digit, then the value with en
  dashes), it reported and masked the digits inside the token and left the value: the finding is now
  the value's own copy, at its own column, and the token is left as it is. PHONE reports a number once
  per line, so a second spelling of a number it reported is now reported as a copy of that finding. A
  spelling glued to another token is still not reported, as in ASCII. On the public corpus (639 files,
  542.6 MB) no finding is new, lost or changed; on this repository's Go sources one finding is new, a
  fullwidth SSN in a test fixture beside its ASCII spellings, which the redacted copy had kept. With
  only SSN, one line of 8,000 values written with en dashes took 12.3 s and now takes 0.7 s; 1 MiB of
  documentation with one en dash is unchanged with every check (9.5 s CPU).
  ⚠ A line holding one value in two spellings now reports two findings, so a gate on findings counts
  one more and `--generate-suppressions` writes two rules for it. A rule written for the misplaced
  finding of the wrong-bytes form no longer matches, since that finding now names the value's bytes.

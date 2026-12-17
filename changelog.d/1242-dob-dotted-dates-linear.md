### ⚡ Performance

- **dob (a line of dotted two-digit-year dates):** a line that holds many dates written with dots and
  a two-digit year is now scanned in time proportional to its length
  ([#1242](https://github.com/awslabs/ferret-scan/issues/1242)). The check read the whole line for
  version words once for every dotted date on it, so 4,000 such dates on one line (36 KB) took 18.9 s
  with `--checks DATE_OF_BIRTH`; the same line now takes 0.11 s, 8,000 dates 0.21 s and 32,000 dates
  0.73 s. The version words of a line are now read once, the first time a dotted date needs them.
  Findings, confidence bands, columns and the text of every finding are unchanged, and a dotted date
  on a line with a version word is refused as before.

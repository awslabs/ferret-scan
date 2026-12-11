### 🐛 Bug Fixes

- **sarif (column unit):** every SARIF run now declares `"columnKind": "utf16CodeUnits"`, and each
  region's `startColumn` and `endColumn` count UTF-16 code units of the finding's line
  ([#1230](https://github.com/awslabs/ferret-scan/issues/1230)). They were UTF-8 byte columns with
  no `columnKind`, which SARIF 2.1.0 §3.14.27 requires and which has no byte unit, so a viewer
  marked the wrong characters when a non-ASCII character came before a finding: after
  `Ansprechpartnerin für Rückfragen – Büro München: ` an address starts at character 50, and the
  region said 56. On the public corpus (639 files, 15,791 findings) 217 regions changed, 121 start
  columns and 96 end columns after non-ASCII text inside the finding; read in UTF-16, every one of
  them pointed elsewhere before (175 at other text, 41 past the end of the line, 1 at another copy
  of the value), and every region now names its finding's text. All other regions are byte for
  byte the same. UTF-16 rather than code points because GitHub code scanning does not read
  `columnKind` and its own analyzer, CodeQL, writes `utf16CodeUnits`; the two units differ only
  after a character outside the Basic Multilingual Plane, such as an emoji. A span that cannot be
  converted (no line, or a column outside the line or inside a character) is written without
  columns, which SARIF reads as the whole line. Each byte that is not valid UTF-8 counts as one
  column, as the report's snippet shows one U+FFFD for it. json, yaml, csv, text and junit still
  print byte columns, so their columns and SARIF's now differ on such lines.

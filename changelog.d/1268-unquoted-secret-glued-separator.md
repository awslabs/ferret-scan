### 🐛 Bug Fixes

- **secrets (unquoted value with `#`, `;` or `,`):** in a file whose unquoted right-hand side is a
  literal, an unquoted value now runs on through a `#`, `;` or `,` glued to more of it, instead of
  ending there. Before, a `.env` password of 17 bytes with a `#` after its third byte reported
  nothing, and with the `#` after its tenth byte reported the first ten bytes, and the redacted copy
  kept the other seven while the run said it was complete. Now both report the whole value, and the
  copy holds none of it under `simple`, `format_preserving` and `synthetic`. The files: `.env`,
  `.env.*`, `*.env`, `.envrc`, `.properties`, `.ini`, `.cfg`, `.conf`, `.cnf`, `.yaml` and `.yml`
  (all three bytes), and shell scripts, `Dockerfile` and `Containerfile` (`#` and `,`; a `;` there
  ends the command). A `;` or `,` before the next `key=` pair, a `$NAME` reference or another
  credential of a list still ends the value, so connection strings and `KEY=<v1>,<v2>` lists report
  what they did. Program text, JSON, markup, prose and input with no file name are unchanged. A value
  reports at the confidence the same value gets without the glued byte: HIGH (100) on a line such as
  `DB_PASSWORD=<v>` or `password: <v>`, MEDIUM (85) on `export DB_PASSWORD=<v>`, `ENV DB_PASSWORD=<v>`
  or `db.password=<v>`, which the hook does not block
  ([#1268](https://github.com/awslabs/ferret-scan/issues/1268)).
  ⚠ A commit that passed the hook can now be blocked by a password the scanner did not see before,
  and a finding whose reported text grows gets a new suppression hash: a rule written for the shorter
  text no longer matches it and has to be regenerated.

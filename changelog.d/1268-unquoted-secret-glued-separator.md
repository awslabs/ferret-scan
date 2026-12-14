### 🐛 Bug Fixes

- **secrets (unquoted value with `#`, `;` or `,`):** in a file whose unquoted right-hand side is a
  literal, an unquoted value now runs on through a `#`, `;` or `,` glued to more of it, or a run of
  them (`#;`, `,,`), at any position from its second byte, instead of ending there. Before, a `.env`
  password of 17 bytes with a `#` after its third byte, or after its seventh, reported nothing, and
  with the `#` after its tenth byte reported the first ten bytes, and the redacted copy kept the
  other seven while the run said it was complete. Now each reports the whole value, and the copy
  holds none of it under `simple`, `format_preserving` and `synthetic`. The files: `.env`, `.env.*`,
  `*.env`, `.envrc`, `.properties`, `.ini`, `.cfg`, `.conf`, `.cnf`, `.yaml` and `.yml` (all three
  bytes), and shell scripts, `Dockerfile` and `Containerfile` (`#` and `,`; a `;` there ends the
  command). A `;` or `,` before the next `key=` pair or a `$NAME` reference still ends the value, and
  so does one between two credentials of a list (`KEY=<v1>,<v2>`), which report what they did; a
  list of short identifiers (`sha256,pbkdf2,bcrypt`) is no new finding. A finding reported before
  keeps its type, its ceilings and at least its confidence; only its text and the span the redactor
  masks grow. A token another check types (GitHub, Stripe, Slack, a JWT, the AWS secret key) keeps
  its own span, so a tail glued to it stays in the copy as before, and a placeholder that was dropped
  stays dropped. Program text, JSON, markup, prose and input with no file name are unchanged
  ([#1268](https://github.com/awslabs/ferret-scan/issues/1268)).
  ⚠ A commit that passed the hook can now be blocked: by a password the scanner did not see before,
  or by one that was MEDIUM only because the piece before the glued byte was short and is HIGH as a
  whole (`Tr0ub4dor;3xyzQ` goes from 75 to 100). A finding whose reported text grows gets a new
  suppression hash: a rule written for the shorter text no longer matches it and has to be
  regenerated.

### 🚀 Features

- **suppressions:** a suppression file can now hold a value rule, `value_type` + `value_text` and no
  `hash`, that suppresses every occurrence of one reviewed value (same finding type, same text once the
  surrounding whitespace is trimmed) in any file at any line, instead of one hash rule per occurrence.
  It is written by hand in the same `rules:` list, takes `enabled`, `expires_at` and `reason` like any
  rule, is counted in `stats.suppressed`, named by `--show-suppressed` (`suppressed_by` is its `id`) and
  kept out of redaction; a hash rule that matches the same finding is the one named. There is no new flag.
  The text is stored in clear (a digest of a low-entropy value is as sensitive as the value), matched
  exactly (no case folding, pattern or canonical form), and a half rule, or one that also has a `hash`,
  is refused and named on stderr. `--generate-suppressions` output is unchanged and leaves a value rule
  as it is, and no hash moves. A binary from before this change refuses the rule (unknown key) and
  reports the findings. (#1117)

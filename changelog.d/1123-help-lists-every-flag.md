### 🐛 Bug Fixes

- **cli (--help):** `--help` now lists all 43 registered flags: `--show-suppressed` and `--bind` were
  missing, so `--help` never said the web UI has no authentication. Three wrong statements are
  fixed: the `--suppression-file` default is `suppressions.yaml` in the config directory (or
  `suppressions.file` from the config), not `./.ferret-scan-suppressions.yaml`, which is not read
  unless named; `--fail-on-incomplete` names all 8 NOT FULLY EXAMINED causes plus the
  not-redacted condition and says where the report goes; the project config names are the five
  `FindConfigFile` checks, `config.yaml` first. CONFIGURATION prints the resolved config paths.
  New tests fail when a registered flag has no `--help` row, when a row names an unregistered flag,
  and when a validator count in README.md or docs/architecture-diagram.md differs from the check
  registry; `docs/architecture-diagram.md` said 19 validators and now says 20. No finding, exit code
  or structured output changes
  ([#1123](https://github.com/awslabs/ferret-scan/issues/1123)).

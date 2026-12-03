### 🐛 Bug Fixes

- **sarif:** suppressed results (shown with `--show-suppressed` or `show_suppressed` in config) now
  describe ferret-scan's suppressions correctly. `kind` is `external` (the rules file is an external
  store, SARIF 2.1.0 §3.35.2) instead of `inSource`, each suppression carries `status: "accepted"`,
  and when a run contains any suppressed result every active result carries `"suppressions": []`, as
  §3.27.23 requires. ⚠ SARIF bytes change for runs that contain suppressed results: a consumer that
  matched `kind == "inSource"` must match `external`, and active results in those runs gain an empty
  `suppressions` array. Reports without suppressed results are byte-identical; suppression rule
  hashes are unchanged. (#1128)

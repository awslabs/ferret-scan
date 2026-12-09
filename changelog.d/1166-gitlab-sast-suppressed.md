### 🐛 Bug Fixes

- **gitlab-sast:** `--show-suppressed` now lists suppressed findings in the report. They were
  dropped, so GitLab showed a suppressed finding as one that was never detected, and the only trace
  was a count in `scan.messages`. Each is emitted at severity `Info` with the id, location and
  identifiers of an active finding (so suppressing a finding changes the severity of its existing
  GitLab record instead of resolving it), and a description that begins with the rule id, the
  reason and the expiry. The `scan.messages` count now says "are listed at severity Info". Without
  `--show-suppressed` the report is byte-identical
  ([#1166](https://github.com/awslabs/ferret-scan/issues/1166)).

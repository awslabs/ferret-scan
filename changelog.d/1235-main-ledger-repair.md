### 🔨 Internal

- **ci**: a push to `main` whose tree self-scan fails only because a suppressed line moved is now
  repaired by the workflow instead of leaving `main` red until someone re-anchors the ledger by hand.
  Two pull requests that are each green can do this together: one adds lines above a line the other
  has a rule for (on 2026-12-11, 19 merges left `main` red for 1 h 38 min). The new job
  `repair-ledger` runs `scripts/ledger-repair.sh`, which commits the re-anchored ledger, and nothing
  else, as `github-actions[bot]` with `[skip ci]`, only when `--regenerate` reports no new finding and
  no renamed rule, only reasons-preserving anchor changes differ, and the candidate ledger scans HIGH 0.
  A finding that is really new still fails and nothing is committed. The job is the only one with
  `contents: write` and runs for a push to `main` of this repository alone; see
  [docs/testing/SELF_SCAN.md](docs/testing/SELF_SCAN.md). Fixes
  [#1235](https://github.com/awslabs/ferret-scan/issues/1235).

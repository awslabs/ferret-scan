### 🐛 Bug Fixes

- **pre-commit hook (which scanner `rev:` runs):** the published hook now names the scanner version
  it installs, so a hook pinned with `rev: vX.Y.Z` runs scanner X.Y.Z
  ([#1315](https://github.com/awslabs/ferret-scan/issues/1315)). `.pre-commit-hooks.yaml` asked for
  `ferret-scan` with no version, so pre-commit installed whatever was newest on PyPI when it built
  the hook's environment: hooks pinned to v2.8.0, v2.9.0 and v2.9.1 all ran scanner 2.9.1, and the
  same `rev:` could block a commit on one machine and pass it on another. The file now reads
  `additional_dependencies: ['ferret-scan==X.Y.Z']`. `scripts/hook-version.sh` writes the line
  before a release is tagged (`make set-release-version VERSION=X.Y.Z`), and every workflow a release
  tag starts stops at its first step, before anything is built or published, when the line names
  another version. Releases up to v2.9.1 cannot be changed: to hold the scanner at one of them, add
  `additional_dependencies: ['ferret-scan==X.Y.Z']` under the hook id
  (`docs/PRE_COMMIT_INTEGRATION.md`, "Which scanner the hook runs").
  ⚠ From this release on a pinned hook no longer picks up a newer scanner by itself: move `rev:`
  (or run `pre-commit autoupdate`) to get one. For a few minutes after a release is tagged, until
  its package is on PyPI, a hook environment built at the new `rev:` cannot be installed.

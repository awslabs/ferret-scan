### 🔨 Internal

- **release tooling (one version, every place):** `make set-release-version VERSION=X.Y.Z` writes
  the release's version into the hook file and into every place that tells a user which release to
  copy: each `rev: vX.Y.Z` of this hook and each image tag, found by their shape in every tracked
  file ([#1320](https://github.com/awslabs/ferret-scan/issues/1320)). The places were moved by hand,
  in a pull request after each release, and four of ten had been left behind. A check on every pull
  request (`scripts/release-version.sh check`) now fails when a place names another release than
  the hook file does, and `scripts/version-helper.sh` and `scripts/create-release.sh` no longer
  create or push a tag whose commit names another version there: the release workflows refuse such
  a tag only after it is public. The pull request that moved the documented pins after each
  release is no longer needed.

### 🔨 Internal

- **release tooling:** `scripts/create-release.sh`, the release cut by hand, proposes the version
  `scripts/version-helper.sh` proposes ([#1313](https://github.com/awslabs/ferret-scan/issues/1313)).
  It read the commits with patterns of its own, which named unscoped types (`feat:`, `fix!`), and
  every commit of this repository is scoped: a `feat(scan):` and a breaking `fix(json)!:` were both
  offered as a patch, under "No conventional commits found". A `BREAKING CHANGE:` footer was never
  read (subjects only), and a subject that quotes `fix!` in prose was a major. The script now asks
  the helper (a new `bump-type` command, and `next`) and decides nothing itself; an answer that is
  not a version tags nothing. It keeps what it adds around the version: the branch and clean-tree
  checks, the prompt, a version given as an argument, and a patch when no commit calls for a
  release by its type, said as a default. Also fixed: with 2,000 commits since the tag the script
  printed ten of them and ended with exit 141 before it proposed anything.

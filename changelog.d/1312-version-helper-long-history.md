### 🔨 Internal

- **release tooling:** `scripts/version-helper.sh` (`make version-next`, `version-status`,
  `version-bump`, `version-release`) proposes the right version for a long history, and its
  commands run. With 38 commits and 143 KB of messages since v2.9.0, 27 of them `fix` or `perf`,
  `make version-next` proposed v2.9.0, the current tag: the script piped the commit text into
  `grep -q` under `set -o pipefail`, and a match found before the whole text was written counted
  as no match. A long history with a breaking change in its newest commit and a `feat` in its
  oldest was proposed as a minor. Also fixed: `version-bump` and `version-release` ended with
  "local: can only be used in a function" before reading a commit; `status` ended with exit 141
  after its list when there were more than ten commits; a body line that starts with a word of hex
  letters ("a fix(scan): ...") was read as a commit, and a sentence that names the
  `BREAKING CHANGE:` footer as the footer; and `push` exited 1 after the tag was pushed when
  `CI_PIPELINE_URL` was not set. The script's tests moved to `scripts/versionhelper`, a package the
  workflow's test step runs; in `tests/integration`, which that step leaves out, nothing in CI ran
  them ([#1312](https://github.com/awslabs/ferret-scan/pull/1312)).

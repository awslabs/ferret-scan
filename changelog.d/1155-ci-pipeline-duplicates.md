### 🔨 Internal

- **ci:** a pull request no longer repeats work it has already done
  ([#1155](https://github.com/awslabs/ferret-scan/issues/1155)). The scan job and the Python package
  job each build what they use instead of waiting for a separate `build` job, which sent them back
  into the runner queue. `build-shared.yml` is gone, and with it a second Go-cache step that ended
  in tar errors on every run and saved a copy of about 920 MB for each pull request: eight copies
  held 7.2 GB of the repository's 10 GB cache quota. The Python job's Go cache has a key of its own
  and so holds the six cross-compiled targets: 6 s for those builds on an unchanged tree, against
  149 s. Its tests run against the linux-amd64 binary built for the wheel instead of compiling
  another one. `CHANGELOG`, `Ferret Scan Security Check`, `Build Python Package` and
  `Multi-Architecture Docker Build` cancel the pull-request run that a newer push, label or edit
  supersedes; a run on `main` or on a tag is never cancelled. `Build Python Package` starts on a
  pull request only when Go source, an embedded file under `cmd/`, `internal/` or `pkg/`,
  `python-package/` or the workflow itself changed. A code pull request goes from 16 jobs that run
  to 12. Nothing a tag push builds, publishes or attaches changes.

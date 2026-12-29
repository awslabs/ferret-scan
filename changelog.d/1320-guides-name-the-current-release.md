### 📚 Documentation

- **guides and install scripts (which release to copy):** four places that tell a user which
  release to copy had never been moved, and now name the current release
  ([#1320](https://github.com/awslabs/ferret-scan/issues/1320)). `docs/user-guides/README-Docker.md`
  told CI users to pin image `1.10.0`, 33 releases old; `docs/DOCKER_MULTIARCH.md` showed a pull of
  `1.2.3`, a tag the registry does not have; and `scripts/install-system.sh` and
  `scripts/install-system-windows.ps1` printed a pre-commit configuration for
  `github.com/your-org/ferret-scan` at `rev: v1.0.0`, a repository that does not exist. From this
  release on, every such place is written before the release is tagged, so the guides of a release
  name that release.

# ferret-scan

<div align="center">
  <img src="https://raw.githubusercontent.com/awslabs/ferret-scan/main/docs/images/ferret-scan-logo.png" alt="ferret-scan" width="200"/>
</div>

The PyPI distribution of [ferret-scan](https://github.com/awslabs/ferret-scan): find and redact
sensitive data (PII, secrets, IP markers) in files and streams, with context-aware confidence
scoring and format-preserving redaction. `pip install` gives you the `ferret-scan` command, a
pre-commit hook and a small Python API (`scan_text`, `scan_file`, `redact_text`). The package is a
thin wrapper around the native binary; every command-line argument is passed straight through.

The wheel carries a binary for each platform, but the wrapper runs one only if `--version` names
the installed package version. Otherwise the first `ferret-scan` run downloads the binary from the
GitHub release that matches that version (SHA-256 checked against the release's `checksums.txt`)
and caches it inside the package directory. The Python API never downloads.

**The GitHub repository is the reference for everything:**
[README](https://github.com/awslabs/ferret-scan#readme) ·
[Documentation](https://github.com/awslabs/ferret-scan/blob/main/docs/README.md) ·
[Changelog](https://github.com/awslabs/ferret-scan/blob/main/CHANGELOG.md) ·
[Issues](https://github.com/awslabs/ferret-scan/issues)

## Install

```bash
pip install ferret-scan
ferret-scan --version
```

Python 3.7+. Linux, macOS and Windows on x86_64 and ARM64. Only the download described above needs
network access to github.com. To use a binary you built or vendored, set `FERRET_SCAN_BINARY` to
its path; it wins over every other source.

## Use

```bash
ferret-scan --file secrets.env                                        # values are hidden by default
ferret-scan --file ./src --recursive --checks SECRETS,CREDIT_CARD
ferret-scan --file . --recursive --format sarif --output ferret.sarif --quiet
echo "card 5500-0000-0000-0004 from jordan@example.com" | ferret-scan --stdin --enable-redaction
```

Output formats: `text`, `json`, `csv`, `yaml`, `junit`, `gitlab-sast`, `sarif`. All options:
`ferret-scan --help`, or the documentation index above.

## Python API

```python
from ferret_scan import scan_text, scan_file, redact_text, FerretScanError, IncompleteScanError

result = scan_text("resource: arn:aws:iam::000000000001:user/example-user\n")
for f in result.findings:                      # Finding(type, confidence, confidence_level, line, ...)
    print(f.type, f.confidence, f.confidence_level, f.line)

copy = redact_text("card 4111 1111 1111 1111").redacted   # strategy: format_preserving (default), simple, synthetic
scan_file("/data/export.csv", recursive=False)
```

`scan_text`, `scan_file` and `redact_text` return frozen dataclasses (`ScanResult`: `findings`,
`suppressed`, `stats`; `RedactResult` adds `redacted`). Keyword options: `checks`, `config`,
`suppression_file`, `include_match_text`, `timeout`; `label` (the filename reported for text,
default `<stdin>`) on the text functions; `recursive` and `enable_preprocessors` on `scan_file`.

Each call runs the binary once, in an empty private directory, so the defaults do not depend on
where or how you run it:

- the built-in configuration only: no `.ferret-scan.yaml` or suppression file is discovered, and
  every confidence level is returned. Pass `config=` or `suppression_file=` to opt in (`suppressed`
  then counts what the rules removed); rules match a text finding by its `label`.
- pre-commit detection is switched off (`FERRET_PRECOMMIT=0`), so `PRE_COMMIT=1` in the
  environment cannot change what is found.
- matched text is `None` unless `include_match_text=True`, and no exception message contains it.
- the call fails closed. `FerretScanError` has `returncode` (4 for a wrapper failure such as a
  missing binary, `None` for a timeout) and `stderr`; the message itself carries neither stderr nor
  values. `IncompleteScanError` (binary exit 3, input not fully examined, for example over the
  5 MiB cloud-resource cap) adds `reason` and `partial`; nothing is returned in that case except
  through `partial`, and a redacted `partial` can still contain unredacted values.
- text over 100 MB raises `ValueError` before the binary starts.

One process starts per call (about 130 million instructions of fixed cost), so it suits batch and
request-level use, and calls are thread-safe.

## Pre-commit hook

```yaml
repos:
  - repo: https://github.com/awslabs/ferret-scan
    rev: v2.7.0
    hooks:
      - id: ferret-scan
```

`ferret-scan` is the only hook id the repository defines. pre-commit installs this package into its
own environment, so you do not need to `pip install` it for the hook. The hook runs
`--pre-commit-mode --profile precommit --respect-gitignore` on the staged files whose extensions it
knows and blocks the commit on findings. `args:` replaces that list, so repeat it when you add to it:

```yaml
      - id: ferret-scan
        args: [--pre-commit-mode, --profile, precommit, --respect-gitignore, --confidence, high]
```

More: <https://github.com/awslabs/ferret-scan/blob/main/docs/PRE_COMMIT_INTEGRATION.md>

## Exit codes

`0` the scan ran (findings do not change it; read them from the output) · `1` the run failed ·
`2` an undefined flag, or nothing to do · `3` with `--fail-on-incomplete`, the run did not fully do
what was asked · `4` the wrapper itself failed (no binary, download or checksum failure, could not
start it). `--pre-commit-mode` maps findings onto the exit code instead. Full table: <https://github.com/awslabs/ferret-scan#exit-codes>

## License

Apache-2.0. See [LICENSE](https://github.com/awslabs/ferret-scan/blob/main/LICENSE.txt).

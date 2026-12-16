# Ferret Scan Pre-commit Integration Guide

This guide explains how to integrate Ferret Scan directly into your Git workflow using pre-commit hooks to automatically scan for sensitive data before commits.

## Quick Start

### 1. Install Pre-commit

```bash
# Install pre-commit
pip install pre-commit

# Verify installation
pre-commit --version
```

### 2. Remote Repository Hook (Recommended)

Use the hook directly from GitHub without building locally:

```yaml
repos:
  - repo: https://github.com/awslabs/ferret-scan
    rev: v2.9.0
    hooks:
      - id: ferret-scan
        args: [--pre-commit-mode, --profile, precommit, --respect-gitignore, --]
```

If the repository keeps its own `ferret.yaml` (or `config.yaml`, `.ferret-scan.yaml`), add
`--allow-project-config` to `args` (before the closing `--`), or the hook refuses the file and
exits 1: see [A project config in a hook](#a-project-config-in-a-hook).

#### Which scanner the hook runs

From the first release after v2.9.1, `rev:` pins the scanner as well as the hook: the hook at
`rev: vX.Y.Z` installs `ferret-scan==X.Y.Z`. Moving `rev:` (or running `pre-commit autoupdate`)
moves both, and nothing else does.

At `rev: v2.9.1` and earlier the hook asks for `ferret-scan` with no version, so pre-commit installs
whatever is newest on PyPI when it builds the hook's environment: the same `rev:` can run one
scanner on a machine that built its environment last month and another on a machine that builds it
today. To hold the scanner at one of those releases, name it under the hook id:

```yaml
      - id: ferret-scan
        additional_dependencies: ['ferret-scan==2.9.1']
```

The same key replaces the pinned scanner on any release.

#### Which staged files the hook is handed

Every staged text file, whatever its name: `types: [text]` is pre-commit's own test of the file's
content and name. `.env`, key files with no extension (`id_rsa`), `.pem`, `.tfvars`, `.properties`,
`.ini`, `.csv`, `.log`, `Dockerfile` and notebooks are handed over, as are the source files. Test
files (`test_*`, `*_test.*`), vendored folders and the suppressions file are left out by the
hook's `exclude`.

Documents, pictures, audio and video are not handed over in this release. The time the scanner
needs to read a PDF at commit time is not bounded yet, so PDFs follow in a second step, once
reading one has a bound; Office and OpenDocument files can carry other documents inside them and
follow in the same step. Scan them in CI with `--file . --recursive`.

The hook's `args` end with `--`, so that a staged file whose name starts with a dash is read as a
file name. Keep it last when you write your own `args`. A configuration that sets its own `files`
pattern keeps it, and `types: [text]` applies with it; add `types: [file]` next to the pattern to
hand the hook files that are not text.

### 3. Direct Binary Integration

First, build the ferret-scan binary:
```bash
make build
# This creates bin/ferret-scan
```

Create a `.pre-commit-config.yaml` file in your repository:

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan
        entry: ./bin/ferret-scan --pre-commit-mode --profile precommit --respect-gitignore --
        language: system
        types: [text]
        exclude: '(^(\.git/|bin/|dist/|node_modules/|\.cache/|vendor/|\.venv/|__pycache__/))|((^|/)\.?ferret-scan-suppressions\.ya?ml$)|((^|/)(test_[^/]*|[^/]+_test)\.[^/]+$)'
        pass_filenames: true
```

**Alternative: Build from source (if binary not available):**

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan
        entry: go run ./cmd --pre-commit-mode --profile precommit --respect-gitignore --
        language: system
        types: [text]
        exclude: '(^(\.git/|bin/|dist/|node_modules/|\.cache/|vendor/|\.venv/|__pycache__/))|((^|/)\.?ferret-scan-suppressions\.ya?ml$)|((^|/)(test_[^/]*|[^/]+_test)\.[^/]+$)'
        pass_filenames: true
```

### 4. Python Package Integration

Using the PyPI package:

```bash
# Install ferret-scan from PyPI
pip install ferret-scan
```

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan
        entry: ferret-scan --pre-commit-mode --profile precommit --respect-gitignore --
        language: python
        types: [text]
        exclude: '(^(\.git/|bin/|dist/|node_modules/|\.cache/|vendor/|\.venv/|__pycache__/))|((^|/)\.?ferret-scan-suppressions\.ya?ml$)|((^|/)(test_[^/]*|[^/]+_test)\.[^/]+$)'
        pass_filenames: true
```

### 5. Install and Test

```bash
# Build the binary (if using direct binary integration)
make build

# Install the hooks
pre-commit install

# Test on all files
pre-commit run --all-files

# Test on specific files
pre-commit run --files sensitive-file.py
```

## Pre-commit Mode Features

When `--pre-commit-mode` is enabled, Ferret Scan automatically:

- **Enables quiet mode** - Reduces verbose output for cleaner pre-commit logs
- **Disables colors** - Ensures compatibility with all terminal environments
- **Uses appropriate exit codes** - Returns 1 to block commits when high confidence findings are detected
- **Optimizes performance** - Uses efficient batch processing for multiple files
- **Respects file filtering** - Only processes files passed by pre-commit's file filtering

> **Tip — fail on incomplete coverage.** Add `--fail-on-incomplete` to make the
> hook exit `3` when any file was not fully scanned — either its validator coverage
> was cut short (a timeout, cancellation, or per-validator budget) or the file could
> not be opened at all (permissions, a dangling symlink) — so a partially-scanned or
> unscanned file blocks the commit instead of passing silently. Without the flag,
> both conditions only print a warning to stderr. It escalates an otherwise-clean pre-commit result to
> `3` and never downgrades a findings-based non-zero exit.

## Environment Detection

Ferret Scan automatically detects pre-commit environments by checking for:

- `PRE_COMMIT` environment variable (set by pre-commit for the hook run)
- `_PRE_COMMIT_RUNNING` environment variable (some pre-commit versions)
- `PRE_COMMIT_HOOK` / `GIT_HOOK_TYPE` (name a hook invocation)

When detected, it automatically enables pre-commit optimizations even without the `--pre-commit-mode` flag.

`PRE_COMMIT_HOME` is **not** a signal: it is pre-commit's cache location, which pre-commit reads but never sets, and which users commonly export persistently — treating it as a signal used to switch every scan in that shell into pre-commit mode.

## Configuration Options

### Basic Configuration

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan
        entry: ./bin/ferret-scan --pre-commit-mode
        language: system
        types: [text]
        pass_filenames: true
        args:
          - --confidence
          - high,medium
          - --checks
          - CREDIT_CARD,SECRETS,SSN
          - --
```

### Advanced Configuration with Environment Variables

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan - Custom
        entry: ./bin/ferret-scan --pre-commit-mode --
        language: system
        types: [text]
        exclude: (test_|_test\.|spec_|_spec\.|\.md$)
        pass_filenames: true
        env:
          FERRET_PRECOMMIT_BATCH_SIZE: "25"
          FERRET_PRECOMMIT_EXIT_ON: "high"
          FERRET_PRECOMMIT_EXIT_ON_FIRST: "false"
```

### Environment Variables

| Variable | Options | Default | Description |
|----------|---------|---------|-------------|
| `FERRET_PRECOMMIT_BATCH_SIZE` | Number (1-100) | `50` | Files processed per batch |
| `FERRET_PRECOMMIT_EXIT_ON` | `high`, `medium`, `low`, `none` | `high` | When to block commits. Exact spelling, case-sensitive: any other value (`MEDIUM`, `Medium`, `off`) makes the hook exit 1 before scanning, naming the variable, rather than silently blocking on `high` only |
| `FERRET_PRECOMMIT_EXIT_ON_FIRST` | `true`, `false` | `false` | Exit on first finding |
| `FERRET_PRECOMMIT` | `0`, `false`, `f` | unset | **Opt out** of pre-commit mode entirely, even inside a real hook |

### How pre-commit mode is detected

Pre-commit mode is inferred from the environment, and it is not cosmetic: it forces quiet output,
disables colour, applies pre-commit exit-code semantics, and selects the
[`precommit` profile](#the-precommit-profile). These are the only signals:

| Signal | Set by |
|---|---|
| `PRE_COMMIT` | pre-commit itself |
| `_PRE_COMMIT_RUNNING` | pre-commit itself (some versions) |
| `PRE_COMMIT_HOOK` | a hook invocation |
| `GIT_HOOK_TYPE` | a hook invocation |

`--pre-commit-mode` forces it on regardless, and `FERRET_PRECOMMIT=0` forces it off — the flag wins
over the variable, being the more specific request.

**An explicit flag outranks the inference.** `--format`, `--quiet` and `--no-color` are respected
when you pass them; the pre-commit values are defaults for when you do not. And an `--output` file
you asked for is always written, even on a clean run where the console output is deliberately
silent, on `--stdin` as on `--file`.

The machine reports name the profile the mode applied, because it narrows the run: json and yaml
carry `"profile": {"name": "precommit", "selected_by": "pre-commit mode"}` in their `scan` block
beside `checks_run` and `checks_not_run`, junit has the `ferret-scan.profile` and
`ferret-scan.profile_selected_by` properties, and sarif `ferretScanProfile` and
`ferretScanProfileSelectedBy` in `run.properties`. See
[A narrowed run says what it ran](COVERAGE_DISCLOSURE.md#a-narrowed-run-says-what-it-ran).

`--quiet=false` means "give me the full report", and that now reaches the **formatter**, not just the
progress output. It previously did not: the formatters were told pre-commit mode was active from the
DETECTED value rather than from the decision, so on a clean run they emitted an empty document —
measured at 0 bytes with `--format json` where `--quiet=false` outside pre-commit mode gives 238. An
empty document is not a quiet document; a consumer gets a parse error or reads no findings. The
`--stdin` path was affected differently and more completely, because it returns before the flag guard
is reached at all.

> **Changed in this release.** Detection previously also treated `MSYSTEM`, `MINGW_PREFIX`,
> `GIT_EXEC_PATH`, `GITHUB_DESKTOP`, and "the working directory is a git repository containing a
> pre-commit hook file" as pre-commit signals — on Windows only. None of those indicates a hook
> *invocation*: Git Bash always sets `MSYSTEM`, so running ferret-scan from the usual Windows shell
> was silently treated as running inside a hook, which reshaped ordinary scans and made the same
> repository behave differently per platform. They have been removed
> ([#353](https://github.com/awslabs/ferret-scan/issues/353)).

### A project config in a hook

In pre-commit mode, a config file found in the working directory (`config.yaml`, `ferret.yaml`,
`ferret.yml`, `.ferret-scan.yaml`, `.ferret-scan.yml`) is **refused**, on `--file` and `--stdin`, whether
pre-commit mode came from `--pre-commit-mode` or from a hook environment variable. Nothing is scanned,
the exit code is 1, and stderr says why:

```text
Error: ferret.yaml was found in the working directory and is not used in pre-commit mode: a config inside the change under review could disable the checks that review it (THREAT_MODEL TM-13). Add --allow-project-config to the hook's args to use it, or name a config with --config <path>.
```

The reason is that the commit under review can add or edit that file, and a config can narrow a hook to
one check. Pre-commit shows a hook's output only when the hook fails, so a hook that quietly used it would
pass a commit it should block. A refusal fails once and says how to fix it; ignoring the file would fail
silently for a team that relies on it. A config in the user config directory is yours, not part of the
change, and is not refused.

To see what the hook would refuse before the first commit does, run `ferret-scan --check-config` from the repository root: it names the config file, says that pre-commit mode refuses it unless `--allow-project-config` is passed, and lists any configured value that would not take effect. It always reads the file; run with `PRE_COMMIT=1` (or `--pre-commit-mode`) and without `--allow-project-config` it also counts the refusal as a problem and exits 1, exactly as the hook would, so `PRE_COMMIT=1 ferret-scan --check-config` is a faithful dry run of the hook's config handling.

A team that keeps a project config on purpose adds one argument:

```yaml
      - id: ferret-scan
        args: [--pre-commit-mode, --profile, precommit, --respect-gitignore, --allow-project-config, --]
```

or names the file, which is visible in the hook's arguments and needs no flag:
`--config .ferret-scan.yaml`. `--allow-project-config` is a command-line flag only; no config key or
environment variable sets it. With it the run is what it was before: the file is used and named on
stderr.

> **⚠ Changed in this release.** A hook that relied on a `ferret.yaml`, `config.yaml` or `.ferret-scan.yaml`
> in the repository now exits 1 with the error above until `--allow-project-config` or `--config <path>`
> is added to its `args` ([#293](https://github.com/awslabs/ferret-scan/issues/293)). The shipped
> `.pre-commit-hooks.yaml` does not carry the flag.

### The precommit profile

Pre-commit mode, and `--profile precommit` on its own, use the profile named `precommit`. If your
config file defines `profiles.precommit`, that profile is used exactly as written (in a hook, a config
in the repository reaches this step only with `--allow-project-config` or `--config <path>`; see
[A project config in a hook](#a-project-config-in-a-hook)). If it does not, or there is no config file,
ferret-scan supplies a built-in one, which yields to what your config wrote:

| Setting | Built-in profile | Your config file, when it has no `profiles.precommit` |
|---|---|---|
| `checks` | `CREDIT_CARD,SECRETS,SSN,EMAIL,PHONE,IP_ADDRESS` | Those six plus every type `defaults.checks` names. A config can add types to a hook but cannot remove any of the six. `all` adds nothing: the hook runs the six and prints one note naming `profiles.precommit.checks` |
| `confidence_levels` | `high,medium` | `defaults.confidence_levels`, when the file sets it. It filters what is displayed; `FERRET_PRECOMMIT_EXIT_ON` decides what blocks |
| `format` | `text` | Stays `text`, because a hook prints for a person. `--format` overrides it |
| `redaction.strategy`, `redaction.output_dir` | not set | The file's `redaction:` block |
| Booleans | `no_color` and `enable_preprocessors` on, the rest off | Inherited from the file's `defaults:`, including `fail_on_incomplete` and `respect_gitignore` |
| Anything else | not set | Inherited from the file |

Command-line flags outrank both. The built-in profile does not set `respect_gitignore`, so pass
`--respect-gitignore` (the published hook does) or set it in your config. `--list-profiles` marks the
profile `precommit (built-in)`, `--check-config` names the profile a pre-commit run would select and why,
and `--debug` names the active profile, why it was selected, and each setting it supplied.

> **Changed in this release.** The built-in profile used to replace the config's `checks`,
> `confidence_levels`, `redaction.strategy` and `redaction.output_dir`, and every profile turned a
> config's `fail_on_incomplete: true` off. A config naming `PASSPORT` got the six types above, so a HIGH
> passport passed the hook at exit 0, and `strategy: simple` came back as `format_preserving` with the
> passport in cleartext. Hooks now run the types your config names and honour `fail_on_incomplete`, so
> they may block commits they used to let through
> ([#768](https://github.com/awslabs/ferret-scan/issues/768)).

## Team Configurations

### Security-Critical Projects

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan-strict
        name: Ferret Scan - High Security
        entry: ./bin/ferret-scan --pre-commit-mode --confidence high,medium --verbose --
        language: system
        types: [text]
        exclude: (test_|_test\.|spec_|_spec\.)
        pass_filenames: true
        env:
          FERRET_PRECOMMIT_EXIT_ON: "medium"
```

### Development Teams (Advisory Mode)

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan-advisory
        name: Ferret Scan - Advisory
        entry: ./bin/ferret-scan --pre-commit-mode --confidence high,medium,low --
        language: system
        types: [text]
        pass_filenames: true
        env:
          FERRET_PRECOMMIT_EXIT_ON: "none"  # Never block commits
```

### Balanced Approach

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan-balanced
        name: Ferret Scan - Balanced
        entry: ./bin/ferret-scan --pre-commit-mode --confidence high,medium --
        language: system
        types: [text]
        exclude: (test_|_test\.|docs/|README)
        pass_filenames: true
        env:
          FERRET_PRECOMMIT_EXIT_ON: "high"
```

## Configuration Requirements

**Important:** For ferret-scan to properly detect intellectual property (IP) and other sensitive data, you need a configuration file. The configuration file defines detection patterns, confidence levels, and validation rules.

### Required Configuration File

Create a `ferret.yaml` configuration file in your project root:

```bash
# Copy the example configuration
cp examples/ferret.yaml ferret.yaml

# Or download from the repository
curl -O https://raw.githubusercontent.com/your-org/ferret-scan/main/examples/ferret.yaml

# Commit the config file to your repository
git add ferret.yaml
git commit -m "Add ferret-scan configuration"
```

The configuration file includes:
- **IP detection patterns** - Internal URLs, cloud infrastructure, corporate networks
- **IP sub-type control** - Disable specific IP types (e.g., `disabled_types: [copyright]`) to avoid noise from standard copyright headers
- **Validation rules** - Confidence scoring and pattern matching
- **Check types** - CLOUD_RESOURCES, CREDIT_CARD, EMAIL, INTELLECTUAL_PROPERTY, IP_ADDRESS, METADATA, PASSPORT, PERSON_NAME, PHONE, SECRETS, SOCIAL_MEDIA, SSN, VIN
- **Preprocessor settings** - Document text extraction and metadata analysis

**Important for pre-commit:** a config file found in the working directory is refused in pre-commit mode unless the hook's `args` include `--allow-project-config` (or name it with `--config ferret.yaml`); see [A project config in a hook](#a-project-config-in-a-hook).

**Important for CI/CD:** The `ferret.yaml` file must be committed to your repository and available in the working directory where ferret-scan runs. All CI/CD examples above assume this file exists in the project root.

## Configuration Profiles

Create a `ferret.yaml` configuration file for team-wide settings:

```yaml
defaults:
  confidence_levels: "high,medium"
  checks: "CREDIT_CARD,SECRETS,SSN,EMAIL"

profiles:
  precommit:
    format: text
    confidence_levels: high,medium
    checks: CREDIT_CARD,SECRETS,SSN,PASSPORT,EMAIL,PERSON_NAME
    verbose: false
    no_color: true
    recursive: false
    quiet: true
    show_match: false
    enable_preprocessors: true
    respect_gitignore: true
    description: "Pre-commit hook — fast scan of staged files for critical PII types"
```

Reference the profile in your pre-commit config:

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan
        entry: ./bin/ferret-scan --pre-commit-mode --profile precommit --respect-gitignore --
        language: system
        types: [text]
        pass_filenames: true
```

Defining `profiles.precommit` replaces the [built-in profile](#the-precommit-profile): the hook runs
exactly the checks listed there, and any key the profile leaves out is inherited from `defaults:`.

## Multiple Hook Strategy

Use different configurations for different file types. Give the second hook the first one's
pattern as its `exclude`, so that the two together are still handed every text file:

```yaml
repos:
  - repo: local
    hooks:
      # Strict scanning for configuration files
      - id: ferret-scan-config
        name: Ferret Scan - Config Files
        entry: ./bin/ferret-scan --pre-commit-mode --checks SECRETS,EMAIL --
        language: system
        types: [text]
        files: (^|/)\.env[^/]*$|\.(env|conf|config|ini|yaml|yml)$
        pass_filenames: true
        env:
          FERRET_PRECOMMIT_EXIT_ON: "medium"

      # Standard scanning for every other text file
      - id: ferret-scan-source
        name: Ferret Scan - Source Code
        entry: ./bin/ferret-scan --pre-commit-mode --confidence high --
        language: system
        types: [text]
        exclude: (^|/)\.env[^/]*$|\.(env|conf|config|ini|yaml|yml)$
        pass_filenames: true
        env:
          FERRET_PRECOMMIT_EXIT_ON: "high"
```

## Suppression Management

Ferret Scan supports a sophisticated suppression system for handling false positives:

### Quick Suppression Setup

```bash
# Generate suppressions for existing code
./bin/ferret-scan --file . --recursive --generate-suppressions --suppression-file .ferret-scan-suppressions.yaml

# Review and enable legitimate suppressions
vim .ferret-scan-suppressions.yaml

# Keep suppressions local (recommended)
echo ".ferret-scan-suppressions.yaml" >> .gitignore
```

### Suppression File Example

```yaml
version: "1.0"
rules:
  - id: "SUP-00000001"
    hash: "d7cba2ce6b8361659c919a5dffc28886cb490a9e8f63aa04437207b701297282" # pragma: allowlist secret
    reason: "Test credit card number in documentation"
    enabled: true
    created_at: "2024-01-15T10:30:00Z"
    metadata:
      finding_type: "CREDIT_CARD"
      filename: "README.md"
      line_number: "42"
```

### Excluding the Suppressions File from Scanning

The suppressions file itself contains hashes and metadata that can trigger false positives. The recommended `exclude` regex in the pre-commit hook entry already handles this by matching `.ferret-scan-suppressions.yaml` and `.ferret-scan-suppressions.yml`. If you write a custom exclude pattern, make sure to include the suppressions file.

### Using Suppressions with Pre-commit

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan
        entry: ./bin/ferret-scan --pre-commit-mode --show-suppressed --suppression-file .ferret-scan-suppressions.yaml --
        language: system
        types: [text]
        pass_filenames: true
```

## Performance Optimization

### File Filtering

Leave out folders nobody edits by hand with `exclude`, and keep `types: [text]`. A list of
extensions in `files` leaves out `.env`, key files with no extension, `.tfvars`, `.properties`,
`.csv` and the other files a secret is committed in by mistake:

```yaml
types: [text]
exclude: (^|/)(node_modules|vendor|dist|build|\.git)/|(^|/)(test_[^/]*|[^/]+_test)\.[^/]+$
```

### Batch Processing

Optimize batch size for your repository:

```yaml
env:
  FERRET_PRECOMMIT_BATCH_SIZE: "25"  # Smaller batches for large repos
  # or
  FERRET_PRECOMMIT_BATCH_SIZE: "100" # Larger batches for small repos
```

### Check Selection

Use specific checks instead of scanning everything:

```yaml
entry: ./bin/ferret-scan --pre-commit-mode --checks CREDIT_CARD,SECRETS,SSN
```

## Troubleshooting

### Common Issues

**1. "Binary not found" or "Command failed"**
```bash
# Build the ferret-scan binary (recommended)
make build

# Then use the binary in your config:
entry: ./bin/ferret-scan --pre-commit-mode

# Or use go run as fallback:
entry: go run ./cmd --pre-commit-mode
```

**2. "Too many false positives"**
```bash
# Use suppressions (recommended)
./bin/ferret-scan --file . --recursive --generate-suppressions --suppression-file .ferret-scan-suppressions.yaml

# Or adjust confidence levels
entry: ./bin/ferret-scan --pre-commit-mode --confidence high

# Disable noisy IP sub-types (e.g., copyright notices on all source files)
entry: ./bin/ferret-scan --pre-commit-mode --disable-ip-types copyright
```

**3. "Scans are too slow"**
```bash
# Leave out generated and vendored folders
exclude: (^|/)(node_modules|vendor|dist|build)/

# Increase batch size
env:
  FERRET_PRECOMMIT_BATCH_SIZE: "100"

# Use specific checks
entry: ./bin/ferret-scan --pre-commit-mode --checks CREDIT_CARD,SECRETS
```

**4. "Different results between local and CI"**
```bash
# Ensure consistent configuration
# Use the same ferret.yaml file in both environments

# Check file paths and content
# Suppressions match by hash: a different line number, file basename or line content breaks matching
# (line endings, indentation and trailing whitespace do not, for rules written with formula v5)
# A rule whose finding only moved to another line matches again after --generate-suppressions,
# which re-anchors it; a renamed file or an edited line needs a new rule
# A binary that predates formula v5 does not read v5 rules: run the same version locally and in CI
```

### Debug Mode

Enable debug output for troubleshooting:

```yaml
entry: ./bin/ferret-scan --pre-commit-mode --debug --verbose
```

### Testing Configuration

```bash
# Test without committing
pre-commit run ferret-scan --all-files

# Test on specific files
pre-commit run ferret-scan --files suspicious-file.py

# Bypass for legitimate commits
git commit --no-verify -m "Bypass scan for test data"
```

## Docker Integration

Ferret Scan provides excellent Docker support for containerized environments and CI/CD pipelines.

### Docker Pre-commit Integration

You can use the Docker container in pre-commit hooks. With `language: docker_image`, pre-commit
mounts the repository at `/src`, makes it the working directory and appends the staged file names,
so `ferret.yaml` and the names resolve inside the container:

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan-docker
        name: Ferret Scan - Docker
        entry: ferret-scan:latest
        language: docker_image
        args: [--config, ferret.yaml, --pre-commit-mode, --]
        types: [text]
        pass_filenames: true
```

### Using Finch (Docker Alternative)

For environments using Finch instead of Docker. pre-commit runs `entry` without a shell, so the
`sh -c` wrapper is what mounts the current directory; the staged file names arrive as `"$@"`:

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan-finch
        name: Ferret Scan - Finch
        entry: sh -c 'finch run --rm -v "$PWD":/src -w /src ferret-scan:latest "$@"' sh
        language: system
        args: [--config, ferret.yaml, --pre-commit-mode, --]
        types: [text]
        pass_filenames: true
```

### Building the Docker Image

```bash
# Build the image
docker build -t ferret-scan .
# or with Finch
finch build -t ferret-scan .

# Test the image
docker run --rm ferret-scan --version
# or with Finch
finch run --rm ferret-scan --version
```

### Docker Container Features

- **Ultra-minimal size**: ~5-10MB using scratch base image
- **Security**: Runs as non-root user (ferret:1000)
- **Flexibility**: Supports both CLI and web modes
- **Performance**: Static binary with no runtime dependencies

### Docker Usage Examples

```bash
# CLI mode - scan files
docker run --rm -v $(pwd):/data ferret-scan --file /data --recursive

# Pre-commit mode
docker run --rm -v $(pwd):/data ferret-scan --pre-commit-mode /data/file.py

# Web UI mode, reachable from this machine only
docker run --rm -p 127.0.0.1:8080:8080 ferret-scan --web --port 8080

# With configuration file
docker run --rm -v $(pwd):/data -v $(pwd)/ferret.yaml:/ferret.yaml ferret-scan --config /ferret.yaml --file /data
```

## CI/CD Integration

### GitLab CI/CD

Add Ferret Scan to your `.gitlab-ci.yml`:

```yaml
ferret-scan:
  stage: security
  image: ferret-scan:latest
  script:
    - ferret-scan --file . --recursive --format gitlab-sast --output ferret-sast-report.json
  artifacts:
    reports:
      sast: ferret-sast-report.json
    expire_in: 1 week
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

### GitHub Actions

Add to your `.github/workflows/security.yml`:

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  ferret-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Ferret Scan
        run: |
          docker run --rm -v ${{ github.workspace }}:/data \
            ferret-scan:latest --config /data/ferret.yaml --file /data --recursive \
            --format json --output /data/results.json

      - name: Upload results
        uses: actions/upload-artifact@v4
        with:
          name: ferret-scan-results
          path: results.json
```

### Jenkins Pipeline

```groovy
pipeline {
    agent any

    stages {
        stage('Security Scan') {
            steps {
                script {
                    docker.image('ferret-scan:latest').inside('-v ${WORKSPACE}:/data') {
                        sh 'ferret-scan --config /data/ferret.yaml --file /data --recursive --format json --output /data/results.json'
                    }
                }
                archiveArtifacts artifacts: 'results.json', fingerprint: true
            }
        }
    }
}
```

### Azure DevOps

Add to your `azure-pipelines.yml`:

```yaml
- task: Docker@2
  displayName: 'Run Ferret Scan'
  inputs:
    command: 'run'
    arguments: '--rm -v $(Build.SourcesDirectory):/data ferret-scan:latest --config /data/ferret.yaml --file /data --recursive --format json --output /data/results.json'

- task: PublishBuildArtifacts@1
  inputs:
    pathToPublish: 'results.json'
    artifactName: 'ferret-scan-results'
```

### Pre-commit in CI/CD

Many CI/CD systems can run pre-commit hooks directly:

```yaml
# GitLab CI example
pre-commit-scan:
  stage: test
  image: python:3.13
  before_script:
    - pip install pre-commit
    - docker pull ferret-scan:latest
  script:
    - pre-commit run ferret-scan --all-files
```

## Integration Examples

### With Other Security Tools

```yaml
repos:
  # Ferret Scan for comprehensive sensitive data detection
  - repo: local
    hooks:
      - id: ferret-scan
        name: Ferret Scan
        entry: ./bin/ferret-scan --pre-commit-mode --profile precommit --respect-gitignore --
        language: system
        types: [text]
        pass_filenames: true

  # Additional security tools
  - repo: https://github.com/Yelp/detect-secrets
    rev: v1.4.0
    hooks:
      - id: detect-secrets
        exclude: \.ferret-scan-suppressions\.yaml$

  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v4.4.0
    hooks:
      - id: check-added-large-files
      - id: check-merge-conflict
```

### CI/CD Integration

For GitHub Actions, GitLab CI, or other CI systems:

```yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan-ci
        name: Ferret Scan - CI
        entry: ./bin/ferret-scan --pre-commit-mode --format junit --output ferret-results.xml --
        language: system
        types: [text]
        pass_filenames: true
        env:
          FERRET_PRECOMMIT_EXIT_ON: "high"
```

## Best Practices

### 1. Start Gradually

- Begin with advisory mode (`FERRET_PRECOMMIT_EXIT_ON: "none"`)
- Let the team learn what sensitive data looks like
- Gradually increase strictness

### 2. Use Appropriate Scope

- Focus on files that could contain real sensitive data
- Exclude test files, documentation, and generated code
- Use specific file patterns for better performance

### 3. Team Alignment

- Create a shared `ferret.yaml` configuration file
- Document your configuration choices in README
- Train team on using `--no-verify` when appropriate
- Set up suppressions for known false positives

### 4. Performance Optimization

- Use specific file patterns instead of scanning everything
- Adjust batch size based on repository size
- Consider using specific check types instead of "all"

### 5. Always Use `--respect-gitignore`

- Pre-commit hooks only scan tracked/staged files, so use `--respect-gitignore` to ensure ferret-scan skips files matching `.gitignore` patterns
- This avoids false positives from build artifacts, vendored dependencies, and generated files that happen to be passed by pre-commit's file filter
- The built-in `precommit` profile does not set `respect_gitignore`, so pass the flag (the published hook does), or set `respect_gitignore: true` in your config's `defaults:` or `profiles.precommit`

### 6. Suppression Strategy

- Keep suppressions local to each developer (recommended)
- Or use shared suppressions for team consistency
- Regular review of suppressions to ensure they're still valid
- Use expiration dates for temporary suppressions

## Migration from Old Systems

If you're migrating from wrapper scripts or other pre-commit integrations:

### Remove Old Files

```bash
# Remove old wrapper scripts
rm -f scripts/enhanced-pre-commit-wrapper.sh
rm -f scripts/setup-pre-commit.sh

# Remove old configuration files
rm -f .pre-commit-config-advisory.yaml
```

### Update Configuration

Replace old wrapper-based configurations with direct integration:

```yaml
# OLD (remove this)
entry: scripts/enhanced-pre-commit-wrapper.sh
env:
  FERRET_CONFIDENCE: "high"
  FERRET_FAIL_ON: "high"

# NEW (use this)
entry: ./bin/ferret-scan --pre-commit-mode --confidence high
env:
  FERRET_PRECOMMIT_EXIT_ON: "high"
```

### Test Migration

```bash
# Test the new configuration
pre-commit run ferret-scan --all-files

# Compare results with old system to ensure consistency
```

## Support

For additional help:
- Run `./bin/ferret-scan --help` for all command-line options
- Check `ferret.yaml` configuration examples
- See `docs/suppression-system.md` for detailed suppression documentation
- Use `--debug --verbose` flags for detailed troubleshooting
- Review the integration test examples in `tests/integration/precommit_*_test.go`

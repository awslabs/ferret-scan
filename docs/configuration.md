# Ferret Configuration Guide

[← Back to Documentation Index](README.md)

This document provides detailed information about configuring Ferret Scan using the YAML configuration file.

**IMPORTANT: Custom internal URL patterns and intellectual property patterns can ONLY be configured through the ferret.yaml configuration file. There are no command-line options to specify these patterns.**

## Enhanced Validator Features (2025)

All validators now include advanced false positive prevention and enhanced accuracy features:

### Universal Enhancements
- **Zero Confidence Filtering**: Automatically excludes matches with 0% confidence scores
- **Context-Aware Analysis**: Improved keyword analysis and contextual validation
- **Test Data Detection**: Enhanced identification and filtering of placeholder/test patterns
- **Enhanced Validation**: Mathematical and structural validation for applicable data types

### Validator-Specific Enhancements
- **IP Address Validator**: RFC-compliant sensitivity filtering (excludes private, reserved, documentation ranges)
- **Credit Card Validator**: Mathematical validation with Luhn algorithm; known test numbers (the card numbers payment processors publish for their sandboxes, a test-pattern list, repeating shapes) are still reported, so still redacted, but capped at LOW 15
- **Email Validator**: Advanced domain validation with context analysis
- **Phone Validator**: International format support with cross-validator false positive prevention
- **SSN Validator**: Domain-aware validation with HR/Tax/Healthcare context understanding
- **Passport Validator**: Multi-country format support with travel context analysis
- **Secrets Validator**: Enhanced entropy analysis with 40+ API key patterns
- **Intellectual Property Validator**: Patent, trademark, copyright detection with internal URL filtering
- **🆕 Enhanced Metadata Validator**: Preprocessor-aware validation with intelligent content routing and type-specific patterns

### Enhanced Metadata Processing Architecture (2025)

The metadata validator now includes a sophisticated dual-path routing system that separates metadata from document content:

- **Content Router**: Intelligently separates metadata from document body content
- **Preprocessor-Aware Validation**: Applies specific validation rules based on metadata source type
- **Enhanced Confidence Scoring**: Includes preprocessor-specific confidence boosts and context awareness
- **Dual Validation Paths**: Metadata goes exclusively to metadata validator, document content to other validators
- **Type-Specific Patterns**: Different validation patterns for image, document, audio, and video metadata

These enhancements require no configuration changes - they are automatically applied to improve accuracy and reduce false positives.

## Configuration File Structure

The configuration file has five main sections:
- `defaults`: Default settings applied when no profile is specified
- `preprocessors`: Configuration for text extraction
- `validators`: Global validator-specific configurations
- `suppressions`: Suppression system configuration
- `profiles`: Named configuration profiles for different scanning scenarios

## File Exclusion Patterns

Ferret Scan supports excluding files and directories from scanning using glob patterns. Exclusion patterns can be configured in three ways:

### Command Line Flag
```bash
# Single exclusion
ferret-scan --file . --recursive --exclude ".git"

# Multiple exclusions (comma-separated)
ferret-scan --file . --recursive --exclude ".git,*.log,node_modules"

# The same, with the flag repeated: each --exclude adds to the list
ferret-scan --file . --recursive --exclude ".git" --exclude "*.log" --exclude "node_modules"
```

`--checks`, `--confidence`, `--disable-ip-types` and `--validator-budget` take a comma-separated list
the same way, and a repeat of any of them adds to the list too.

### Configuration File (Defaults)
```yaml
defaults:
  exclude_patterns:
    - ".git"          # Exclude .git directory
    - "*.log"         # Exclude all .log files
    - "node_modules"  # Exclude node_modules directory
    - "target"        # Exclude target directory
    - "*.tmp"         # Exclude temporary files
```

### Configuration File (Profiles)
```yaml
profiles:
  development:
    exclude_patterns:
      - ".git"
      - "node_modules"
      - "target"
      - "build"
      - "dist"
      - "*.log"
      - "*.tmp"
```

### Pattern Matching Rules

Exclusion patterns use **glob pattern matching** (not regular expressions), which means:

- **Dots are literal characters** - use `.git` not `\.git`
- **Asterisks are wildcards** - `*.log` matches all files ending with ".log"
- **Question marks match single characters** - `test?.txt` matches "test1.txt", "testa.txt", etc.
- **Square brackets match character ranges** - `[abc]*.txt` matches files starting with "a", "b", or "c"

**Important**: Since these are glob patterns, not regex patterns, special characters like `.`, `(`, `)`, `+`, etc. are treated as literal characters and do not need escaping.

Exclusion patterns support the following matching strategies:

1. **Filename Matching**: Patterns are matched against the base filename
   - `README.md` matches files named exactly "README.md"
   - `*.log` matches all files ending with ".log"

2. **Directory Matching**: Patterns are matched against directory names in the path
   - `.git` matches any directory named ".git"
   - `node_modules` matches any directory named "node_modules"

3. **Path Substring Matching**: Patterns are matched as substrings within the full path
   - `test` matches any path containing "test"

4. **Directory Exclusion with Trailing Slash**: Patterns ending with "/" are treated as directory exclusions
   - `build/` matches directories named "build"

### Pattern Precedence

When multiple exclusion sources are configured, they are applied in this order:
1. Configuration file defaults
2. Profile-specific patterns (override defaults)
3. Command line flags (override both defaults and profiles)

### Pattern Examples

```yaml
exclude_patterns:
  # Literal matching (no escaping needed)
  - ".git"              # Matches .git directory exactly
  - ".DS_Store"         # Matches .DS_Store files exactly
  - "config.json"       # Matches config.json files exactly

  # Glob wildcards
  - "*.log"             # Matches all .log files
  - "test_*"            # Matches files starting with "test_"
  - "*.tmp"             # Matches all .tmp files

  # Directory patterns
  - "node_modules"      # Matches node_modules directories
  - "target"            # Matches target directories
  - "build/"            # Matches build directories (trailing slash optional)

  # Character ranges
  - "[Tt]est*"          # Matches files starting with "Test" or "test"
  - "file[0-9].txt"     # Matches file0.txt, file1.txt, etc.
```

**Remember**: These are glob patterns, not regular expressions. Characters like `.`, `(`, `)`, `+`, `{`, `}` are treated literally and don't need escaping.

### Common Exclusion Patterns

```yaml
# Version control
exclude_patterns:
  - ".git"
  - ".svn"
  - ".hg"

# Build artifacts
exclude_patterns:
  - "target"        # Maven/Gradle
  - "build"         # Gradle/CMake
  - "dist"          # Distribution folders
  - "out"           # IntelliJ IDEA
  - "bin"           # Binary folders

# Dependencies
exclude_patterns:
  - "node_modules"  # Node.js
  - "vendor"        # PHP Composer, Go modules
  - ".venv"         # Python virtual environments
  - "venv"          # Python virtual environments

# Temporary files
exclude_patterns:
  - "*.tmp"
  - "*.temp"
  - "*.log"
  - "*.cache"
  - ".DS_Store"     # macOS
  - "Thumbs.db"     # Windows

# IDE files
exclude_patterns:
  - ".vscode"
  - ".idea"
  - "*.swp"         # Vim
  - "*.swo"         # Vim
  - "*~"            # Backup files
```

### Honoring `.gitignore` (opt-in)

Ferret Scan can optionally honor `.gitignore` files, `.git/info/exclude`, and your global git excludes file (`~/.config/git/ignore`). This is **off by default** and must be explicitly enabled.

Enable via config:

```yaml
defaults:
  respect_gitignore: true
```

Or per profile:

```yaml
profiles:
  development:
    respect_gitignore: true
```

Or on the command line:

```bash
ferret-scan --file . --recursive --respect-gitignore
```

**Behavior:**

- Walks up from the scan target collecting every `.gitignore` on the way to the filesystem root.
- Also loads `.git/info/exclude` from the nearest repo root and the global git excludes file if present.
- Full `.gitignore` syntax is supported, including `**`, negation (`!keep.log`), and directory-only patterns.
- The `.git` directory is always skipped when this is enabled.
- `--exclude` patterns still apply on top of `.gitignore` rules.

> **⚠️ Security consideration:** `.gitignore` is written for source control, not for security scanning. It commonly hides exactly the files Ferret most wants to see — `.env`, `*.pem`, `credentials/`, local config files. Enabling `respect_gitignore` may silently suppress high-value findings. Use it when scanning is meant to mirror your commit set (e.g., pre-commit hooks on tracked files); leave it off for deep audits.

- `profiles`: Named profiles for different scanning scenarios

## New Profile Features (2025)

Profiles now support all command-line options and include specialized configurations:

### Enhanced Profile Options

A profile sets only the keys it lists. A key it leaves out, booleans included, keeps its value from
`defaults:` (for `show_suppressed` and `generate_suppressions`, from `defaults:` or the
`suppressions:` block), and command-line flags outrank both. See
[Configuration Precedence](#configuration-precedence).

- `show_match`: Display actual matched text in findings
- `quiet`: Suppress progress output for automation
- `show_suppressed`: Include suppressed findings in output
- `respect_gitignore`: Honor `.gitignore` files when scanning (opt-in; see [File Exclusion Patterns](#file-exclusion-patterns))
- `generate_suppressions`: Auto-generate suppression rules
- `suppressions.expires_in`: how long a generated rule lives — `never` (default), a number of days
  (`30`), days or weeks (`30d`, `4w`), a Go duration (`720h`), or an absolute date (`2026-12-31`).
  A profile can override it with `suppression_expires_in`, and `--suppression-expires` overrides both.
  Rules previously expired after one week unconditionally, which made a committed baseline inert
  without warning (#696).
- `fail_on_incomplete`: Exit with code `3` when any file was not fully scanned — either its validator coverage was cut short (timeout, cancellation, or a per-validator budget) or the file could not be opened at all (permissions, a dangling symlink, deletion mid-scan). Off by default; equivalent to the `--fail-on-incomplete` flag, which overrides this setting. A profile that does not set it inherits `defaults.fail_on_incomplete`. See the README [Exit Codes](../README.md#exit-codes).

### CLI-Only Options (Not Configurable in YAML)

- `--allow-project-config`: In pre-commit mode, use a config file found in the working directory instead of refusing it. Command line only by design: no config key or environment variable sets it, because the file it gates could otherwise set it. See [Config file discovery](#config-file-discovery).
- `--check-config`: Reads the configuration exactly as a scan would (`--config`, else discovery; `--profile`, else the built-in `precommit` profile in pre-commit mode), builds every validator from it, scans nothing, and prints to stdout the config in use and its source, a load failure, unknown keys, disabled detection sub-types, every configured value a validator could not use (the lines a scan prints as `Warning: config value ...`), the profile, and a `config check: OK` or `config check: N problem(s)` line. Exits 1 when anything configured did not take effect, 0 otherwise. The pre-commit refusal of a discovered config does not apply to it. Not valid with `--web`. See [Config file discovery](#config-file-discovery).
- `--explain`: Annotates each finding with a plain-language rationale, a verdict (likely real / test / uncertain), and a drafted suppression reason. Fully offline; no data leaves the host. Web mode always runs explain automatically.
- `--validator-budget`: Per-validator time budget as `NAME=DURATION` pairs. `DURATION` accepts any Go duration unit (`ms`, `s`, `m`, `h`, or combinations — e.g. `SSN=500ms,IP_ADDRESS=2m`); `all=<duration>` bounds every validator, specific names override it. A validator exceeding its budget is stopped once — it is not re-run, and neither is any other check on the file — and the scan is reported incomplete; the findings gathered before it was stopped, scored as a complete run scores them, and every other validator's, are kept. A budgeted run can therefore report findings (and `--generate-suppressions` entries) that it used to discard; a run whose budget never fires is unchanged. `METADATA` (also covered by `all=`) is checked between metadata items, so an item already running finishes first. Off by default. CI/hardening control against pathological inputs; applies to web scans since #1072; not valid with `--preprocess-only`.
- `--max-live-bytes`: Cap total file content held in memory across concurrently scanned files, e.g. `256MB` or `1GB` (units `B`, `KB`, `MB`, `GB`; bare number = bytes). Each file reserves its on-disk size against the budget before it is read/extracted and releases it after the scan, bounding peak memory so a directory of large files cannot multiply memory independently (useful on memory-constrained hosts such as Lambda). Files are only sequenced — findings are unchanged — and a file larger than the whole budget still runs alone. Off by default; not valid with `--web` or `--preprocess-only`. Library callers set the same cap via `core.ScanConfig.MaxLiveBytes`.
  **What it does not bound:** the reservation is the file's **on-disk size**, so it cannot bound an extractor that allocates more than the file contains. A malformed container declaring a chunk far larger than itself is charged only its real size — measured, a 2.2 KB file drove 8 GB of resident memory while `--max-live-bytes 64MB` was in force. Bounds of that kind belong in the extractor, where the file's own length is the limit (see the WAV and MP4 chunk walkers). Releasing the reservation also used to be nominal: a finding's strings were substrings of the extracted content, so retaining one finding retained that whole buffer and the bytes stayed resident after the budget was returned. Findings are now detached from the buffer at the scan convergence, so the release is real — except for a document that is a single long line, where the copy would be as large as the buffer it frees and the alias is kept deliberately.

### Output Format Support

Profiles support all output formats:
- `text`: Human-readable text output (default)
- `json`: Structured JSON for APIs and programmatic processing
- `csv`: Spreadsheet-friendly format for analysis
- `yaml`: Detailed YAML output for debugging
- `junit`: JUnit XML for CI/CD test result integration
- `gitlab-sast`: GitLab Security Dashboard compatible JSON
- `sarif`: SARIF for GitHub Advanced Security, Azure DevOps, and other SARIF-compatible tools

## Validator-Specific Configuration

Each validator can have its own configuration options that control its behavior. These can be set globally for all profiles or overridden for specific profiles.

### Intellectual Property Validator Configuration

The intellectual property validator can be configured with custom patterns for detecting internal URLs and intellectual property references.

#### Disabling Specific IP Sub-Types

You can selectively disable specific IP detection categories using the `disabled_types` config option or the `--disable-ip-types` CLI flag. This is useful when your codebase legitimately contains certain IP markers (e.g., copyright notices on all source files delivered by AWS Professional Services) that would generate excessive findings without disabling the entire INTELLECTUAL_PROPERTY check.

Valid values: `copyright`, `patent`, `trademark`, `trade_secret`, `internal_url`

Only these five values do anything. A value that is not one of them is **inert** — the sub-type stays
enabled — and the scan says so on stderr rather than leaving you to notice the findings you thought
you had switched off:

```console
$ ferret-scan --file notice.txt --checks INTELLECTUAL_PROPERTY --disable-ip-types copyrite
Warning: config asked to disable INTELLECTUAL_PROPERTY sub-type(s) copyrite, which name nothing
this validator detects — they had NO effect and detection is still running. Valid values:
copyright, internal_url, patent, trade_secret, trademark.
```

##### Disabling a sub-type is disclosed

Switching a sub-type off narrows what the scan can find, so the run says so — a report with no
COPYRIGHT findings must not be readable as evidence that there are none:

```console
$ ferret-scan --file notice.txt --checks INTELLECTUAL_PROPERTY
Note: config disabled 1 INTELLECTUAL_PROPERTY detection sub-type(s) for this scan: copyright.
Findings of those sub-types are not reported.
```

This is a **disclosure**, not progress output, so it is not silenced by `--quiet`, by
non-interactive output, or by pre-commit mode — the same rule the config-provenance note follows.
It goes to stderr, and it does not change the exit code.

The machine-readable form is in the report itself, for a CI job that never sees stderr:

| format | where |
|---|---|
| `json`, `yaml` | `stats.disabled_detection_types`, keyed by check name |
| `sarif` | `runs[].invocations[].toolExecutionNotifications[]`, descriptor `ferret-scan/detection-disabled-by-config` |
| `junit` | the `ferret-scan.disabled_detection_types` property of the `security-scan` suite |
| `gitlab-sast` | a `warn` entry in `scan.messages[]` |
| `text` | `disabled sub-types: CHECK:sub-type` in the `Scope:` line at the end of the report |
| `csv` | stderr only — the format has no slot for anything but findings |

None of them appears when nothing was disabled, so an ordinary scan's output is byte-identical to
before. A disabled sub-type also makes the run narrowed, so the report names the run's scope as
well: see [A narrowed run says what it ran](COVERAGE_DISCLOSURE.md#a-narrowed-run-says-what-it-ran).

Unlike the sub-type list, this reflects what the **validator** actually did rather than what the
config file said. A `disabled_types` block under a validator that does not read it — every validator
except `intellectual_property` — is correctly silent, because nothing was disabled.

##### CLI Flag

```bash
# Disable copyright detection from the command line
ferret-scan --file . --recursive --disable-ip-types copyright

# Disable multiple types
ferret-scan --file . --recursive --disable-ip-types copyright,trade_secret

# Works with pre-commit mode and CI pipelines
ferret-scan --pre-commit-mode --disable-ip-types copyright --file myfile.go
```

##### Configuration File

```yaml
validators:
  intellectual_property:
    disabled_types:
      - copyright          # Skip copyright notice detection
      # - patent           # Skip patent number detection
      # - trademark        # Skip trademark symbol detection
      # - trade_secret     # Skip trade secret/confidentiality marking detection
      # - internal_url     # Skip internal URL detection
```

This setting works globally (under `validators:`) and also within profile-specific overrides:

```yaml
profiles:
  proserve-delivery:
    checks: all
    recursive: true
    description: "Scan for ProServe code delivery (skip copyright notices)"
    validators:
      intellectual_property:
        disabled_types:
          - copyright
```

When a type is disabled, the validator will skip all pattern matching for that category. Debug logging (`--debug`) will show which types have been disabled. The `--disable-ip-types` CLI flag takes precedence over both the config file setting and the active profile's, on `--file` and `--stdin` alike, and its list replaces the configured set rather than adding to it: with a profile that disables `copyright`, `--disable-ip-types patent` reports copyright notices again and skips patents.

#### Internal URL Pattern Configuration

**IMPORTANT**: Internal URL detection requires explicit configuration. The validator no longer includes hardcoded patterns and will only detect internal URLs that match your configured patterns.

**Behavior Change**: As of 2025, the intellectual property validator has been updated to remove all hardcoded internal URL patterns. This change improves flexibility and reduces false positives by requiring users to explicitly configure patterns relevant to their specific environment. If no internal URL patterns are configured, internal URL detection will be disabled, but other intellectual property detection (patents, trademarks, copyrights, trade secrets) will continue to function normally.

##### Purpose and Impact

Internal URL pattern configuration allows you to:
- Detect references to your organization's internal resources in documents
- Identify potential data leakage of internal system URLs
- Customize detection based on your specific infrastructure naming conventions
- Avoid false positives from generic URL patterns that don't apply to your environment

When internal URLs are detected, they are flagged as intellectual property references that may indicate sensitive internal information.

**Note**: If no internal URL patterns are configured, the validator will log an informational message indicating that internal URL detection is disabled. This ensures you're aware that this detection capability is not active and can configure patterns if needed.

##### Configuration Structure

You can specify custom patterns for detecting internal company URLs:

```yaml
validators:
  intellectual_property:
    internal_urls:
      - "http[s]?:\\/\\/.*\\.internal\\..*"
      - "http[s]?:\\/\\/.*\\.corp\\..*"
      - "http[s]?:\\/\\/.*-internal\\..*"
```

These patterns are regular expressions that will be used to detect internal URLs in scanned files. Each pattern should be a valid regex that matches your organization's internal URL structure.

##### Common Internal URL Patterns

###### AWS Cloud Infrastructure
```yaml
validators:
  intellectual_property:
    internal_urls:
      # AWS S3 buckets
      - "http[s]?:\\/\\/s3\\.amazonaws\\.com"
      - "http[s]?:\\/\\/.*\\.s3\\.amazonaws\\.com"
      - "http[s]?:\\/\\/s3-.*\\.amazonaws\\.com"

      # AWS CloudFront distributions
      - "http[s]?:\\/\\/.*\\.cloudfront\\.net"

      # AWS API Gateway
      - "http[s]?:\\/\\/.*\\.execute-api\\..*\\.amazonaws\\.com"

      # AWS Load Balancers
      - "http[s]?:\\/\\/.*\\.elb\\.amazonaws\\.com"
      - "http[s]?:\\/\\/.*\\.elb\\..*\\.amazonaws\\.com"
```

###### Azure Cloud Infrastructure
```yaml
validators:
  intellectual_property:
    internal_urls:
      # Azure Storage
      - "http[s]?:\\/\\/.*\\.blob\\.core\\.windows\\.net"
      - "http[s]?:\\/\\/.*\\.file\\.core\\.windows\\.net"

      # Azure Web Apps
      - "http[s]?:\\/\\/.*\\.azurewebsites\\.net"

      # Azure API Management
      - "http[s]?:\\/\\/.*\\.azure-api\\.net"

      # Azure CDN
      - "http[s]?:\\/\\/.*\\.azureedge\\.net"
```

###### Google Cloud Platform
```yaml
validators:
  intellectual_property:
    internal_urls:
      # Google Cloud Storage
      - "http[s]?:\\/\\/storage\\.googleapis\\.com"
      - "http[s]?:\\/\\/.*\\.storage\\.googleapis\\.com"

      # Google App Engine
      - "http[s]?:\\/\\/.*\\.appspot\\.com"

      # Google Cloud Run
      - "http[s]?:\\/\\/.*\\.run\\.app"

      # Google Cloud Functions
      - "http[s]?:\\/\\/.*\\.cloudfunctions\\.net"
```

###### Corporate Network Patterns
```yaml
validators:
  intellectual_property:
    internal_urls:
      # Common corporate domains
      - "http[s]?:\\/\\/.*\\.internal\\..*"
      - "http[s]?:\\/\\/.*\\.corp\\..*"
      - "http[s]?:\\/\\/.*\\.company\\..*"
      - "http[s]?:\\/\\/.*\\.local"

      # Internal naming conventions
      - "http[s]?:\\/\\/.*-internal\\..*"
      - "http[s]?:\\/\\/.*internal-.*"
      - "http[s]?:\\/\\/internal-.*"
      - "http[s]?:\\/\\/intranet\\..*"

      # Development and staging environments
      - "http[s]?:\\/\\/.*-dev\\..*"
      - "http[s]?:\\/\\/.*-staging\\..*"
      - "http[s]?:\\/\\/.*-test\\..*"
      - "http[s]?:\\/\\/dev-.*"
      - "http[s]?:\\/\\/staging-.*"
      - "http[s]?:\\/\\/test-.*"
```

###### Private IP Address Ranges
```yaml
validators:
  intellectual_property:
    internal_urls:
      # RFC 1918 private IP ranges
      - "http[s]?:\\/\\/10\\..*"
      - "http[s]?:\\/\\/172\\.(1[6-9]|2[0-9]|3[0-1])\\..*"
      - "http[s]?:\\/\\/192\\.168\\..*"

      # Localhost and loopback
      - "http[s]?:\\/\\/localhost"
      - "http[s]?:\\/\\/127\\..*"

      # Link-local addresses
      - "http[s]?:\\/\\/169\\.254\\..*"
```

##### Pattern Validation

The validator compiles every configured pattern when it is configured, with RE2, Go's regex engine,
which has no lookaround (`(?=`, `(?!`, `(?<=`, `(?<!`) and no backreferences:

- **Invalid patterns**: each one prints a warning on stderr that names its position and the problem,
  never the pattern itself, and is skipped. The scan runs and the exit code does not change:
  `Warning: config value validators.intellectual_property.internal_urls[1]: not a valid RE2 regular expression: invalid or unsupported Perl syntax ("(?!" is a PCRE negative lookahead; RE2, Go's regex engine, has no lookaround) — skipped`
- **Valid patterns**: Compiled and used for internal URL detection
- **No valid patterns**: each warning ends `— skipped; no valid internal URL pattern remains, so
  internal URL detection is off`
- **Mixed valid/invalid**: Only valid patterns are used; each invalid one has its warning

The warning is not silenced by `--quiet` or pre-commit mode, but only a validator the run uses
reports one: under `--checks EMAIL`, or the built-in pre-commit profile, which does not run
INTELLECTUAL_PROPERTY, a bad `internal_urls` entry prints nothing. `--stdin` prints the same lines
([#903](https://github.com/awslabs/ferret-scan/issues/903)). The json and yaml reports carry them in
`stats.config_warnings`, in the order the lines print, and SARIF in
`runs[].invocations[].toolConfigurationNotifications[]` with the descriptor
`ferret-scan/config-value-unusable`; text, csv, junit and gitlab-sast carry them on stderr only. With
a usable configuration the key and the notification are absent. `--debug` shows none of the
validator's configure-time detail.

##### Configuration Examples by Organization Type

###### Technology Company
```yaml
validators:
  intellectual_property:
    internal_urls:
      - "http[s]?:\\/\\/.*\\.company\\.com"
      - "http[s]?:\\/\\/.*\\.company-internal\\.com"
      - "http[s]?:\\/\\/wiki\\.company\\.com"
      - "http[s]?:\\/\\/docs\\.company\\.com"
      - "http[s]?:\\/\\/api\\.company\\.com"
      - "http[s]?:\\/\\/.*-api\\.company\\.com"
```

###### Financial Services
```yaml
validators:
  intellectual_property:
    internal_urls:
      - "http[s]?:\\/\\/.*\\.bank\\.internal"
      - "http[s]?:\\/\\/.*\\.trading\\.internal"
      - "http[s]?:\\/\\/.*\\.risk\\.internal"
      - "http[s]?:\\/\\/compliance\\..*"
      - "http[s]?:\\/\\/audit\\..*"
```

###### Healthcare Organization
```yaml
validators:
  intellectual_property:
    internal_urls:
      - "http[s]?:\\/\\/.*\\.health\\.internal"
      - "http[s]?:\\/\\/.*\\.medical\\.internal"
      - "http[s]?:\\/\\/ehr\\..*"
      - "http[s]?:\\/\\/patient\\..*"
      - "http[s]?:\\/\\/.*-hipaa\\..*"
```

### Enhanced Metadata Validator Configuration

The metadata validator now supports preprocessor-aware validation with type-specific patterns and confidence scoring. The validator automatically applies different validation rules based on the source preprocessor type:

#### Supported Metadata Types

The enhanced metadata validator supports the following preprocessor types with specialized validation:

##### Image Metadata (EXIF, GPS, Device Info)
- **GPS Coordinates**: Latitude, longitude, altitude, GPS timestamps
- **Device Information**: Camera make/model, serial numbers, device IDs
- **Creator Information**: Artist, creator, copyright holder, software paths with usernames
- **Confidence Boosts**: GPS data (+60%), device info (+40%), creator info (+30%)

##### Document Metadata (PDF, Office Documents)
- **Author Information**: Author, creator, last modified by, manager, company
- **Content Metadata**: Comments, descriptions, keywords, subject
- **Rights Information**: Copyright, rights, copyright notice
- **Confidence Boosts**: Manager info (+40%), comments (+50%), author info (+30%)

##### Audio Metadata (MP3, FLAC, WAV, M4A)
- **Artist Information**: Artist, performer, composer, conductor, album artist
- **Contact Information**: Management, booking, social media handles
- **Location Information**: Recording venue, studio, recorded at
- **Rights Information**: Publisher, record label, copyright
- **Confidence Boosts**: Contact info (+50%), management (+40%), artist info (+30%)

##### Video Metadata (MP4, MOV, M4V)
- **Location Data**: GPS coordinates, XYZ coordinates, recording location
- **Device Information**: Camera make/model, recording device, device serial
- **Creator Information**: Recorded by, director, producer, cinematographer
- **Production Information**: Studio, production company
- **Confidence Boosts**: GPS data (+60%), location info (+50%), device info (+40%)

#### Content Routing and Dual-Path Validation

The enhanced architecture automatically routes content to appropriate validators:

```yaml
# No configuration required - automatic routing
# Metadata content → Enhanced Metadata Validator (preprocessor-aware)
# Document body content → All other validators (credit card, SSN, etc.)
```

#### Observability and Debugging

Enhanced debugging capabilities are available through the `--debug` flag. Under `--web`, only the flag turns on the server's debug log; a `debug:` key in the config file or in a profile does not (#1072):

- **Content Routing Decisions**: Shows how content is separated and routed
- **Preprocessor Type Detection**: Displays detected preprocessor types
- **Validation Rule Application**: Shows which rules are applied for each metadata type
- **Confidence Score Calculation**: Details confidence boosts and adjustments

#### Custom Intellectual Property Patterns

You can also customize the patterns used to detect different types of intellectual property:

```yaml
validators:
  intellectual_property:
    intellectual_property_patterns:
      patent: "\\b(US|EP|JP|CN|WO)[ -]?(\\d{1,3}[,.]?\\d{3}[,.]?\\d{3}|\\d{1,3}[,.]?\\d{3}[,.]?\\d{2}[A-Z]\\d?)\\b"
      trademark: "\\b(\\w+\\s*[™®]|\\w+\\s*\\(TM\\)|\\w+\\s*\\(R\\)|\\w+\\s+Trademark|\\w+\\s+Registered\\s+Trademark)\\b"
      copyright: "(©|\\(c\\)|\\(C\\)|Copyright|\\bCopyright\\b)\\s*\\d{4}[-,]?(\\d{4})?\\s+[A-Za-z0-9\\s\\.,]+"
      trade_secret: "\\b(Confidential|Trade\\s+Secret|Proprietary|Company\\s+Confidential|Internal\\s+Use\\s+Only|Restricted|Classified)\\b"
```

##### Regex Values in YAML — Escaping Rules

YAML's escape behavior depends on quoting style, and this trips up everyone who writes a regex with `\b`, `\s`, `\d`, etc. Pick one of the safe forms below; any of them produces an identical Go regex. `ferret-scan --check-config` reports every regex RE2 rejects (a PCRE lookbehind, for one) without scanning anything.

| Form | Example | Notes |
|------|---------|-------|
| Unquoted | `trade_secret: \b(Trade\s+Secret)\b` | YAML treats backslashes literally. Simplest. |
| Single-quoted | `trade_secret: '\b(Trade\s+Secret)\b'` | Single quotes preserve content as-is. |
| Double-quoted with `\\` | `trade_secret: "\\b(Trade\\s+Secret)\\b"` | Double quotes process escapes; you must double every backslash. |

**Avoid** double-quoted scalars with single backslashes (`"\b(...)\b"`). YAML processes `\b` as a backspace byte (0x08) and `\s` raises `found unknown escape character`. ferret-scan now reports the parse error and exits, but if you've ever seen "my override doesn't seem to apply" silently, this is almost always the cause.

If you want to skip a built-in IP sub-type entirely instead of debugging YAML escaping, use `disabled_types` — it's a clean escape hatch:

```yaml
validators:
  intellectual_property:
    disabled_types:
      - trade_secret    # built-in pattern is never compiled or evaluated
```

The same escaping rules apply to every regex-valued config key (secrets patterns, internal URLs, future custom patterns).

### Cloud Resources Validator Configuration

The cloud resources validator detects cloud provider resource identifiers (ARNs, Resource IDs, OCIDs, CRNs) that may expose sensitive information such as account numbers, subscription IDs, and internal resource naming conventions.

#### Supported Cloud Providers

The validator supports six cloud providers, all enabled by default:

| Provider | Identifier Format | Example |
|----------|------------------|---------|
| AWS | Amazon Resource Names (ARNs) | `arn:aws:iam::123456789012:role/MyRole` |
| Azure | Resource IDs with subscription UUIDs | `/subscriptions/{uuid}/resourceGroups/{name}/...` |
| GCP | Resource names with project IDs | `projects/my-project/zones/us-central1-a/instances/vm` |
| OCI | Oracle Cloud Identifiers (OCIDs) | `ocid1.instance.oc1.us-phoenix-1.abcdef` |
| IBM Cloud | Cloud Resource Names (CRNs) | `crn:v1:bluemix:public:cos:us-south:a/abc123:...` |
| Alibaba Cloud | Alibaba Resource Names | `acs:ecs:cn-hangzhou:123456789:instance/i-abc` |

#### Complete Configuration Example

```yaml
validators:
  cloud_resources:
    # Enable/disable specific providers (all enabled by default)
    enabled_providers:
      aws: true
      azure: true
      gcp: true
      oci: true
      ibm: true
      alibaba: true

    # Custom regex patterns for additional resource detection (Go regex syntax)
    custom_patterns:
      - "arn:aws:custom-service:[a-zA-Z0-9-]*:[0-9]{12}:[a-zA-Z0-9:/_-]+"
      - "/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/Custom\\.[^/]+/[^/]+/[^/]+"
```

#### Provider Enable/Disable Options

Use the `enabled_providers` map to selectively enable or disable detection for specific cloud platforms. When a provider is disabled, its patterns are skipped entirely during scanning.

To scan only for AWS and Azure resources:

```yaml
validators:
  cloud_resources:
    enabled_providers:
      aws: true
      azure: true
      gcp: false
      oci: false
      ibm: false
      alibaba: false
```

**Behavior notes:**
- If `enabled_providers` is not specified, all providers are enabled by default
- A provider name the validator does not know, or one in the wrong case, prints a warning and is
  ignored: `Warning: config value validators.cloud_resources.enabled_providers.AWS: unknown provider (names are lower case: "aws") — ignored`
- A value that is not `true` or `false` is ignored with a warning, and the provider stays on. YAML
  1.2 reads `yes`, `no`, `on` and `off` as text, and a quoted `"false"` is text too:
  `Warning: config value validators.cloud_resources.enabled_providers.aws: expected true or false, got the string "off" (YAML 1.2 reads it as text, not a boolean; write true or false) — ignored; aws detection stays on`
- Disabled providers contribute zero overhead to scan time

#### Custom Pattern Configuration

You can extend the built-in detection by adding custom regex patterns. This is useful for detecting organization-specific cloud services or new resource formats not yet covered by the built-in patterns.

```yaml
validators:
  cloud_resources:
    custom_patterns:
      # Detect a custom AWS service ARN format
      - "arn:aws:myservice:[a-zA-Z0-9-]*:[0-9]{12}:[a-zA-Z0-9:/_-]+"

      # Detect a custom Azure resource provider
      - "/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/MyCompany\\.[^/]+/[^/]+/[^/]+"

      # Detect internal GCP project naming convention
      - "projects/myorg-[a-zA-Z0-9-]+/(?:zones|regions)/[a-zA-Z0-9-]+/[a-zA-Z0-9]+/[a-zA-Z0-9-]+"
```

**Custom pattern rules:**
- Patterns must be valid Go regular expressions
- Invalid patterns are logged as errors and skipped (scanning continues with valid patterns)
- Custom patterns are applied in addition to built-in patterns (not as replacements)
- Custom pattern matches receive the same confidence scoring as built-in pattern matches

#### Confidence Scoring

Each detection receives a confidence score (0–100) based on multiple factors:

| Factor | Effect | Description |
|--------|--------|-------------|
| Base Match | +85 | Pattern matches a known cloud resource format |
| Valid Account ID | +10 | Contains a properly formatted account/subscription ID |
| Config Context | +5 | Content appears to be from a configuration file |
| Short Match | -10 | Match shorter than 20 chars (potential false positive) |
| Long Match | -15 | Match longer than 500 chars (potential false positive) |
| Test Context | -20 | Surrounding content contains test/example keywords |

Keywords that reduce confidence: `example`, `test`, `demo`, `sample`, `fake`, `mock`, `dummy`, `placeholder`, `template`, `tutorial`, `documentation`

Custom patterns follow the same confidence scoring rules as built-in patterns.

#### Profile-Specific Cloud Resources Configuration

You can override cloud resources configuration per profile:

```yaml
profiles:
  aws-only:
    checks: CLOUD_RESOURCES
    recursive: true
    description: "Scan for AWS resource identifiers only"
    validators:
      cloud_resources:
        enabled_providers:
          aws: true
          azure: false
          gcp: false
          oci: false
          ibm: false
          alibaba: false
```

## Profile-Specific Validator Configuration

You can override the global validator configuration for specific profiles:

```yaml
profiles:
  company-specific:
    format: text
    confidence_levels: all
    checks: INTELLECTUAL_PROPERTY
    verbose: true
    recursive: true
    description: "Company-specific intellectual property scan"
    validators:
      intellectual_property:
        internal_urls:
          - "http[s]?:\\/\\/company-wiki\\.internal"
          - "http[s]?:\\/\\/docs\\.company\\.com"
          - "http[s]?:\\/\\/.*\\.company-internal\\.com"
```

This allows you to create profiles tailored to specific companies or projects with their own internal URL patterns and intellectual property definitions.

A warning for an unusable value under a profile names the profile in its path: with
`profiles.share.validators.intellectual_property.internal_urls[0]` invalid and `--profile share`, the
line reads `Warning: config value profiles.share.validators.intellectual_property.internal_urls[0]: …`,
and so does its `stats.config_warnings` entry. A value from the top-level `validators:` block keeps the
bare `validators.…` path. When the same bad value sits in both blocks you get two lines, one naming
each, because fixing one block leaves the other's value dropped.

## Configuration Precedence

Settings resolve in this order, each layer overriding the one before it:
1. Built-in defaults
2. The config file's `defaults:`, `redaction:` and `suppressions:` blocks
3. The active profile (`--profile <name>`, or `precommit` in pre-commit mode), for the keys it sets
4. Command-line flags

A profile that leaves a key out does not reset it: the value from step 2 applies, booleans included.

### Config file discovery

Without `--config`, ferret-scan uses the first config file it finds: `config.yaml`, `ferret.yaml`,
`ferret.yml`, `.ferret-scan.yaml` or `.ferret-scan.yml` in the working directory, then the user config
directory (`FERRET_CONFIG_DIR`, `XDG_CONFIG_HOME`, the platform default). A run outside pre-commit mode
uses a working-directory config and names it on stderr. **In pre-commit mode a config found in the working
directory is refused**: nothing is scanned, the exit code is 1 and stderr names the file, because a config
inside the change under review could disable the checks that review it
([TM-13](../THREAT_MODEL.md)). Pre-commit mode is `--pre-commit-mode` or a hook environment variable
(`PRE_COMMIT`, `_PRE_COMMIT_RUNNING`, `PRE_COMMIT_HOOK`, `GIT_HOOK_TYPE`), on `--file` and `--stdin` alike.
To use the file anyway, add `--allow-project-config` to the hook's `args`, or name a config with
`--config <path>`. The flag exists only on the command line: no config key and no environment variable sets
it, since the file it gates could otherwise set it. A config in the user config directory is the
developer's own and is not refused. `ferret-scan --check-config` prints which file a run would use and where it came from, every value in it that would not take effect, and, for a working-directory config, that pre-commit mode would refuse it; run in pre-commit mode itself (`--pre-commit-mode` or a hook variable) without `--allow-project-config`, it still reads the file but counts that refusal as a problem and exits 1, as the hook would. It scans nothing. See [Pre-commit integration](PRE_COMMIT_INTEGRATION.md#a-project-config-in-a-hook).

### The built-in `precommit` profile

Pre-commit mode (`--pre-commit-mode`, or a hook environment such as `PRE_COMMIT`) selects the profile
named `precommit`. A config file that defines `profiles.precommit` gets that profile exactly as written
(in pre-commit mode a working-directory config reaches this step only with `--allow-project-config` or
`--config <path>`; see above). Otherwise ferret-scan supplies a built-in one, also available without any
config file, which yields to what the config wrote:

- `checks`: `CREDIT_CARD,SECRETS,SSN,EMAIL,PHONE,IP_ADDRESS`, plus every type `defaults.checks` names.
  A config can add types to a hook but cannot remove any of the six; `defaults.checks: all` keeps the
  six, and the run prints one note naming `profiles.precommit.checks`.
- `confidence_levels`: `high,medium`, unless the config sets `defaults.confidence_levels`.
- `format`: `text`, unless `--format` is passed.
- Everything else comes from the config, including the redaction strategy, the output directory and
  every boolean. With no config file the profile also turns `no_color` on.

`--list-profiles` marks it `precommit (built-in)`, and `--check-config` names it as the profile a pre-commit run applies. See
[Pre-commit integration](PRE_COMMIT_INTEGRATION.md#the-precommit-profile).

### Validator configuration

Validator configuration is applied in the following order:
1. Default built-in patterns
2. Global validator configuration from the `validators` section
3. Profile-specific validator configuration from the `profiles.<profile>.validators` section

This means that profile-specific configurations will override global configurations, which in turn override the default built-in patterns.

## Pre-Configured Profiles

[`examples/ferret.yaml`](../examples/ferret.yaml) defines five streamlined profiles covering the most common workflows. Copy it as your config and use them with `--profile <name>`. Without a config file only `precommit` exists, as the [built-in profile](#the-built-in-precommit-profile).

### Interactive Use

#### `cli` - Default Terminal Output

- **Purpose**: Standard interactive scanning for developers
- **Features**: Text output, high+medium confidence, all checks, recursive, respects `.gitignore`
- **Use Case**: Day-to-day scanning from a terminal
- **Output**: Human-readable text

### Web Interface

#### `web` - Web UI Mode

- **Purpose**: Powers the `ferret-scan --web` interface
- **Features**: JSON output, all confidence levels, all checks, verbose, `show_match: true` (the web UI handles client-side redaction), respects `.gitignore`
- **Use Case**: Browser-based scanning and triage
- **Output**: JSON with full finding detail
- **Note**: Web mode always runs `--explain` automatically
- **Debug log**: the server's debug log is enabled by the `--debug` flag only; a `debug:` key in the config file or in a profile does not enable it

### CI/CD and Automation

#### `ci` - CI/CD Pipeline Integration

- **Purpose**: Machine-readable output for pipelines
- **Features**: gitlab-sast format (change to `junit` or `sarif` as needed), high+medium confidence, all checks, quiet, no color, respects `.gitignore`
- **Use Case**: GitLab Security Dashboard, Jenkins, GitHub Advanced Security, Azure DevOps
- **Output**: gitlab-sast JSON (or junit/sarif depending on format override)

#### `precommit` - Git Pre-Commit Hook

- **Purpose**: Fast, focused scan of staged files before commit
- **Features**: Text output, high+medium confidence, focused checks (CREDIT_CARD, SECRETS, SSN, PASSPORT, EMAIL, PERSON_NAME), non-recursive (only staged files), quiet, no color, respects `.gitignore`
- **Use Case**: Git pre-commit hooks to prevent accidental PII commits
- **Output**: Text (exit code non-zero on findings)
- **Note**: This is the example file's own `profiles.precommit`, so it replaces the [built-in profile](#the-built-in-precommit-profile), whose checks are CREDIT_CARD, SECRETS, SSN, EMAIL, PHONE and IP_ADDRESS plus the types `defaults.checks` names

### Data Protection

#### `redaction` - Scan and Redact

- **Purpose**: Detect and redact sensitive data, writing sanitized copies to an output directory
- **Features**: Text output, high+medium confidence, all checks, verbose, format-preserving redaction strategy enabled, respects `.gitignore`
- **Use Case**: Preparing documents for external sharing, data sanitization pipelines
- **Output**: Text summary of findings + redacted file copies in `./redacted/`

## Example Configuration

Here is a concise example configuration file showing the main sections and profiles. See [`examples/ferret.yaml`](../examples/ferret.yaml) for the full annotated version.

```yaml
# Default settings (applied when no --profile is specified)
defaults:
  format: text                    # Output format: text, json, csv, yaml, junit, gitlab-sast, sarif
  confidence_levels: high,medium  # high, medium, low, or "all"
  checks: all                     # CLOUD_RESOURCES, CREDIT_CARD, EMAIL, INTELLECTUAL_PROPERTY, IP_ADDRESS,
                                  # METADATA, PASSPORT, PERSON_NAME, PHONE, SECRETS, SOCIAL_MEDIA, SSN, VIN, or "all"
  verbose: false
  debug: false
  no_color: false
  recursive: true
  enable_preprocessors: true      # Text extraction from PDF/Office documents
  show_match: false               # Display matched text (redacted by default)
  quiet: false
  show_suppressed: false
  generate_suppressions: false
  fail_on_incomplete: false       # Exit code 3 if any file was cut short (timeout/budget) or could not be opened
  respect_gitignore: true         # Honor .gitignore, .git/info/exclude, global git excludes

  exclude_patterns:
    - .git
    - .svn
    - node_modules
    - vendor
    - dist
    - "*.log"
    - "*.tmp"
    - __pycache__
    - .DS_Store

# Preprocessor configurations
preprocessors:
  text_extraction:
    enabled: true
    types:
      - pdf
      - office

# Validator-specific configurations
validators:
  intellectual_property:
    internal_urls:
      - "http[s]?:\\/\\/s3\\.amazonaws\\.com"
      - "http[s]?:\\/\\/.*\\.s3\\.amazonaws\\.com"
      - "http[s]?:\\/\\/.*\\.s3-.*\\.amazonaws\\.com"
      - "http[s]?:\\/\\/.*\\.internal\\..*"
      - "http[s]?:\\/\\/.*\\.corp\\..*"
      - "http[s]?:\\/\\/.*-internal\\..*"
      - "http[s]?:\\/\\/.*internal-.*"

    intellectual_property_patterns:
      patent: "\\b(US|EP|JP|CN|WO)[ -]?(\\d{1,3}[,.]?\\d{3}[,.]?\\d{3}|\\d{1,3}[,.]?\\d{3}[,.]?\\d{2}[A-Z]\\d?)\\b"
      trademark: "\\b(\\w+\\s*[™®]|\\w+\\s*\\(TM\\)|\\w+\\s*\\(R\\)|\\w+\\s+Trademark|\\w+\\s+Registered\\s+Trademark)\\b"
      copyright: "(©|\\(c\\)|\\(C\\)|Copyright|\\bCopyright\\b)\\s*\\d{4}[-,]?(\\d{4})?\\s+[A-Za-z0-9\\s\\.,]+"
      trade_secret: "\\b(Trade\\s+Secret|Company\\s+Confidential|Internal\\s+Use\\s+Only|CONFIDENTIAL\\s*[-–—:]\\s*(DO\\s+NOT|NOT\\s+FOR)|RESTRICTED\\s*[-–—:]\\s*(DO\\s+NOT|NOT\\s+FOR)|PROPRIETARY\\s+AND\\s+CONFIDENTIAL)\\b"

# Suppression configuration
suppressions:
  file: .ferret-scan-suppressions.yaml
  generate_on_scan: false
  show_suppressed: false

# Redaction (activated with --enable-redaction or via a profile)
redaction:
  enabled: false
  output_dir: ./redacted
  strategy: format_preserving
  audit_log_file: "" # alias: index_file

# Profiles — use with: ferret-scan --profile <name> --file <target>
profiles:
  cli:
    format: text
    confidence_levels: high,medium
    checks: all
    recursive: true
    respect_gitignore: true
    description: "Default CLI scan — human-readable text output"

  web:
    format: json
    confidence_levels: all
    checks: all
    verbose: true
    show_match: true
    no_color: true
    respect_gitignore: true
    description: "Web UI mode — JSON output; UI handles client-side redaction"

  ci:
    format: gitlab-sast
    confidence_levels: high,medium
    checks: all
    no_color: true
    recursive: true
    quiet: true
    show_match: false
    respect_gitignore: true
    description: "CI/CD pipeline — change format to junit or sarif as needed"

  precommit:
    format: text
    confidence_levels: high,medium
    checks: CREDIT_CARD,SECRETS,SSN,PASSPORT,EMAIL,PERSON_NAME
    no_color: true
    recursive: false
    quiet: true
    respect_gitignore: true
    description: "Pre-commit hook — fast scan of staged files"

  redaction:
    format: text
    confidence_levels: high,medium
    checks: all
    verbose: true
    recursive: true
    respect_gitignore: true
    redaction:
      enabled: true
      output_dir: ./redacted
      strategy: format_preserving
    description: "Scan and redact sensitive data with format-preserving replacement"
```

## Redaction Configuration

Redaction is enabled with `--enable-redaction` and configured under the `redaction` key.

```yaml
redaction:
  enabled: false                    # Overridden by --enable-redaction flag
  output_dir: "./redacted"          # Where redacted copies are written
  strategy: "format_preserving"     # simple | format_preserving | synthetic
  audit_log_file: ""                # Optional path for JSON compliance log
                                    # (alias: index_file; --redaction-audit-log wins)
```

The value must be spelled exactly as one of the three names: no other case, no
surrounding whitespace, no comma list. Any other value is rejected -- by the schema
when the file is given with `--config`, and by the CLI before scanning when the file
is auto-discovered -- with exit 1 and a message naming the value and its source. The
same applies to a profile's `redaction.strategy`, and `--redaction-strategy` on the
command line follows the same rule. Each strategy's behaviour is fixed and takes no options:

- `simple` writes a per-type placeholder such as `[SSN-REDACTED]`. The marker
  names the type on purpose, so it is not configurable — a single replacement
  string for every type would discard that information.
- `format_preserving` masks the value while keeping its length and separators,
  e.g. `***-**-4100`.
- `synthetic` substitutes a realistic fake value, always generated with
  `crypto/rand`. A value keeps one fake for the whole run, in every file and
  format, and two different values of a kind never share one (a generic
  copyright or confidentiality notice excepted, since it identifies nobody); a
  second run draws new fakes. `--stdin`, a `pkg/scan` call and each `pkg/redact`
  request are runs of their own.

### Strategy Behaviour

| Strategy | What it produces | Best for |
|----------|-----------------|----------|
| `simple` | `[CREDIT-CARD-REDACTED]` | External sharing, maximum security |
| `format_preserving` | `************2832`, `j***@acme.com` | Downstream format validation |
| `synthetic` | `4111356762812018`, `Regan Dubois` | Test data generation, realistic output |

### Supported File Types

| Type | Redaction method |
|------|-----------------|
| `.txt` `.csv` `.json` `.yaml` `.md` `.log` | Direct string replacement |
| `.docx` `.xlsx` `.pptx` | XML element replacement inside ZIP |
| `.jpg` `.jpeg` `.png` | EXIF metadata removal only, by decode + re-encode; over 64M pixels is refused |
| `.tiff` `.gif` `.bmp` `.webp` `.heic` `.heif` `.avif` | ⚠️ Not yet implemented |
| `.pdf` | ⚠️ Not yet implemented |

See the [Redaction Guide](user-guides/README-Redaction.md) for full details including per-validator behaviour and synthetic token formats.

# Ferret Scan Team Setup Guide

This guide walks you through setting up Ferret Scan for your entire team, covering local development, pre-commit hooks, and CI/CD integration.

## Quick Team Setup (5 minutes)

### 1. **Repository Setup**

```bash
# Clone or navigate to your repository
cd your-repository

# Set up team configuration
./scripts/setup-team-config.sh
# Choose: 1=Startup, 2=Enterprise, 3=Financial, 4=Custom

# Set up pre-commit hooks
./scripts/setup-pre-commit.sh
# Choose: 1=Strict, 2=Balanced, 3=Advisory, 4=Secrets, 5=Custom

# Set up GitHub Actions. The workflow runs scripts/self-scan.sh with the profile in
# .ferret-scan/selfscan.yaml, so copy those two as well and edit the profile's excludes
# and suppressions.file for your repository (docs/testing/SELF_SCAN.md explains both).
mkdir -p .github/workflows scripts .ferret-scan
cp .github/workflows/ferret-scan.yml .github/workflows/
cp scripts/self-scan.sh scripts/
cp .ferret-scan/selfscan.yaml .ferret-scan/

# Commit team configuration
git add .ferret-scan.yaml .pre-commit-config.yaml .github/workflows/ferret-scan.yml scripts/self-scan.sh .ferret-scan/selfscan.yaml
git commit -m "Add Ferret Scan team security configuration"
git push
```

### 2. **Team Member Setup**

Each team member runs:
```bash
# Install pre-commit (if not already installed)
pip install pre-commit
# or: brew install pre-commit

# Install the hooks
pre-commit install

# Test the setup
echo "Test credit card: 4111-1111-1111-1111" > test.txt
git add test.txt
git commit -m "Test commit"  # Should be blocked
rm test.txt
```

## Detailed Configuration

### Configuration Files Overview

| File | Purpose | Location | Commit? |
|------|---------|----------|---------|
| `.ferret-scan.yaml` | Team security policies | Repository root | ✅ Yes |
| `.ferret-scan-suppressions.yaml` | Team suppressions (read only when named with `--suppression-file` or `suppressions.file`) | Repository root | ❌ No (in .gitignore) |
| `.pre-commit-config.yaml` | Pre-commit hook config | Repository root | ✅ Yes |
| `.github/workflows/ferret-scan.yml` | CI/CD integration | `.github/workflows/` | ✅ Yes |

### Team Configuration Types

#### Startup/Development Team
```yaml
# .ferret-scan.yaml - Balanced security with productivity
defaults:
  confidence_levels: high,medium
  checks: CREDIT_CARD,SECRETS,SSN,EMAIL,PHONE
  verbose: false

profiles:
  precommit:
    confidence_levels: high
    checks: CREDIT_CARD,SECRETS,SSN
    quiet: true
```

#### Enterprise/Security-Focused
```yaml
# .ferret-scan.yaml - High security standards
defaults:
  confidence_levels: high,medium,low
  checks: all
  verbose: true

profiles:
  precommit:
    confidence_levels: high,medium
    checks: all
    verbose: true
```

#### Financial Services
```yaml
# .ferret-scan.yaml - Compliance-focused
defaults:
  checks: CREDIT_CARD,SSN,EMAIL,PHONE,SECRETS,PASSPORT
  verbose: true

profiles:
  pci-compliance:
    checks: CREDIT_CARD,SECRETS
    show_match: false  # Don't log actual card numbers
```

## Pre-commit Hook Strategies

Which findings are looked for, and at which confidence, are **command-line flags**. The
only environment variable that changes what the hook does to your commit is
`FERRET_PRECOMMIT_EXIT_ON`, and it takes exactly `high`, `medium`, `low` or `none`:
a misspelled or differently cased value fails the hook with a message naming the
variable instead of quietly leaving the gate at `high`.

### Strategy 1: Strict Security (Recommended for Production)
```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: ferret-scan
        entry: ./bin/ferret-scan --pre-commit-mode --confidence high,medium --checks all
        language: system
        files: '\.(py|js|ts|go|java|json|yaml|yml|env)$'
        env:
          FERRET_PRECOMMIT_EXIT_ON: "high"  # Block only on high confidence
```

### Strategy 2: Balanced Approach (Good for Most Teams)

Same as Strategy 1, applied to a wider set of files. `high` is the default value of
`FERRET_PRECOMMIT_EXIT_ON`, so the `env:` block can be omitted entirely:

```yaml
      - id: ferret-scan
        entry: ./bin/ferret-scan --pre-commit-mode --confidence high,medium --checks all
        language: system
```

### Strategy 3: Advisory Mode (Learning/Adoption Phase)
```yaml
      - id: ferret-scan
        entry: ./bin/ferret-scan --pre-commit-mode --confidence high --checks all
        language: system
        env:
          FERRET_PRECOMMIT_EXIT_ON: "none"  # Report, never block
```

`none` is the only value that genuinely stops the hook failing. Accepted values are
`high`, `medium`, `low` and `none`; anything else is ignored and the default `high`
stands.

> **The report still ends with "High confidence issues found - commit blocked for
> security." even under `none`.** That line is unconditional; the exit code is what
> pre-commit acts on, and with `FERRET_PRECOMMIT_EXIT_ON=none` it is 0, so the commit
> proceeds. Measured on a file with one HIGH finding: `none` exits 0, `high` exits 1.

## GitHub Actions Integration

### Workflow Configuration

The GitHub Actions workflow runs `scripts/self-scan.sh` ([docs/testing/SELF_SCAN.md](testing/SELF_SCAN.md)):
- On a pull request it scans the files the PR changes, whatever their extension; on a push to `main`
  and on a manual run with `scan_scope: full-repository` it scans the whole tree
- The script reads the committed profile `.ferret-scan/selfscan.yaml` (excludes, each with a reason;
  the suppression ledger it applies) and runs two gates: shippable files with every check, and
  `*_test.go` with `SECRETS` only, both at HIGH. Counts come from each report's `stats`, which
  `--limit` does not cap, and `stats.suppressed` is printed beside them so a suppression is visible
- Excluded paths still get a report-only MEDIUM+ pass, so drift there stays visible in the log
- The PR comment and the job summary show HIGH, suppressed and not-examined counts and the mode, and
  say that a new HIGH is one of three decisions (a real value is removed, a detector false positive
  gets an issue and a `detector FP: #NNN` rule meanwhile, a fixture takes a reserved value or a
  `fixture:` rule)
- The script's reports are uploaded as the `ferret-scan-results` build artifact; the matched text is in
  none of them (findings are not published to the GitHub Security tab)
- The last step gates on the script's `summary.env` and fails closed

A copy of the workflow in another repository needs `scripts/self-scan.sh`, a `.ferret-scan/selfscan.yaml`
with that repository's excludes and the path of its ledger, and the ledger file itself (the script exits 2
without it; an empty ledger is the header, `version: "1.0"` and `rules:`). It also needs its own way to
put a `ferret-scan` binary at `bin/ferret-scan` (the **Build ferret-scan** step here runs `make build`).

### Gate mode (`GATE_MODE`)

The last step, **Gate on scan result and high confidence findings**, runs whenever a scan was due and
fails closed in both modes: when the scan did not run or wrote no readable `summary.env`, when a count
is missing or not a number, when the script exited 2 (a scan failed or a file could not be fully
examined), when the recorded mode is not the one requested, or when `GATE_MODE` is anything but `block`
or `report`. Only HIGH findings depend on the mode:

| `GATE_MODE` | unsuppressed HIGH findings > 0 |
|---|---|
| `block` (the default, and what this repository runs) | fail the check |
| `report` | are counted and shown in the log, PR comment and job summary; the check passes |

The workflow sets it at the top:

```yaml
env:
  GATE_MODE: block
```

To adopt the workflow without failing on findings your repository already carries, set `report`,
build your ledger with `scripts/self-scan.sh --regenerate <candidate>` and review it (every rule gets a
reason; see the ledger section of `docs/testing/SELF_SCAN.md`), then switch to `block`.

ferret-scan's own repository blocks since [#927](https://github.com/awslabs/ferret-scan/issues/927):
its source, tests and documentation carry deliberate HIGH findings (fixtures, help examples, release
notes quoting values), and the committed ledger `.ferret-scan-suppressions.yaml` names each one with
its reason. Before that it ran `report`, because the earlier 245-rule baseline had expired
([#696](https://github.com/awslabs/ferret-scan/issues/696)) and a blocking gate would have failed most
runs.

> **Copies of this workflow made before [#767](https://github.com/awslabs/ferret-scan/issues/767)
> never blocked anything.** They compared each finding's `confidence` with the string `"HIGH"`, but
> `confidence` is the numeric score (the band is `confidence_level`), so every run counted 0, skipped
> the gate and commented "No sensitive data detected". An existing copy stays that way until you
> re-copy the workflow, and a re-copied `block` workflow can turn your CI red on HIGH findings your
> repository already carries: run it in `report` mode first if you are not sure.

### Repository Permissions Setup

1. **Go to Settings → Actions → General**
2. **Set Workflow permissions:**
   - ✅ "Read and write permissions"
   - ✅ "Allow GitHub Actions to create and approve pull requests"

### Branch Protection Rules

Add Ferret Scan as a required check:

1. **Go to Settings → Branches**
2. **Add rule for main/master branch:**
   - ✅ "Require status checks to pass"
   - ✅ Select "Sensitive Data Detection" (the job of the "Ferret Scan Security Check" workflow)

In `block` mode a HIGH finding then blocks the merge; in `report` mode only a failed or incomplete
scan does.

## Suppression Management

### Team Suppressions Strategy

```bash
# Generate initial suppressions for existing code
ferret-scan --file . --recursive --generate-suppressions --suppression-file .ferret-scan-suppressions.yaml

# Review and enable appropriate suppressions
vim .ferret-scan-suppressions.yaml

# Keep suppressions local (don't commit)
echo ".ferret-scan-suppressions.yaml" >> .gitignore
```

### Suppression File Structure
```yaml
# .ferret-scan-suppressions.yaml
version: "1.0"
rules:
  - id: SUP-00000001
    hash: "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456" # pragma: allowlist secret
    reason: "Test credit card number in documentation"
    enabled: true
    created_at: "2024-01-15T10:30:00Z"
    metadata:
      finding_type: CREDIT_CARD
      filename: README.md
      line_number: "42"

  - id: SUP-00000002
    hash: "b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef12345678" # pragma: allowlist secret
    reason: "Example email in code comments"
    enabled: true
```

A rule matches by `hash`, which `--generate-suppressions` writes, or by one exact value (`value_type`
with `value_text`, written by hand: see [value-wide rules](suppression-system.md#value-wide-rules)).
There is no `pattern:` key, and a top-level `suppressions:` key loads no rules (see
[the suppression guide](user-guides/README-Suppressions.md)).

## Team Adoption Strategy

### Phase 1: Introduction (Week 1)
- Set up configuration files
- Deploy in advisory mode (`FERRET_PRECOMMIT_EXIT_ON: "none"`)
- Let team see what sensitive data looks like
- Generate suppressions for existing false positives

### Phase 2: Gradual Enforcement (Week 2-3)
- Switch to balanced mode (`FERRET_PRECOMMIT_EXIT_ON: "high"`)
- Block only high-confidence findings
- Train team on bypass procedures (`git commit --no-verify`)
- Refine suppressions based on feedback

### Phase 3: Full Enforcement (Week 4+)
- Consider stricter settings if appropriate
- Regular suppression review meetings
- Monitor GitHub Actions results
- Continuous improvement based on findings

## Troubleshooting

### Common Issues

**1. "Too many false positives"**
```bash
# Generate suppressions for existing code
ferret-scan --file . --recursive --generate-suppressions --suppression-file .ferret-scan-suppressions.yaml

# Or reduce sensitivity: in .pre-commit-config.yaml, narrow the entry's
# --confidence flag (there is no FERRET_CONFIDENCE variable)
#   entry: ./bin/ferret-scan --pre-commit-mode --confidence high
```

**2. "Scans are too slow"**
```bash
# Reduce file scope
files: '\.(py|js|go)$'  # Only critical files

# Or exclude large directories
exclude: '(node_modules/|vendor/|\.git/)'
```

**3. "GitHub Actions failing"**
- Check repository permissions (Settings → Actions → General)
- Verify workflow file is in `.github/workflows/`
- Check if `.ferret-scan.yaml` has syntax errors

**4. "Pre-commit hooks not running"**
```bash
# Reinstall hooks
pre-commit uninstall
pre-commit install

# Test manually
pre-commit run ferret-scan --all-files
```

### Debug Mode

Enable debug output for troubleshooting:

```yaml
# In .pre-commit-config.yaml
env:
  FERRET_DEBUG: "1"
```

## Team Training

### Developer Education Topics

1. **What is sensitive data?**
   - Credit card numbers, SSNs, API keys
   - Email addresses in certain contexts
   - Internal URLs and system information

2. **When to bypass the hook:**
   ```bash
   # Only when absolutely necessary
   git commit --no-verify
   ```

3. **How to handle findings:**
   - Remove actual sensitive data
   - Add suppressions for false positives
   - Use placeholder data in examples

4. **Suppression best practices:**
   - Be specific with patterns
   - Include clear reasons
   - Regular review and cleanup

### Team Meeting Agenda Template

**Ferret Scan Review Meeting (Monthly)**
1. Review recent findings and trends
2. Discuss new suppressions needed
3. Update team configuration if needed
4. Share lessons learned
5. Plan improvements

## Metrics and Monitoring

### Key Metrics to Track

- Number of findings per week/month
- False positive rate
- Time to resolution for findings
- Team adoption rate (% of commits scanned)

### GitHub Actions Insights

Monitor in GitHub:
- Actions → Ferret Scan Security Check
- View trends in findings over time
- Check for recurring issues

### Continuous Improvement

- Monthly review of suppressions
- Quarterly review of configuration
- Annual security policy updates
- Regular tool updates

## Advanced Configuration

### Custom Validator Configuration

```yaml
# .ferret-scan.yaml
validators:
  intellectual_property:
    # Disable specific IP sub-types (e.g., copyright notices on all source files)
    # Valid values: copyright, patent, trademark, trade_secret, internal_url
    # disabled_types:
    #   - copyright

    internal_urls:
      - "http[s]?:\\/\\/.*\\.yourcompany\\.com"
      - "http[s]?:\\/\\/intranet\\.yourcompany\\.com"

  social_media:
    platform_patterns:
      linkedin:
        - "https?://linkedin\\.com/in/[a-zA-Z0-9_-]+"
```

### Environment-Specific Profiles

```yaml
# .ferret-scan.yaml
profiles:
  development:
    confidence_levels: high
    checks: CREDIT_CARD,SECRETS

  staging:
    confidence_levels: high,medium
    checks: CREDIT_CARD,SECRETS,SSN,EMAIL

  production:
    confidence_levels: all
    checks: all
    verbose: true
```

## Support and Resources

- **Documentation:** `docs/PRE_COMMIT_INTEGRATION.md`
- **Examples:** `.pre-commit-config-examples.yaml`
- **Team Setup:** `./scripts/setup-team-config.sh`
- **Pre-commit Setup:** `./scripts/setup-pre-commit.sh`
- **GitHub Workflows:** `.github/workflows/ferret-scan*.yml`

For additional help, see the main README.md or create an issue in the repository.

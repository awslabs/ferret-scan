<!-- Header: the logo already carries the "Ferret Scan" wordmark, so it stands in for the title.
     A table is the one layout GitHub renders side by side; it strips style attributes but keeps
     width= on <img>, align= and valign= on cells. Badges that can change are all LIVE shields
     endpoints (go.mod, PyPI, the latest release, the licence file, the stars count, the Go Tests
     workflow); nothing in the row is hand-typed, so it cannot go stale again. -->
<table>
  <tr>
    <td width="112" valign="middle">
      <a href="https://github.com/awslabs/ferret-scan"><img src="docs/images/ferret-scan-logo-original.png" alt="Ferret Scan" width="96" /></a>
    </td>
    <td valign="middle">
      <h1 id="ferret-scan" style="margin:0">ferret-scan</h1>
      <p><strong>Find and redact sensitive data before it leaks.</strong></p>
      <p>
        <a href="LICENSE.txt"><img src="https://img.shields.io/github/license/awslabs/ferret-scan?label=License" alt="License" /></a>
        <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/awslabs/ferret-scan?logo=go&logoColor=white&label=Go" alt="Go version from go.mod" /></a>
        <a href="https://github.com/awslabs/ferret-scan/releases/latest"><img src="https://img.shields.io/github/v/release/awslabs/ferret-scan?logo=github&label=Release" alt="Latest release" /></a>
        <a href="https://pypi.org/project/ferret-scan/"><img src="https://img.shields.io/pypi/v/ferret-scan?logo=pypi&logoColor=white&label=PyPI" alt="PyPI version" /></a>
        <a href="https://github.com/awslabs/ferret-scan#install"><img src="https://img.shields.io/github/v/release/awslabs/ferret-scan?logo=homebrew&logoColor=white&label=Homebrew&color=FBB040" alt="Homebrew formula version (tracks the latest release)" /></a>
        <a href="https://gallery.ecr.aws/awslabs/ferret-scan"><img src="https://img.shields.io/github/v/release/awslabs/ferret-scan?logo=amazonaws&logoColor=white&label=ECR%20Public&color=FF9900" alt="ECR Public image version (tracks the latest release)" /></a>
        <a href="https://github.com/awslabs/ferret-scan/actions/workflows/go-test.yml"><img src="https://img.shields.io/github/actions/workflow/status/awslabs/ferret-scan/go-test.yml?branch=main&label=Go%20Tests" alt="Go Tests on main" /></a>
        <a href="https://github.com/awslabs/ferret-scan/stargazers"><img src="https://img.shields.io/github/stars/awslabs/ferret-scan?style=social" alt="GitHub stars" /></a>
      </p>
    </td>
  </tr>
</table>

A single-binary Go CLI (plus embedded web UI and Go library — `pkg/scan` for detection, `pkg/redact` for redaction) that detects PII, secrets, and IP markers in your files and streams — then redacts them in place, format-preserving, with context-aware confidence scoring. No runtime dependencies. No data leaves your host.

![ferret-scan demo](docs/images/demo.svg)

---

A customer SSN pasted into a log line. An AWS access key committed in a diff. A support transcript archived to S3. A photo with EXIF location data attached to a ticket. Sensitive data leaks through the seams between systems — and once it lands in a log store or an object bucket, it is expensive to get back out. **ferret-scan is the control you put in front of those seams:** it finds the sensitive values, scores how likely each one is real, and redacts them so the rest of the data keeps flowing.

---

## Try it in 30 seconds

```bash
# 1. Install
pip install ferret-scan

# 2. Scan a file (values are HIDDEN by default — findings are safe to share)
ferret-scan --file secrets.env

# 3. Redact a stream in one pipe (redacted text -> stdout, findings -> stderr)
echo "card 5500-0000-0000-0004 from jordan@example.com" \
  | ferret-scan --stdin --enable-redaction
```

That last command turns sensitive values into masked-but-shaped output:

| Before | After (`--enable-redaction`) |
|---|---|
| `card 5500-0000-0000-0004 from jordan@example.com` | `card ****-****-****-0004 from j*****@example.com` |

Sensitive values are masked while the shape of the data survives — so downstream tooling, tests, and log pipelines keep working. (Examples here use reserved documentation values.)

---

## Why ferret-scan

- **Confidence you can act on.** Scoring is context-aware, not just regex. A credit card in a financial document scores higher than the same digits in a test fixture, because the engine re-weights on document type and surrounding domain. The document type (CSV, TSV, JSON, configuration, code, ...) is read from the whole document, not from its first screen: every line up to 32 KiB and 2,000 lines, and evenly spaced windows of a longer one. Findings land in three bands: **HIGH (90–100)**, **MEDIUM (60–89)**, **LOW (0–59)**.
- **Redaction that composes.** The stdin gateway streams redacted bytes to stdout and findings to stderr, so it drops into any Unix pipe or CI step. Three strategies: `simple`, `format_preserving` (default), and `synthetic` (realistic fakes for building test datasets).
- **Explainable, offline.** `--explain` attaches a plain-language rationale, a verdict (`likely_real` / `likely_test` / `uncertain`), and a drafted suppression reason to every finding. Fully deterministic — no network, no LLM.
- **Ships everywhere.** One static binary, no runtime deps, a `scratch`-based Docker image (~5–10 MB), a `pip` package, a Homebrew tap, a pre-commit hook, and a stable Go library (`pkg/scan` + `pkg/redact`).
- **Safe by design.** Matched values are hidden unless you pass `--show-match`. In-memory redaction produces payload-free audit records. The web UI binds to `127.0.0.1` with CSRF and CSP protections.

---

## Install

Pick whichever fits your workflow — all are first-class.

| Method | Command |
|---|---|
| **Homebrew** (macOS/Linux) | `brew tap awslabs/ferret-scan https://github.com/awslabs/ferret-scan && brew install awslabs/ferret-scan/ferret-scan` |
| **pip** (CLI, pre-commit, [Python API](python-package/README.md#python-api)) | `pip install ferret-scan` |
| **Docker** | `docker pull public.ecr.aws/awslabs/ferret-scan:latest` |
| **From source** (Go toolchain per [`.go-version`](.go-version)) | `git clone https://github.com/awslabs/ferret-scan.git && cd ferret-scan && go build ./cmd` |

Docker one-liner (mount the current directory and scan it):

```bash
docker run --rm -v "$PWD:/data" public.ecr.aws/awslabs/ferret-scan:latest --file /data --recursive
```

A release publishes the tags `X.Y.Z`, `X.Y` and `latest`; a push to `main` publishes `main` (a development build). The release workflow pushes to `public.ecr.aws/g4m5x5s3/ferret-scan`, the registry's alias form of the same repository: both paths returned the same digest for `latest`, `2.6.0` and `2.6` when read on 2026-11-19. The `ghcr.io/awslabs/ferret-scan` copy the workflow also pushes is private, so use the ECR Public path ([`docs/DOCKER_MULTIARCH.md`](docs/DOCKER_MULTIARCH.md)).

---

## What it detects

Twenty validators, each purpose-built. Enable a subset with `--checks CREDIT_CARD,SECRETS,SSN` or run them all (the default).

| Validator | What it catches | Notes |
|---|---|---|
| `CREDIT_CARD` | Card numbers from 8 brands: Visa, Mastercard, American Express, Discover, JCB, Diners Club, UnionPay, Maestro; magnetic-stripe track data and labelled security codes | Luhn-validated; emits `VISA`, `MASTERCARD`, `AMERICAN_EXPRESS`, `DISCOVER`, `JCB`, `DINERS_CLUB`, `UNIONPAY`, `MAESTRO`, plus `CARD_TRACK_DATA` (a whole Track 1/Track 2 or EMV tag 57 value) and `CARD_SECURITY_CODE` (a CVV2/CVC2/CID beside its label); a known test number (the card numbers payment processors publish for their sandboxes, a short test-pattern list, repeating shapes) is still reported, so still redacted, but capped at LOW 15 |
| `SECRETS` | API keys, tokens, credentials | Provider tokens with a published prefix, found bare, in prose or under any key (AWS long-term `AKIA` and temporary `ASIA` access keys, GitHub including `github_pat_`, Google Cloud, Stripe, GitLab's thirteen prefixes, Docker Hub, Slack, Hugging Face, Anthropic), PEM/PGP private keys and certificates, JWTs, JWK private members, `Authorization: Bearer` / `Basic` header values, crypt(3)/PHC password hashes, AWS secret keys, credentials in URLs (`scheme://user:pass@host`), keyword-labelled values, and entropy analysis; emits `AWS_ACCESS_KEY`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, `GOOGLE_CLOUD_API_KEY`, `STRIPE_API_KEY`, `SLACK_TOKEN`, `DOCKER_TOKEN`, `JWT_TOKEN`, `SSH_PRIVATE_KEY`, `PGP_PRIVATE_KEY`, `CERTIFICATE` and `API_KEY_OR_SECRET` for everything else. Temporary `ASIA` keys are HIGH beside their secret key or session token and LOW 55 alone; a joined key name (`apikey`, `accesstoken`) counts like `api_key`; an exact-length `sha1-` to `sha512-` integrity digest (lockfile `integrity`, `<script integrity>`, CSP) is skipped; regexes, paths, expressions, redaction markers and placeholder text are not credentials; values the vendors print in their own documentation (AWS's example secret key, Stripe's documented test keys, Google Authenticator's example TOTP secret) are held at LOW 15 |
| `SSN` | US Social Security Numbers and IRS ITINs | Domain-aware (HR / Tax / Healthcare context); emits `SSN` and `ITIN` (9XX area, 4th–5th digits 50–65, 70–88, 90–92 or 94–99) |
| `BANK_ACCOUNT` | Routing numbers, IBANs, SWIFT/BIC | ABA checksum; IBAN registry length + BBAN structure + mod-97 (all 89 SWIFT IBAN Registry countries, compact or grouped in fours); SWIFT format; emits `ABA_ROUTING`, `IBAN`, `SWIFT_BIC`, `US_BANK_ACCOUNT` |
| `OTP` | 2FA secrets and recovery codes | `otpauth://` URIs, TOTP/HOTP secrets (base32), recovery code blocks; emits `OTPAUTH_URI`, `OTP_SECRET`, `RECOVERY_CODES` |
| `DATE_OF_BIRTH` | Dates of birth in PII context | Very conservative — requires DOB keywords; dates without context score <30. Numeric, month-name, ISO date-time (`1985-07-14T00:00:00Z`) and `DD-MON-YYYY` shapes behind a label |
| `PHYSICAL_ADDRESS` | US street addresses, PO boxes, military and rural-route addresses | Requires street-type suffix (St/Ave/Blvd/…); emits `US_STREET_ADDRESS`, `PO_BOX`, `US_MILITARY_ADDRESS` (PSC/CMR/UNIT with APO/FPO/DPO) and `US_RURAL_ROUTE` |
| `DRIVERS_LICENSE` | Driver's license numbers | Eight US state shapes (CA, TX/PA, FL/MI, NY/GA, IL, OH, NJ, WI), Great Britain DVLA, and Ontario and Quebec as printed; `format` names the shape, not the issuing state; keyword-dependent to avoid FPs |
| `MEDICAL_ID` | Healthcare identifiers | NPI (Luhn-validated), DEA (checksum; all 18 registrant letters, either case), MRN, insurance IDs, Medicare MBI (either case), UK NHS and Scottish CHI numbers (mod-11, beside a label naming them) |
| `EMAIL` | Email addresses | The type names the provider class: `BUSINESS` for a corporate domain, `EDUCATIONAL` (`.edu`), `GOVERNMENT` (`.gov`, `.mil`), `DISPOSABLE` for throwaway-mail domains, a named consumer or workspace provider (`GMAIL`, `OUTLOOK`, `YAHOO`, `ICLOUD`, `PROTONMAIL`, `FASTMAIL`, `TUTANOTA`, `AOL`, `YANDEX`, `MAIL_RU`, `ZOHO`, `GOOGLE_WORKSPACE`, `MICROSOFT_365`, `APPLE_CORPORATE`, `ATLASSIAN`, `GITHUB`, `GITLAB`, `SALESFORCE`, `SLACK`), or plain `EMAIL` |
| `PHONE` | Phone numbers | US/Canada (incl. toll-free), UK and European national forms; `+CC` and `00`-prefixed international forms, gated on E.164 country codes; trunk `(0)` forms; `tel:` links and vCard `TEL` values; extensions |
| `IP_ADDRESS` | IPv4 / IPv6 addresses | Skips RFC1918 / reserved / test ranges; context-keyword gated |
| `NATIONAL_ID` | Americas national ID numbers | Brazil CPF, Chile RUT, Argentina CUIL, Canada SIN, Mexico CURP and RFC; reported only behind the number's own label on the same line and only when its check digit passes; emits `BR_CPF`, `CL_RUT`, `AR_CUIL`, `CA_SIN`, `MX_CURP`, `MX_RFC` |
| `PASSPORT` | Passport numbers | US / UK / CA / EU (letters in either case; a value with a lowercase letter needs an adjacent passport label); the German, current-Canadian and French shapes, only behind a passport label; MRZ (German `D<<` included) |
| `VIN` | Vehicle Identification Numbers | ISO 3779; the position-9 check digit is required in North America (`1`–`5`, `7`) and China (`H`, `L`), and elsewhere a VIN without one needs a known manufacturer prefix (WMI) or a VIN label |
| `PERSON_NAME` | Personal names | Embedded name databases, titles, nobiliary particles, cultural variations |
| `CLOUD_RESOURCES` | Cloud resource identifiers | AWS ARNs, Azure resource IDs, GCP resource names, OCI OCIDs, IBM CRNs, Alibaba ARNs; emits `AWS_ARN`, `AZURE_RESOURCE_ID`, `GCP_RESOURCE_NAME`, `OCI_OCID`, `IBM_CRN`, `ALIBABA_ARN`, and `CLOUD_RESOURCE_ID` for a configured custom pattern whose match is none of those shapes |
| `INTELLECTUAL_PROPERTY` | IP / confidentiality markers | Patents, trademarks, copyrights, trade secrets |
| `SOCIAL_MEDIA` | Social media handles / profiles | Requires configuration to activate |
| `METADATA` | EXIF / document / audio / video metadata | Office and PDF properties (`AUTHOR_INFO`, `LAST_MODIFIED_BY`, `COMPANY_INFO`, `MANAGER_INFO`, `DOCUMENT_COMMENTS`, `DOCUMENT_KEYWORDS`, `CUSTOM_PROPERTY`, …), image EXIF (`GPS`, `DEVICE_INFO`, `SOFTWARE_USER_PATH`), audio tags and video atoms (`AUDIO_ARTIST_IDENTITY`, `VIDEO_CREATOR_INFO`, …). File-path only (needs filesystem); available via CLI and `pkg/scan.ScanFile`, not via `ScanText`/`pkg/redact` (in-memory) |

---

## Example output

By default, matched values are **hidden** — the report is safe to paste into a ticket or share with a teammate.

```
LEVEL    VALIDATOR    TYPE                 CONF%    LINE       MATCH      FILE
[HIGH  ] secrets      AWS_ACCESS_KEY        100.00% line     4:21 [HIDDEN]   demo.txt
[HIGH  ] email        BUSINESS              100.00% line     1:10 [HIDDEN]   demo.txt
[HIGH  ] ssn          SSN                   100.00% line     3:15 [HIDDEN]   demo.txt
[LOW   ] phone        PHONE                  15.00% line     3:34 [HIDDEN]   demo.txt
```

`LINE` is the line number and, after the colon, the column the value starts at.

Pass `--show-match` to reveal the underlying values, and `--explain` to see *why* each was flagged.

### Output formats

Choose a format with `--format`:

`text` (default) · `json` · `csv` · `yaml` · `junit` · `gitlab-sast` · `sarif`

The `sarif`, `gitlab-sast`, and `junit` formats slot directly into GitHub code scanning, GitLab SAST reports, and CI test dashboards.

Every format except `gitlab-sast` also says where on its line a finding starts: `start_column` and
`end_column` in `json` and `yaml`, `Start Column` and `End Column` in `csv`, `line N:C` in `text`,
`Line N, column C` in `junit`, and the region's `startColumn` and `endColumn` in `sarif`. A column
counts bytes of the line's UTF-8 text from 1, and the end column is the one after the value's last
byte, so a 20-byte address at column 5 ends at column 25. A finding whose text is assembled rather
than read off the line, such as `SOCIAL_MEDIA_CLUSTER`, has no column: `json` and `yaml` leave both
keys out and `csv` leaves both cells empty. The `--pre-commit-mode` layouts of `csv` and `text` print
no column. When the same text appears twice on a line, the column can point at the earlier
occurrence although the validator reported the later one
([#1206](https://github.com/awslabs/ferret-scan/issues/1206)).

> **Since v2.6.1 ([#1000](https://github.com/awslabs/ferret-scan/pull/1000), issue [#983](https://github.com/awslabs/ferret-scan/issues/983)):**
> every `sarif` result, suppressed ones included, carries
> `partialFingerprints["ferretFindingIdentity/v1"]`, a SHA-256 of the finding's suppression identity
> (type, line text, file basename, context and value) with the line number left out, so an edit that
> only moves a finding to another line keeps its fingerprint. It digests the value rather than
> containing it, but like a suppression file it is unsalted: treat a report that carries it as being as
> sensitive as its findings. A later formula gets a new `/vN` key beside this one.

---

## Ways to run it

**Scan files, directories, and globs**

```bash
ferret-scan --file ./src --recursive
ferret-scan --file "logs/*.txt" --checks SECRETS,CREDIT_CARD
ferret-scan --file report.pdf --explain --format json --output findings.json
```

**Redact a stream** (composes in pipes; redacted bytes to stdout, findings to stderr)

```bash
cat customer-export.csv | ferret-scan --stdin --enable-redaction --redaction-strategy synthetic > safe-export.csv
```

**Pre-commit hook** — block secrets before they land

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/awslabs/ferret-scan
    rev: v2.8.0
    hooks:
      - id: ferret-scan
```

**CI/CD** — emit a SARIF or GitLab SAST report

```bash
ferret-scan --file . --recursive --format sarif --output ferret.sarif --quiet
```

**Container** — scan a mounted directory with no local install

```bash
docker run --rm -v "$PWD:/data" public.ecr.aws/awslabs/ferret-scan:latest --file /data --recursive
```

**Web UI** — folder drag-and-drop and bulk suppression management

```bash
ferret-scan --web --port 8080
```

**Go library** — embed redaction in-process (see below).

---

## Web UI

Launch a local, CloudScape-styled interface for interactive scanning, folder drag-and-drop, and bulk suppression management:

```bash
ferret-scan --web
```

It binds to `127.0.0.1` by default (auto-detecting `0.0.0.0` only inside containers, where the port publish is the boundary: publish it as `-p 127.0.0.1:8080:8080`), enforces CSRF/Origin checks, and sends CSP headers. The UI has no authentication, so to use it from another machine, forward the port over SSH (`ssh -L 8080:127.0.0.1:8080 <host>`) rather than widening the bind; `--bind 0.0.0.0` exposes it to every host that can reach this one, and prints a warning at startup.

![ferret-scan web UI — main interface](docs/images/webui-main-interface.png)

![ferret-scan web UI — scan results](docs/images/webui-scan-results.png)

---

## Embed it: the Go library

Two public packages let you embed ferret-scan in your Go application — no subprocess, no CLI, no payload leakage:

| Package | Purpose | Input |
|---|---|---|
| **`pkg/scan`** | **Detection** — find sensitive data | Text strings or file paths |
| **`pkg/redact`** | **Redaction** — mask/replace findings | Text strings (Engine-based, one-call detect+redact) |

Detection and redaction are **separate concerns** — use one or both:

### Detect only (`pkg/scan`)

```go
import "github.com/awslabs/ferret-scan/v2/pkg/scan"

// In-memory text detection (no disk, no temp files)
result, err := scan.ScanText(ctx, "card 5500-0000-0000-0004", scan.TextOptions{
    Checks:  []string{"CREDIT_CARD", "SSN"},
    Explain: true,  // attach "why flagged" rationale
})
if err != nil {
    return err // includes ctx's own error when it fired mid-scan; result then holds the partial findings
}
if result.Incomplete {
    log.Printf("not fully examined: %+v", result.NotExamined) // e.g. a validator size cap fired
}
for _, f := range result.Findings {
    fmt.Printf("%s (line %d, %s, %s)\n", f.Type, f.LineNumber, f.Band(), f.Rationale)
}

// File-based detection: any text file (recognised by content, not extension) plus 35 binary
// formats — Office and OpenDocument, RTF, PDF, images, audio and video
result, err = scan.ScanFile(ctx, "report.docx", scan.FileOptions{})
if err != nil {
    return err
}

// Check if a file type is supported before scanning
ok, reason := scan.CanProcessFile("archive.zip")  // false, "Unsupported file type"

// Redact text in-place using pre-computed findings (no re-detection)
redacted, err := scan.RedactText(text, result.Findings, scan.StrategyFormatPreserving)
if err != nil {
    return err
}

// Redact a file (writes a redacted copy of the same type: .docx→.docx, .jpg→.jpg)
// PDF, TIFF, GIF, BMP and WEBP are reported but cannot be rewritten — see docs/redaction-support.md
fileResult, err := scan.RedactFileContext(ctx, "report.docx", scan.RedactFileOptions{
    OutputDir: "/tmp/redacted",
    Strategy:  scan.StrategyFormatPreserving,
})
if errors.Is(err, scan.ErrIncomplete) {
    // Not fully examined (cut short, unparseable, no text): fileResult.Coverage says why,
    // and nothing at fileResult.RedactedFilePath is safe to share.
    return err
} else if err != nil {
    return err
}
```

`pkg/scan` exposes: `ScanText`, `ScanFile`, `RedactText`, `RedactFile`, `RedactFileContext`, `CanProcessFile`, `CheckNames`, `ConfidenceOf`, `ParseStrategy`. All delegate to the internal engine with zero duplication. Check the error before using any result: a redaction that could not examine its whole input returns an error wrapping `ErrIncomplete` (`redact.ErrIncomplete` below), never a quiet success.

> The `METADATA` validator requires filesystem access — available via `ScanFile` but not `ScanText`.

### Detect + redact in one call (`pkg/redact`)

`pkg/redact` is the higher-level API when you want **both detection and redaction in one step** with a reusable, pre-warmed engine. An `Engine` is built once and reused; it is safe for concurrent use.

```go
import "github.com/awslabs/ferret-scan/v2/pkg/redact"

engine, err := redact.NewEngine(redact.EngineOptions{
    Checks:   []string{"CREDIT_CARD", "EMAIL"},
    Strategy: redact.FormatPreserving,
})
if err != nil {
    log.Fatal(err)
}
defer engine.Close()

result, err := engine.Redact(ctx, redact.Request{
    Text:  "card 5500-0000-0000-0004 from jordan@example.com",
    Label: "req-abc-123",
})
if err != nil {
    // errors.Is(err, redact.ErrIncomplete): the scan was cut short (ctx's deadline, a size cap)
    // and result.Redacted may still hold values in clear. Log result.AuditRecord(); never release it.
    return err
}
log.Println(result.Redacted)              // ****-****-****-0004 from j*****@example.com
log.Printf("%+v", result.AuditRecord())   // payload-free audit summary
```

`Result.AuditRecord()` returns a payload-free record — per-type finding counts, byte counts, duration — and **never** the matched bytes. `LogWriter` defaults to `io.Discard`, so the no-leak property is enforced by construction. Matched substrings are only reachable via explicit opt-in (`Result.FindingsWithMatchText()`). Printing a `Result` or `Request` (`%v`, `%+v`, `%#v`, `fmt.Errorf`, `slog`) shows counts and byte lengths only. Input is capped at 100 MB.

### Build a PII redaction gateway

Because both packages run entirely in memory — no subprocess, no filesystem, and payload-free audit records — you can build a single-tenant redaction service without ferret-scan ever writing sensitive bytes to disk or logs. A representative shape:

- Embed the `Engine` in an **AWS Lambda** (`provided.al2023`, `arm64`), constructed once in `init()` and reused across invocations.
- Front it with an **API Gateway HTTP API** using IAM (SigV4) auth.
- Callers `POST` JSON `{ "text": "...", "strategy": "format_preserving" }` and receive `{ "redacted": "...", "request_id": "...", "duration_ms": <n> }`.
- **CloudWatch** records audit **counts only** — never payload bytes — because `AuditRecord` carries no matched substrings.
- Gateway throttling bounds abuse and DoS.

This is an architecture the public API enables; ferret-scan itself ships the CLI, web UI, and library — not the gateway. Note that Lambda synchronous invokes cap request bodies at ~6 MB.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan ran. **Findings do not change the exit code** — they are reported in the output. |
| `1` | The run failed: bad arguments (including an input path that does not exist), an unreadable config, a config found in the working directory under pre-commit mode without `--allow-project-config` ([TM-13](THREAT_MODEL.md)), an output file that cannot be written, a redaction audit log that cannot be written or validated, or a report that could not be formatted; with `--check-config`, a configured value that would not take effect. No findings report was produced; redacted copies written before the failure are left in place (the audit log is exported after them). |
| `2` | A flag the binary does not know (the flag parser's own exit, before any scan), or `--preprocess-only` with no files to preprocess. (An ordinary scan of an empty directory, a glob with no matches, or a tree where every file was excluded exits `0` with `total_files: 0` — an honest empty report, not a failure.) |
| `3` | `--fail-on-incomplete` only: the run completed but did not fully do what was asked — a file was not fully scanned, or findings were reported and not redacted. See [Coverage disclosure](docs/COVERAGE_DISCLOSURE.md). |
| `4` | The pip package's launcher only (the `ferret-scan` command pip installs, or `python -m ferret_scan`): it failed before the scan started — no binary for the installed version, a failed download or checksum check, or a binary it could not start. See [the Python package's exit codes](python-package/README.md#exit-codes). |

Pre-commit mode (`--pre-commit-mode`) maps findings onto the exit code instead, so a
commit can be blocked; `3` still overrides a `0` there.

The distinction that matters for CI: **`0` means the tool worked, not that the file was
clean.** Parse the output for findings, and treat `1` as "this report is not
trustworthy" — a formatting failure now exits `1` rather than writing the error where the
document should be.

---

## Security posture

- **Values hidden by default.** Findings never include matched text unless you pass `--show-match` (CLI) or opt into `Result.FindingsWithMatchText()` (library).
- **Payload-free audit records.** The library's `AuditRecord` reports counts, sizes, and timing — never the sensitive bytes.
- **Memory scrubbing.** Sensitive buffers use a `SecureString` with multi-pass zeroing (a MEDIUM security posture, bounded by what the Go runtime allows).
- **Suppression system.** Rule-based false-positive management, with bulk operations in the web UI, so you tune signal without editing source.
- **Hardened web server.** `127.0.0.1` binding by default, CSRF/Origin checks, and CSP headers.

For the full model — trust boundaries, threats, and mitigations — see **[THREAT_MODEL.md](THREAT_MODEL.md)**.

---

## Documentation

| Topic | Link |
|---|---|
| Full documentation index | [docs/README.md](docs/README.md) |
| Configuration & profiles | [docs/configuration.md](docs/configuration.md) |
| Threat model | [THREAT_MODEL.md](THREAT_MODEL.md) |
| Writing your own validator | [docs/development/creating_validators.md](docs/development/creating_validators.md) |

---

## License

Apache-2.0. Copyright Amazon.com, Inc. or its affiliates. An [awslabs](https://github.com/awslabs) open-source project — contributions welcome. See [LICENSE.txt](LICENSE.txt).

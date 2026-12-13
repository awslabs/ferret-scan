# Stdin / Streaming Gateway Guide

[← Back to Documentation Index](../README.md)

ferret-scan can read content from standard input via `--stdin` (or the POSIX-style alias `--file -`). This is the entry point for two important use cases:

1. **Shell pipelines**: `git diff | ferret-scan --stdin --pre-commit-mode`
2. **Streaming redaction gateways**: pipe sensitive content in, get cleansed content out — useful for AWS Lambda, gRPC handlers, and any in-process caller.

## Quick start

```bash
# Scan piped content
echo "card 5500-0000-0000-0004 email alice@example.com" | ferret-scan --stdin

# Scan a git diff before committing
git diff | ferret-scan --stdin --pre-commit-mode

# Stream redacted content (the gateway pattern)
cat sensitive.log | ferret-scan --stdin --enable-redaction > clean.log
```

## How it works

When `--stdin` is set, ferret-scan:

1. Reads up to 100 MB from `os.Stdin` into memory.
2. Strips a leading UTF-8 BOM if present.
3. Rejects content with embedded NUL bytes (the heuristic for binary content).
4. Decodes the bytes exactly as `--file` decodes a file holding them. Content that is not valid UTF-8
   is either mostly single-byte text (Windows-125x, ISO-8859-x), read byte for byte with each byte as
   the character of the same number, or UTF-8 with some damaged bytes, each read as one U+FFFD. It is
   UTF-8 when it holds at least as many well-formed multi-byte characters as bytes that belong to
   none, and a character cut at the very end does not count against it.
5. Calls `core.ScanContent(content, …)`, which **bypasses the file router entirely** and runs the validator pipeline directly against the in-memory buffer.

With `--enable-redaction`, the redacted stream is written back in the input's own encoding: every
byte outside a masked value is the byte that came in, a single-byte letter or a damaged byte
included. The one exception is the BOM of step 2, which the stream does not repeat.

The Go library is different: `pkg/redact` (`Engine.Redact`) and `pkg/scan.RedactText` return a Go string that is
valid UTF-8 for every input. It is the text as the scan read it, with its values masked: a single-byte text as its
letters, anything else with each byte that is not valid UTF-8 as one U+FFFD.

Stdin content is always treated as **plain text**. Binary documents (PDF, Office, images) must be written to a file and scanned with `--file <path>`.

## Output policy

| Mode | Stdout | Stderr | `--output <file>` |
|---|---|---|---|
| Scan only | Findings (formatted) | Progress / suppression notices | Findings (file) |
| Scan + redaction (stdout piped/redirected) | **Redacted content** | Findings + progress | **Redacted content**, findings → file |
| Scan + redaction (stdout is a terminal) | **Redacted content** | One-line hint pointing at the pipe shape | **Redacted content**, findings → file |

The split is deliberately Unix-conventional: when redaction is on, stdout is purely the cleansed text so it composes naturally with shell pipes and lambda runtimes that capture stdout. Use `--output <path>` if you also want a structured findings report alongside the redacted stream.

### Interactive vs piped output

When `--enable-redaction` is on with no `--output`, ferret-scan checks whether stdout is a terminal:

- **Stdout is piped/redirected** (`> clean.txt`, `| jq`, etc.): the full findings document streams to stderr and redacted content streams to stdout. This is the canonical pipe shape.
- **Stdout is a terminal** (interactive testing, no redirects): full findings would visually interleave with the redacted line on the user's screen, producing noise. Instead, ferret-scan suppresses the findings document and prints a one-line hint on stderr like `(2 findings detected and redacted; redirect to capture them: '... 2> findings.txt > clean.txt')`.

Same convention as `git diff` (strips colors when piped) and `jq` (compacts when piped, pretty-prints when interactive).

### Canonical pipe shape

When findings stream to stderr alongside redacted content on stdout, human-readable progress lines (`Scan complete: ...`, `Suppressed N findings...`) are **suppressed** so the findings document stays parseable end-to-end. This matters because YAML and JSON parsers reject leading prose lines.

```bash
# JSON
echo "$INPUT" | ferret-scan --stdin --enable-redaction --format json \
  2> findings.json > clean.txt

# YAML
echo "$INPUT" | ferret-scan --stdin --enable-redaction --format yaml \
  2> findings.yaml > clean.txt

# SARIF
echo "$INPUT" | ferret-scan --stdin --enable-redaction --format sarif \
  2> findings.sarif > clean.txt
```

In all three cases `findings.X` parses cleanly without manual cleanup.

When `--output <path>` is set, the findings document goes to the file and stderr is free to carry the usual human-readable progress prose.

## Findings labelling

Every match produced from a stdin scan carries:

- `Match.SourceKind = SourceKindVirtual`
- `Match.Filename = "<stdin>"` (configurable via `--stdin-name`)

Formatters that normalize file paths (SARIF, gitlab-sast) **skip** that normalization for virtual sources, so the synthetic label flows through cleanly.

```bash
# Custom label (useful for stable suppression keys across runs)
git diff | ferret-scan --stdin --stdin-name "<git-diff>" --suppression-file ./.ferret-stdin.yaml
```

The label is the file-name part of a suppression rule's identity, beside the finding's type, line
number, line content and value, so give each stream a label of its own and keep it stable. Line
endings, indentation and trailing whitespace are not part of the identity of a rule written with
formula v5; a binary that predates v5 does not read such a rule. See
[How It Works](README-Suppressions.md#how-it-works).

## Streaming redaction gateway

The combination `--stdin --enable-redaction` is the gateway pattern. All three plaintext redaction strategies are supported, spelled exactly as below; any other value exits 1 with nothing written to stdout, so a gateway never passes input through under a strategy it did not ask for:

| Strategy | Example output |
|---|---|
| `simple` | `card [CREDIT-CARD-REDACTED] email [EMAIL-REDACTED]` |
| `format_preserving` | `card ****-****-****-0004 email a****@example.com` |
| `synthetic` | `card 5555-7344-3408-4176 email 5c0sq@example.com` |

```bash
# Compose with grep/sed/awk — redacted bytes flow naturally through the pipe
git diff \
  | ferret-scan --stdin --enable-redaction --redaction-strategy synthetic \
  | grep -v password

# Capture findings as JSON while still streaming redacted content
cat input.txt \
  | ferret-scan --stdin --enable-redaction \
                --redaction-strategy format_preserving \
                --format json --output findings.json \
  > clean.txt
```

### Suppression interaction

Suppressed matches **pass through unredacted** — a suppression rule is an explicit "this is fine" override. To enforce redaction on suppressed content, run without `--suppression-file` (or use `--show-suppressed=false`).

## In-process usage (lambda / gRPC)

For Go callers, the recommended path is the public `pkg/redact` package — a stable, safe-by-default API designed for embedding ferret-scan as an in-process library:

```go
import (
    "context"
    "log"

    "github.com/awslabs/ferret-scan/v2/pkg/redact"
)

func handler() {
    // Construct ONCE per process. The Engine reuses validators, the
    // enhanced manager, and the dual-path bridge across every Redact
    // call — per-request setup cost is zero.
    engine, err := redact.NewEngine(redact.EngineOptions{
        Strategy: redact.FormatPreserving,
    })
    if err != nil {
        log.Fatal(err)
    }
    defer engine.Close()

    res, err := engine.Redact(context.Background(), redact.Request{
        Text:  "card 5500-0000-0000-0004 from alice@example.com",
        Label: "req-abc-123",
    })
    if err != nil {
        log.Fatal(err)
    }

    log.Println(res.Redacted)
    // Audit-safe summary — no payload bytes, no offsets, no substrings.
    // Suitable for CloudWatch / S3 Object Lock without leaking input.
    log.Printf("audit: %+v", res.AuditRecord())
}
```

Key properties:

- **Zero per-call construction**: `NewEngine` builds the validator graph once. The CLI's stdin path rebuilds it on every invocation; for a hot gateway that's roughly an order of magnitude slower than the actual scan.
- **Safe-by-default suppressions**: no constructor loads a suppression file from disk. Suppression rules are passed per-request via `Request.AllowSuppressions` so a misconfigured server can't accidentally let suppressed content through.
- **Payload-free findings**: `Result.Findings()` returns type / line / confidence — no matched substrings. Callers who need the bytes opt in via `Result.FindingsWithMatchText()`.
- **WORM-safe audit shape**: `Result.AuditRecord()` returns counts by type, byte counts, duration, and timestamp. No offsets, no input bytes. Log it directly to CloudWatch / S3 Object Lock.
- **Configurable LogWriter**: `EngineOptions.LogWriter` defaults to `io.Discard` so nothing leaks to stderr by default. Pass `os.Stderr` for dev visibility or wire your structured logger.
- **Validatable check names**: `NewEngine` tolerates unrecognized `EngineOptions.Checks` names — it drops them and only errors when *nothing* is left. A typo in a mixed list (e.g. `{"CREDIT_CARD", "emial"}`) therefore fails *open*: the misspelled validator is silently disabled while the engine still builds. Use `redact.ValidCheckNames()` to validate caller-supplied check names up front and reject anything unknown, so a misconfiguration fails closed at startup instead of leaking that data type at runtime.
- **Honest check list**: every name `redact.ValidCheckNames()` returns can actually produce a finding on this in-memory path — that is enforced by a test that drives a positive fixture through `Redact` for each one and asserts the output changed. Two validators are therefore *excluded*: `METADATA` (needs filesystem access) and `SOCIAL_MEDIA` (ships no built-in patterns; platform patterns come only from a config file, which this API does not accept). Naming only those returns a `"no validators enabled"` error rather than an engine that silently detects nothing. Use `pkg/scan` — which loads project config — if you need social-media detection.
- **Thread-safe**: an `Engine` is safe for concurrent use. Internal bridge state (e.g. metrics counters) is mutex-guarded; for high-concurrency workloads, pooling engines (one per worker) avoids lock contention. (The former cross-validator-signals and confidence-calibrator serialization points were removed in v2 Phase 2.)

For other languages (Python, Node, etc.), shell out to the binary; see [Subprocess usage](#subprocess-usage-non-go-callers). Python callers can use the `ferret_scan` package instead ([Python](#python)).

## Lower-level in-process usage

If you need direct access to the scanner pipeline (e.g. to plug ferret-scan into a custom processing graph rather than calling Redact end-to-end), the underlying `core.ScanContent` + `plaintext.RedactString` API remains available:

```go
import (
    "github.com/awslabs/ferret-scan/v2/internal/core"
    "github.com/awslabs/ferret-scan/v2/internal/redactors"
    "github.com/awslabs/ferret-scan/v2/internal/redactors/plaintext"
)

func RedactStringLowLevel(input string) (string, error) {
    // Step 1: scan
    result, err := core.ScanContent(input, core.ContentScanConfig{
        VirtualPath: "<lambda-input>",
        Checks:      []string{"all"},
        // LogWriter routes the internal observer's output. Defaults to
        // os.Stderr when nil; pass io.Discard or a structured logger
        // writer to keep CloudWatch free of progress prose.
    })
    if err != nil {
        return "", err
    }

    // Step 2: redact (pure in-memory; no output manager needed)
    redactor := plaintext.NewPlainTextRedactor(nil, nil)
    redactor.SetPositionCorrelationEnabled(false) // 1:1 mapping for plaintext
    redacted, _, err := redactor.RedactString(input, result.Matches, redactors.RedactionFormatPreserving)
    return redacted, err
}
```

This path has no filesystem dependencies. It works in any environment that can import the `ferret-scan` Go module — Lambda, Fargate, gRPC, sidecar containers, etc. Note that `internal/` packages don't carry the same API stability guarantees as `pkg/redact`; prefer the public package for production code.

## Subprocess usage (non-Go callers)

When calling the binary from Python, Node, Java, etc., the canonical invocation for a gateway is:

```bash
echo "$INPUT" | FERRET_PRECOMMIT=0 ferret-scan --stdin --enable-redaction \
    --redaction-strategy format_preserving \
    --quiet --no-color --confidence all --fail-on-incomplete \
    --config /path/to/pinned.yaml --suppression-file /path/to/pinned-suppressions.yaml \
    --format json --output /tmp/findings.json
# stdout: redacted content
# /tmp/findings.json: structured findings (no payload by default), with a "stats" block
```

Recommended flags for production gateway use:

- `--quiet` — suppress human-readable progress prose so stderr stays parseable.
- `--no-color` — strip ANSI codes so log sinks render cleanly. This governs ferret's own
  styling only; ANSI arriving from the scanned tree (a filename containing escape bytes)
  is escaped to a visible `\xNN` form either way, so a log sink cannot be driven by a
  crafted filename regardless of this flag.
- `--enable-redaction` — make redacted content the primary stdout output.
- `--format json` (or `yaml`/`sarif`) + `--output <file>` — capture structured findings without interleaving them with the redacted stream.
- `--fail-on-incomplete` — exit `3` when the input was not fully examined (over the 5 MiB cloud-resource cap, a budget or timeout). Discard stdout on `3`: a value the scan did not reach can be in it in clear.
- `--config` and `--suppression-file` — pin both. A gateway should not inherit whatever a working directory or user directory holds; a suppression file that does not exist loads no rules.
- `FERRET_PRECOMMIT=0` in the child's environment — see below.
- Avoid `--debug` — verbose validator-internal logging that adds latency and noise.

**Do not use `--pre-commit-mode` to learn whether anything matched.** The flag changes what is
detected: without `--profile` it applies the 6-check `precommit` profile at `high,medium`, and a
MEDIUM finding such as an AWS ARN is then left in the stream in clear (measured on this build:
`--stdin --enable-redaction --quiet --no-color` masks `arn:aws:iam::000000000001:user/example-user`;
adding `--pre-commit-mode` prints it unmasked, exit `0`, nothing on stderr). The same profile is
switched on by `PRE_COMMIT=1` (which pre-commit sets for every hook) and by `GIT_HOOK_TYPE=pre-commit`
in the environment, so a gateway that may run under either sets
`FERRET_PRECOMMIT=0`. Read "was anything matched" from the findings document instead
(`stats.total_findings`, or `results`).

Exit codes of the plain invocation: `0` the scan ran (findings do not change it), `1` the run
failed, `2` an undefined flag, `3` with `--fail-on-incomplete` the input was not fully examined.
Only `--pre-commit-mode` maps findings onto the exit code.

Cost: each call starts a process and builds the validator graph, a fixed cost of about 125 to
130 million instructions. That is roughly ten times a warm `pkg/redact` engine on a 68-byte payload
and about 1.4 times on 4 KB; beyond 64 KB the two are equal. For a hot path with small payloads,
use `pkg/redact` from Go.

### Python

The `ferret-scan` package on PyPI wraps the invocation above and returns parsed results; see its
[README](../../python-package/README.md).

```python
from ferret_scan import scan_text, redact_text, IncompleteScanError

findings = scan_text(text).findings              # (Finding(type, confidence, confidence_level, line, ...), ...)
clean = redact_text(text).redacted
```

It sets `FERRET_PRECOMMIT=0`, `--fail-on-incomplete`, an empty configuration and no suppression
file, and raises `IncompleteScanError` (carrying the partial result) on exit `3`.

## Flags shared with `--file`

`--stdin` and `--file` run one front half: the configuration, pre-commit detection, the profile, the resolved settings, the redaction strategy, the expiry for generated rules and debug mode are all settled the same way, before stdin is read. Before [#887](https://github.com/awslabs/ferret-scan/issues/887) stdin kept its own copy of that code, and these flags did nothing on it, with no message:

- **`--profile <name>`**: an unknown name exits `1` with `Profile '<name>' not found in config file`, before stdin is read and with nothing on stdout. It used to scan with the defaults at exit `0`.
- **`--disable-ip-types`**: disables the named sub-types after config and profile, so it outranks both and its list replaces theirs, as on `--file`.
- **`--suppression-expires`** and `suppressions.expires_in`: rules written by `--generate-suppressions` carry `expires_at`, and a value that does not parse exits `1` before anything is written.
- **`--list-profiles`**: lists the profiles and exits without reading stdin.
- **`--check-config`**: reports the config a run would use and every configured value that would not take effect, and exits without reading stdin ([#1086](https://github.com/awslabs/ferret-scan/issues/1086)).
- **`--debug`** (and `FERRET_DEBUG` in the environment): exports `FERRET_DEBUG`, so the validators print their own `[DEBUG]`/`[INFO]` lines.

The disclosures `--file` prints on stderr are printed here too: `Note: config disabled N … sub-type(s)`, the warning for a `disabled_types` name that matches nothing, and `WARNING: N finding(s) are reported because their suppression rule has EXPIRED`. Like the project-config note they are **withheld when stderr carries the findings document** (`--enable-redaction` with no `--output`). In that shape the document itself discloses narrowed detection: `stats.disabled_detection_types` names the switched-off sub-types, and a narrowed run carries the `scan` block described below. Pass `--output <file>` to get the disclosures on stderr as well.

## What a report says about the run

The findings report on this path carries what `--file`'s carries ([#904](https://github.com/awslabs/ferret-scan/issues/904)); before, the JSON document was `{"results": [...]}` whatever happened.

- **`stats`**, in every format but text: the file path's block for one virtual file (`total_files: 1`), with the severity counts, `suppressed`, `files_not_examined` for a cut-short scan and `disabled_detection_types`. Text output is unchanged; it has never printed the `Scan Summary` block `--file` prints.
- **`scan`**, only when the run was **narrowed**: a check did not run, a confidence band is hidden, or a detection sub-type was disabled. It names the checks that ran and did not, the confidence levels shown, the profile and what selected it, the kind of config, and the build. `METADATA` is listed under `checks_not_applicable`, because piped content has no file for the metadata extractors to read. A run that ran in full has no `scan` block. junit, sarif, gitlab-sast and text carry the same facts in their own slots; csv has none.

```bash
printf 'Contact: jane.example@example.com\n' | ferret-scan --stdin --checks SSN --format json
```

```json
{
  "stats": { "total_files": 1, "files_processed": 1, "files_skipped": 0, "total_findings": 0, "...": "..." },
  "scan": {
    "tool": { "name": "ferret-scan", "version": "2.6.0", "commit": "5fecf59c1dec" },
    "checks_run": ["SSN"],
    "checks_not_run": ["BANK_ACCOUNT", "CLOUD_RESOURCES", "...", "VIN"],
    "checks_not_applicable": ["METADATA"],
    "confidence_levels": ["high", "medium", "low"],
    "config": { "source": "built-in" },
    "suppressions": { "rules_enabled": 0 }
  },
  "results": []
}
```

`--stdin --pre-commit-mode --output <file>` writes the document even on clean input, as `--file` does; it used to write 0 bytes.

## Limitations

- **Plaintext only**: stdin content is never run through the PDF/Office/image preprocessors. Use `--file` for binary documents.
- **Max size**: 100 MB (`router.MaxFileSize`). Larger inputs are rejected with a clear error.
  File mode is type-aware and admits a video container up to 500 MB; stdin deliberately is not,
  because the only name available here is the `--stdin-name` label the caller invents, and stdin
  rejects binary content anyway — so it could never scan a video regardless of the limit.
- **No redaction audit log**: `--redaction-audit-log <path>` is ignored, and a stderr notice says so. Audit logs require the on-disk index manager. Scan a file if you need them.
- **No redaction output directory**: `--redaction-output-dir <dir>` is ignored, and a stderr notice says so: the redacted content is the stdout stream. A `redaction.output_dir` in the config file, written for `--file` runs, draws no notice. Both notices are printed even when stderr carries the findings document, because the flag was named and does nothing here.
- **No directory walk**: `--recursive`, `--exclude`, and `--respect-gitignore` don't apply (no filesystem to walk).
- **No PDF/Office redaction**: only the plaintext redactor runs against stdin content.

## Mutual-exclusion errors

ferret-scan validates flag combinations up-front so you get a clean error before any reading happens:

| Combination | Error |
|---|---|
| `--stdin --file <path>` | `--stdin and --file are mutually exclusive` |
| `--stdin <positional>` | `--stdin does not accept positional file arguments` |
| `--stdin --recursive` | `--stdin does not support --recursive` |
| `--stdin --web` | `--stdin and --web are mutually exclusive` |
| `--stdin` (no pipe) | `--stdin requires content to be piped on standard input` |

`--enable-redaction` and `--redaction-strategy` are **supported** with `--stdin` (they trigger the streaming gateway).

## Exit codes

Stdin mode follows the same exit-code semantics as file mode:

- **Default mode**: always exits `0` regardless of findings (so `cat input | ferret-scan --stdin` doesn't break shell scripts).
- **Pre-commit mode** (`--pre-commit-mode`): exits non-zero on findings at or above the configured confidence threshold, and refuses a config file found in the working directory (exit `1`, nothing read) unless `--allow-project-config` or `--config <path>` is passed, as `--file` does (#293). The redacted content is still emitted on stdout — a CI gateway can both produce clean output AND signal upstream that something was matched.
- **`--fail-on-incomplete`**: exits `3` when the scan's coverage was cut short (a `--validator-budget` fired, a validator declined the input — `CLOUD_RESOURCES` refuses more than 5 MiB — or a validator panicked), unless a findings verdict already made the exit non-zero. This holds **with and without `--enable-redaction`**: before [#770](https://github.com/awslabs/ferret-scan/issues/770) the redaction gateway exited `0` here whatever the flag said.

A cut-short scan is always disclosed on stderr: the `WARNING: scan coverage incomplete` block, or in pre-commit mode the one line `ferret-scan: <stdin> NOT fully examined (coverage cut short) — findings may be missing.`, which pre-commit mode used to drop. The gateway still emits its stream, with whatever the scan did find masked — the same rule as `--file`, which writes its partial copy — so a value the scan did not reach can be in that stream in clear. **A gateway that must never pass such a stream on runs with `--fail-on-incomplete` and discards stdout on exit `3`.** The findings document says so as well: `stats.files_not_examined: 1` in json and yaml, and the not-examined entry junit, sarif and gitlab-sast carry for `--file`.

## See also

- [Main README — Reading from stdin](../../README.md#reading-from-stdin)
- [Redaction Guide](README-Redaction.md) — full redaction reference (file mode + strategies)
- [Application Flow](../ferret-application-flow.md) — sequence diagrams including the stdin alternative path
- [Architecture Diagram](../architecture-diagram.md) — Section 7 covers the streaming subsystem

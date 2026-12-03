<!--
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
-->

# The keyed synthetic scope: where the key comes from and what it does

**Status:** Decision record, no code. Closes box 2 of #1070 (box 1, the `pkg/redact` seed hook, was #1082).
Implementation is a separate issue (`synthetic_keyed`) whose acceptance is section 7.

Citations are `file:line` on `main` @ 109bf13f; function names are the durable anchors. Statements
about what the code does are from reading it, not from a run, unless marked *measured*. Nothing here
is implemented: no flag, environment variable or config key named below exists today.

## 1. Problem and non-goals

`--redaction-strategy synthetic` gives one fake per value per run (#886 Part 1;
`docs/user-guides/README-Redaction.md:88`), and a second run draws new fakes. Operators who
redact two exports in two runs and still need the SSN join to work have no way to ask for it. The
only deterministic scope is `NewSeededSyntheticScope` (`internal/redactors/synthetic_scope.go:97`),
which is test-only and guarded by `TestNoProductionCodeSeedsTheSyntheticScope`
(`internal/redactors/synthetic_scope_guard_test.go:138`).

In scope: the key's source, shape and failure modes, the derivation, leak surfaces, threats.
Not in scope: a key for `pkg/redact` or `pkg/scan` callers (section 8), `simple` and
`format_preserving` (already deterministic), changing which generator a type reaches (#864).

## 2. Decision: a new strategy `synthetic_keyed`; `synthetic` stays random

**Decided.** The keyed mode is a distinct strategy name, `synthetic_keyed`. `synthetic` never reads a key.
`ParseRedactionStrategy` matches names exactly (`cmd/main.go:2968`, `applyRedactionStrategy`), so a
key given with any other strategy is an error, not an ignored option.

*Rejected: a `--redaction-key-file` that silently upgrades `synthetic`.* The same
command line would change meaning with one extra flag, and a key ignored by a typo on the strategy is
the #772 failure (a typed option that silently did nothing, exit 0).

## 3. Decision: key SOURCE is a file named by `--redaction-key-file <path>`

**Decided.** One source: the flag `--redaction-key-file <path>`. The path may also come from a config key
`redaction.key_file`, but only from a config the operator named with `--config`.

| Candidate | Decision | Why |
|---|---|---|
| File path flag | **Chosen** | argv holds a path, never the key. File mode can be checked. Works for `--stdin` runs. Works with Docker/Kubernetes secrets mounted as files. |
| Environment variable | Rejected | Inherited by every child process and readable from `/proc/<pid>/environ` by the same user. `cmd/documented_env_vars_test.go` fails on a documented `FERRET_*` variable nothing reads, so a new one is also a new surface to keep honest. |
| Inline `--redaction-key <hex>` | Rejected | Lands in shell history and `ps`. |
| Key read from stdin | Rejected | `--stdin` already carries the content to scan (`cmd/main.go:1112`); two streams cannot share it. |
| Config key holding the key itself | Rejected | A config is often committed; a key must not be. A config may name a key *file* (below), never hold the key. |

**How the CLI tells a discovered config from an operator-passed one.** The code already does it, in two
places that agree. `loadConfiguration(configFile)` takes the strict path only when `--config` was typed
(`cmd/main.go:129-146`), and `workingDirectoryConfig(cfg, explicitConfigFlag)` returns "found" only for a
config nobody named, treating a non-empty `explicitConfigFlag` as "the user asked for this file by name"
(`cmd/main.go:157-175`). `configSourceLabel` labels the other case `(auto-discovered)` (`cmd/main.go:2999-3007`).
`--allow-project-config` (`cmd/main.go:186`, TM-13 at `THREAT_MODEL.md:114`) only lifts the pre-commit
refusal of a discovered config; it does **not** unlock a key.

**Rule.** `redaction.key_file` is honoured only when `extractedFlags.configFile != ""` (the `--config`
flag). Any other source, including the user config dir (which `workingDirectoryConfig` allows) and the working
directory, is refused with exit 1 and a message naming the file as `<path> (auto-discovered)`.
*Why stricter than `workingDirectoryConfig`:* the key decides who can reverse the output; a standing personal
config is not worth a second rule. Precedence: the flag beats the config key; both present is not an error.

**The file.** Must be a regular file (no FIFO, no `/dev/stdin`: the file is read once and closed, so a
stream's second read would silently give a different key). On POSIX a mode with any group or world bit
(`mode & 0o077 != 0`) is refused, as `ssh` does. *shortcut: no Windows ACL check, upgrade when a Windows
operator asks.* A symlink is followed; the mode check applies to the target.

## 4. Decision: key SHAPE and failure

**Decided.** The file holds the key as hexadecimal text: at least 64 hex digits (32 bytes) and at most
1024, upper or lower case, one optional trailing newline, nothing else. No raw binary and no base64.

*Why hex, why 32 bytes.* 32 bytes is the SHA-256 output size and the usual floor for an HMAC key; a shorter key can be searched. Raw binary is fragile (editors append
newlines, text transports mangle bytes) and two encodings double the failure cases. An operator makes one
with `openssl rand -hex 32` (*shortcut: no entropy test, a 64-digit run of one digit passes; add one if
reports of such keys appear*).

| Situation | Behaviour |
|---|---|
| `synthetic_keyed` without a key source | Exit 1 before any output or file is written; message names both sources. |
| Key given with a strategy other than `synthetic_keyed` | Exit 1, same shape. |
| File missing, unreadable, not regular, or too permissive | Exit 1; names the path and the rule, never contents. |
| Fewer than 32 decoded bytes, odd digit count, non-hex byte | Exit 1; says "too short" or "not hexadecimal" with the length only. |
| Key named by a discovered config | Exit 1; names the config with `(auto-discovered)`. |
| `--stdin` | Same rules; checked before the first byte is read. |

**Exit code: 1.** `README.md:329-337` defines 1 as "bad arguments ... an unreadable config ... nothing
usable was produced"; the unknown-strategy refusal that this extends exits 1 (`cmd/main.go:2968-2976`). Not 2:
`internal/precommit/decision.go:42` reserves 2 for "the tool malfunctioned" and `--preprocess-only` uses it.
Not 3: that means the run completed but did not do everything asked. In pre-commit mode the error is printed
through `printPrecommitError` (`cmd/main.go:3925`) as the strategy error is. **There is no default key**: no
built-in constant, no key derived from the hostname or user, no generated-and-saved key.
A key generated for the operator would make a lost key unrecoverable and give no reason to look.

## 5. Decision: DERIVATION

**Decided.** One keyed constructor, `redactors.NewKeyedSyntheticScope(key []byte) (SyntheticScope, error)`,
called only from `cmd`. It does not touch `NewSeededSyntheticScope`.

```
scopeSeed       = HMAC-SHA256(key, "ferret-scan/synthetic-keyed/v1")
stream(v, att)  = counterStream(HMAC-SHA256(scopeSeed, family || 0x00 || canonical || 0x00 || att))
```

`stream` is the existing machinery: `source()` already derives a per-value stream from
`(seed, family, canonical, attempt)` alone (`synthetic_scope.go:174-190`) and feeds the same
generators, so a value's replacement does not depend on what was drawn before it. The new part is the
label (domain separation) and a distinct constructor. `family` and `canonical` are the values #899
already computes (`Resolve`, `synthetic_scope.go:129`); the key adds no new normalisation, so `<ssn-dashed>`
and `<ssn-spaced>` stay one value.

Consequences, each of which the implementation tests:
- Same key and same input give byte-identical artifacts across processes, file order and worker count.
- Another key gives different output (collision odds per value are those of the generator's space).
- The test seed of #1041 (`core.RedactConfig.SyntheticScope`, `internal/core/redact.go:55-60,179`;
  `pkg/redact/engine.go:59-61`) is unchanged and unreachable from a flag. Because of the label,
  `NewKeyedSyntheticScope(k)` and `NewSeededSyntheticScope(k)` give different streams for equal bytes;
  `TestNoProductionCodeSeedsTheSyntheticScope` gains a twin that allows `NewKeyedSyntheticScope` in `cmd/` only.
- The version label `v1` is part of the contract: changing a generator or the label changes every output,
  so a change ships as `v2` under a new strategy name and `v1` stays available while it is documented.

**Distinctness changes, and this is the one real design cost.** Today `Resolve` re-draws when a
replacement is already held by another value of the family (`taken`, `synthetic_scope.go:129-157`; the exhaustion
error is `ErrSyntheticSpaceExhausted`). Which of two colliding values wins depends on which `Resolve` ran first,
and the worker pool redacts files in parallel (`synthetic_scope.go:73-78`). That is harmless when the output is
random and wrong when the output must be reproducible. So **the keyed scope does not retry**: the replacement
is the attempt-0 draw. Two values can then share a fake. This is #886's "collisions are inherent": the promise is
*same value, same fake*, not *one-to-one*. The keyed scope counts, per family, distinct values minus distinct
fakes (order-independent) and reports the count on stderr and in the audit log summary as a number, never a value.
`README-Redaction.md` must say a join may merge rows for a small-space family (names: 5,301 single-word fakes,
`README-Redaction.md:97-99`).

*Rejected: keep the retry and sort values before drawing.* It needs the whole run's values first, which
breaks streaming (`--stdin`) and the per-file worker pool.

## 6. Decision: what never appears; threats

**Never in stdout, stderr, the audit log, the JSON or SARIF report, the suppression ledger, `--debug`
output or a panic message:** the key, its hex, any prefix, and **any fingerprint or hash of it**.
This departs from #886, which allowed an 8-byte key-id in the audit log. A fingerprint lets anyone holding two published
artifacts prove they came from one key, which is the linkage threat below, for no operator benefit the
strategy name does not already give. Error messages carry a path and a length, never bytes. The suppression
ledger hashes the original match (`detector.Match`), not the replacement, so it cannot carry the key and its
hashes do not change. The audit log's `redacted_text` is the fake, which is derived data (next).

**Enumeration.** Anyone holding the key can compute the fake of every candidate value and so confirm a guess
or invert a low-entropy field. #886 measured about 11 M HMAC-SHA256 per CPU-second on one core (9 samples, CPU
time): roughly 80 CPU-seconds for every valid SSN, about 15 CPU-minutes for every 10-digit phone number
(*measured in #886, not re-run here*). The key is therefore a secret of the same class as the data it
protects. Without the key, 256-bit HMAC output gives nothing to enumerate against.

**Linkage.** One key across datasets makes the same person's SSN the same fake in each, which is the
feature inside one release and a join channel across releases. Guidance: one key per dataset
release; never reuse a key for data going to a different recipient.

**Rotation.** A new key changes every fake; there is no migration and old artifacts stay valid for old
joins. Rotating after a leak does not protect artifacts already released. Rotate per release, destroy the
key when the joins are no longer needed.

**HIPAA 45 CFR 164.514(c)(1).** A re-identification code must not be "derived from or related to information
about the individual". A keyed fake is a function of the value, so **`synthetic_keyed` output is not
de-identified under that provision**, and the documentation must say so beside the strategy. Random
`synthetic` is not derived from the value (it is a fresh draw), which is why it stays the default
recommendation for sharing. This is a statement about what the code does, not a legal opinion.

**TM-13.** The discovered-config refusal in section 3 is the same boundary: a config shipped in the scanned tree
must not choose the secret that decides who can reverse the output. A new TM entry records this, with the three threats above.

## 7. Acceptance of the implementation issue

The three #886 Part 2 boxes, verbatim (the source has three checkboxes carrying the five keyed
requirements: failure on no or short key, no default key, discovered-config refusal, cross-process equality
with another key differing, and key secrecy plus the documented threats), then the #1070 golden box:

- [ ] #772 landed; no key or a short key exits non-zero; no default key; a key named only by a discovered config is refused.
- [ ] Same key → byte-identical artifacts across two processes for the A–E inputs; another key → different output.
- [ ] The key never appears in stdout, stderr or the audit log; merges are disclosed; THREAT_MODEL documents enumeration, linkage and 164.514(c)(1).
- [ ] `simple`/`format_preserving` goldens byte-identical; the synthetic goldens of #1041 unchanged (the golden seed is separate from any operator key).

(#772 is closed; the box is kept verbatim.) Tests the implementation adds, beyond one per row of section 4:

1. Two `ferret-scan` processes, same key file, A–E inputs: equal sha256 per output file; a second key: all differ.
2. Worker count 1 vs 8 and file order reversed: equal bytes (guards the no-retry rule).
3. A planted key (distinctive hex) plus `--debug --verbose --format json`, SARIF, text, audit log, `--stdin`:
   scan stdout, stderr and every written file for the hex, its halves, and the HMAC label output.
4. A discovered `.ferret-scan.yaml` naming `redaction.key_file`: exit 1, nothing written; the same file via `--config`: works.
5. `NewKeyedSyntheticScope(k)` and `NewSeededSyntheticScope(k)` differ; the guard test twin passes.
6. A small-space family: merge count equals distinct values minus distinct fakes and is independent of order.
7. `cmd/documented_flags_test.go` and `cmd/cli_contract_test.go` pass with the new flag.

## 8. Alternatives left open

- **`pkg/redact`/`pkg/scan` key:** deferred. A library caller can already hold one scope across requests only
  through the test hook; exposing a keyed option there is a public API decision.
- **Docs to touch (one line each, for the implementation PR):** `THREAT_MODEL.md` new TM entry beside TM-13
  (`THREAT_MODEL.md:114`); `docs/user-guides/README-Redaction.md` after "One value, one fake" (`:88-101`) a
  paragraph for `synthetic_keyed`; `docs/configuration.md` for `redaction.key_file`; the `--help` text.

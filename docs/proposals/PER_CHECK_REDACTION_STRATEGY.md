<!--
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Per-check redaction strategies: selector, overlap rule, audit, composition

**Status:** Decision record, no code. Settles the two open questions of #1121 (selector syntax, overlap rule)
and fixes the shape of everything that follows from them. Implementation is a separate issue whose acceptance is section 7.

Citations are `file:line` on `main` @ 109bf13f; function names are the durable anchors. Statements about what the
code does are from reading it, not from a run, unless marked *measured*. Nothing here is implemented: no flag,
config key or field named below exists today.

## 1. Problem and non-goals

One strategy applies to every finding of a run: `applyRedactionStrategy` (`cmd/main.go:2968`) parses one name with
`redactors.ParseRedactionStrategy` (`internal/redactors/redactor.go:90`), and `RenderGroup`
(`internal/redactors/replacement/replacement.go:397`) takes that scalar. So `synthetic`, the recommended test-data
strategy, leaves secrets that re-scan as findings (#1121 section 3), and the three-pass `--checks` workaround
depends on pass order where values overlap (#1121 section 4).

In scope: how a user names a check and a strategy, which strategy an overlapping group gets, what the audit records,
how this composes with `synthetic_keyed` (PR #1110), the `pkg/redact` surface, the PR split.
Not in scope: no-op strategies (`none`, `keep`; a per-check skip is an unreviewed suppressor, and suppression rules
already own "leave this value"), Type-level keys (`GITHUB_TOKEN=`; a Type is not a check), pseudonyms (#886), the
per-container fixes (#863, #864), the detection of the owning check itself (#1125).

## 2. Decision: selector syntax

**Decided.** CLI: `--redaction-strategy-override CHECK=STRATEGY[,CHECK=STRATEGY...]`, next to the unchanged
`--redaction-strategy`. Config: `redaction.strategy_overrides:` as a map (also under `profiles.<p>.redaction`).

```
ferret-scan --enable-redaction --redaction-strategy synthetic \
  --redaction-strategy-override SECRETS=simple,SSN=format_preserving
```

Both parts are validated like the neighbours they copy. Keys follow `--validator-budget`
(`cmd/validator_budget.go:44-75`: `NAME=VALUE`, `strings.Cut` on `=`, upper-cased, checked against
`knownCheckNameSet()` which is `core.CheckNames()`, `internal/core/factory.go:74`). Values follow #791: exact
spelling through `ParseRedactionStrategy`. The existing function returns `RedactionFormatPreserving` next to its
error (`redactor.go:105`), so the new parser must discard the value on error and never fall through.

| Candidate | Decision | Why |
|---|---|---|
| A separate flag and config map (above) | **Chosen** | `--redaction-strategy` keeps its documented meaning "exactly one of three names, no list" (`cmd/main.go:2976`), so no existing command line changes meaning. The default and the exceptions stay separately visible in help, config and audit. Same `NAME=VALUE,` shape as `--validator-budget`. |
| `--redaction-strategy synthetic,SSN=simple` (overload) | Rejected | Turns an error (a comma in the value exits 1 today) into a second grammar and makes the one-value error message ambiguous. A typo in the default part would be read as a check. |
| `--redaction-strategy-for` (the name in the task brief) | Rejected as a name | Sorts away from `--redaction-strategy` in `--help` and completion; `-override` shares the prefix and matches the config key `strategy_overrides`. The shape is the same. |
| A flag per check (`--redaction-strategy-ssn`) | Rejected | 20 flags, one per `core.CheckNames()` entry; each new check adds one. |
| `validators.<CHECK>.redaction_strategy` in config | Rejected | Spreads one policy over twenty sections, has no place for the precedence rule, and the loader prints `unknown config key ... ignored` for it today (#1121 section 2). |
| `redaction.strategies:` | Rejected | #233 removed that key; reviving the name would make stale configs work by accident. |
| Repeatable flag (last wins or merged) | Rejected | Giving the flag twice is exit 1: last-wins hides a typo, merging is order-dependent. |
| Type keys (`GITHUB_TOKEN`, `GMAIL`) | Rejected | Types are an output of a check (`GMAIL` is an `EMAIL` type). A user selects checks everywhere else (`--checks`, `--validator-budget`). The error hints "`GITHUB_TOKEN` is a Type of `SECRETS`". |

**Refused with exit 1, before any output file or directory exists** (also with redaction off, as #772 did for the
base flag): unknown check (message lists `core.CheckNames()`); `all` or an empty key; a duplicate key; a missing
`=`; unknown, miscased or empty value; `none`/`keep`/`skip`/`off`; the flag given twice. Messages name the key or
value, its source (`--redaction-strategy-override`, or the config path with `(auto-discovered)` per
`configSourceLabel`, `cmd/main.go:2999`) and the valid set. `--redaction-strategy-override ""` clears a config map.
An override for a check this run does not enable (`--checks`) prints one warning and exits 0: it is a valid statement
that cannot fire.

**Precedence.** The map comes whole from the highest layer that defines one (flag, then profile, then config), and
only if that layer is at or above the layer that set the default strategy; it is never merged per key. Otherwise
`--redaction-strategy simple` could keep `SSN: format_preserving` from a config, i.e. the last four digits under a
flag that promises nothing survives (`README-Redaction.md:31-36`). A map set aside this way prints a notice.

**Trust boundary.** A `redaction.strategy_overrides` found in a working-directory-discovered config exits 1 naming
the file, as `reportConfigProvenance` (`cmd/main.go:234`) does for other keys: a repository must not choose the
weaker strategy for its own secrets. `--config`, the user config dir and the APIs are honoured.

## 3. Decision: the owning check, and unattributed matches

**Decided.** The policy key is a finding's owning check, taken from `Match.Check` (#1125, a prerequisite). It is not
derived from `Match.Validator`. Reading `Validator` values in the tree, they are neither the check name nor uniform:
`creditcard`, `physical_address`, `dob`, `bank_account` (lower, no match to `CREDIT_CARD`, `PHYSICAL_ADDRESS`,
`DATE_OF_BIRTH`, `BANK_ACCOUNT`), `PERSON_NAME`, `SOCIAL_MEDIA` (upper), and `metadata` at 28 sites. A translation
table would be a second registry that drifts. `Validator` and `Type` stay as they are (they feed JSON/SARIF and the
suppression hash).

Derived matches copy `Check`: `ExpandClusterMatches`, `RestoreBoundedMatchText` (`consolidated.go`), embedded parts.

**With overrides set, a match with an empty `Check` is written `simple`** and warned about once per file (names the
file and Type). **With no overrides, `Check` is never read**, so a run without the new flag is byte-identical and
no unattributed match can change it. This is the same posture as `IsSecretsMember` (`overlap.go`): when nothing
says what a value is, treat it as the most sensitive thing it could be. The file is not refused.

## 4. Decision: the overlap rule

Today (`ResolveOverlaps`, `internal/redactors/overlap.go:176`, #811) matches on one line that strictly intersect
form one `OverlapGroup`, written once over the union with the representative's label and generator
(highest confidence, then Type, then index; the widest member for `GroupContained`). `RenderGroup` then enforces the
invariant: no byte of any member survives unless every member covering it would have kept it
(`keptByEveryCoveringMember`), and a SECRETS member inside a contained group guards its bytes. All of that is for
**one** strategy. With per-check strategies a group can have members that ask for different ones.

**Decided.** Each member's strategy is `overrides[member.Check]`, else the default. A group's strategy is:

1. the members' common strategy when they all resolve to the same one (`RenderGroup` runs unchanged, with that
   strategy);
2. otherwise **`simple`** for the whole union.

The resolution is a function of the *set* of member strategies, so it does not depend on input order, on the
representative, or on how many other matches the file holds (the property #811 pins with its shuffle tests).
A match with no position is a `GroupSingle` and takes its own strategy; that is the existing limit of #811, not new.
Adjacent, non-intersecting values keep their own strategies (an SSN followed by a name on one line writes
both as asked). The same value on two lines is resolved per line.

*Why `simple`, against the invariant.* `simple` copies no byte of the union (`overlap.go`: "simple copies nothing"),
so the cleartext-residue invariant holds for every member by construction, with no per-byte reasoning. The
alternatives, each of which fails it or an ordering test:

| Candidate | Result |
|---|---|
| Representative's strategy wins | A `format_preserving` representative keeps its last four digits over bytes of a member that asked for `simple`. The invariant is then true only through `keptByEveryCoveringMember`, whose input (member rendering) is now strategy-dependent: a new per-byte matrix to keep correct for 3x3 pairs. Also, "highest confidence" is not a statement about sensitivity. |
| Widest member's strategy wins | Same hole for a narrow member that asked for more (a name inside an address). |
| "Strictest wins" with a total order | `simple` is the strictest. `format_preserving` keeps last-4/first-char/domain; `synthetic` keeps an issuer prefix (#669) and is re-detected (#675, #522). Neither contains the other, so the order is not total; any choice between them is arbitrary. |
| `simple` on disagreement (**chosen**) | Equals "strictest wins" wherever the order exists, and resolves the incomparable pair the only way that cannot leak. Cost: a user who asked for `synthetic` on a name and `format_preserving` on a card that overlap gets a placeholder over the union. That is rare, visible in the audit (section 5), and fixable by giving both checks the same strategy. |

Strategies are compared by name, so `synthetic` against `synthetic_keyed` (section 6) disagree too.
This is a requirement on #773/#811's code: `RenderGroup` and the `withhold` path need no change; the group's
strategy is resolved once before they run (`OverlapGroup` gains a `Strategy(policy)` method; writers pass its result
where they pass the scalar today).

## 5. Decision: audit log and report lines

The per-entry `Strategy` already exists (`RedactionMapping.Strategy`, `AuditStrategy`, `index.go:131`; `AuditMask`
for masked fields). It becomes the strategy *applied to that write*, not the run default, which is what it was
defined as ("the strategy whose rendering was written"). New, all additive and `omitempty`:

- `redaction_summary.strategy` stays the default. New `redaction_summary.strategy_overrides`: `{"SSN": "simple"}`
  (the effective map, check names upper-case); absent when empty.
- per content entry: `check` (the owning check; for a group, `overlap_member_checks`, sorted, beside the existing
  `overlap_member_types`, `overlap.go:60-64`); `strategy_reason`: `override`, `default`, `overlap_downgrade`
  (members disagreed, written `simple`) or `unattributed` (empty `Check`, written `simple`). `RequestedStrategy`
  keeps its #865 meaning (set only with `mask`).
- stderr, once per run, not per file: `Redaction strategy: synthetic (default), overrides: SECRETS=simple,SSN=format_preserving (--redaction-strategy-override)`.
  At the end: `N overlapping group(s) whose findings asked for different strategies were written as simple`, only when
  N > 0. Prose goes through the writer `warnUnknownConfigKeys` uses so `--stdin` findings-on-stderr stays clean
  (`shouldSuppressStdinProse`, `cmd/stdin.go:1014`).
- `--verbose` prints the effective policy once and the layer each part came from.

## 6. Decision: composition with `synthetic_keyed`

**Decided.** `synthetic_keyed` (PR #1110, section 2) is one more strategy name, valid as the default and as an
override value. There is **one key per run**: the scope behind it is the one `NewKeyedSyntheticScope(key)` the run
builds, and every check that maps to `synthetic_keyed` draws from it. Rules, extending #1110 section 4:

- any use of `synthetic_keyed` (default or map) without a key source: exit 1 before any output;
- a key given while no part of the effective policy is `synthetic_keyed`: exit 1 (a key must not be silently ignored);
- the key cannot come from the map or any per-check field, and `redaction.key_file` keeps #1110's rule (only a
  config named by `--config`).

**A per-check key is out of scope.** (a) The key decides who can reverse the output; a key per check multiplies
secrets, files and mode checks with no stated need, where one key per dataset release is #1110's guidance.
(b) The synthetic scope draws per value and *family* (`Resolve`, `synthetic_scope.go:129`), not per check. Where two checks report the same value (PASSPORT and SSN on one number), two keys would give it two fakes and break the join the key exists for.
(c) #1110 closes "no fingerprint of the key anywhere"; per-check keys would need per-key identification in the
audit log to be usable, which that note forbids. Revisit only with a concrete request that one release needs two
recipients' keys.
HIPAA: #1110 section 6 says `synthetic_keyed` output is not de-identified under 164.514(c)(1). With a mixed policy the
docs must say it applies to the checks mapped to it only; the audit's `strategy` per entry is how a reader tells.

## 7. Decision: `pkg/redact` surface and compatibility

`pkg/redact/types.go` (`EngineOptions.Strategy` at `:375`; `Request.Strategy`/`OverrideStrategy` at `:125-126`):

```go
type EngineOptions struct { ...; StrategyOverrides map[string]Strategy }  // key: a name from ValidCheckNames()
type Request       struct { ...; StrategyOverrides map[string]Strategy }  // nil inherits; non-nil (even empty) REPLACES
type Result        struct { ...; StrategyOverrides map[string]Strategy }  // the effective map
```

- `nil` request map inherits the engine map; a non-nil one replaces it whole, mirroring `OverrideStrategy` and the
  whole-map precedence of section 2. No `OverrideStrategyOverrides` bool is needed because a map has a nil/empty
  distinction an `int` enum lacks.
- `Strategy`'s zero value is `Simple` (`types.go:18`) while `pkg/scan`'s zero is `StrategyFormatPreserving`
  (`apply.go:19`): map values are range-checked, never read as "unset". Keys are validated against `ValidCheckNames()`
  (a subset of `core.CheckNames()` by design) and an unknown or out-of-set key is an error from `NewEngine`/`Redact`.
- `pkg/scan`: `RedactFileOptions.StrategyOverrides`, a new `RedactTextWithOptions`; `RedactText` keeps its signature;
  `scan.Finding.Check` is added by #1125. `core.RedactConfig` and the manager requests (`manager.go:62,148,169`)
  carry a `redactors.StrategyPolicy{Default; ByCheck}` where they carry the scalar; the zero policy equals today's scalar.
- Compatibility: no overrides gives byte-identical output, findings, `Type`, `Validator` and suppression hashes. New exit 1 only for invalid override input,
  a discovered config carrying the key, and the `synthetic_keyed` key rules. All API changes are additive, which the
  compat gate (#1127) must see.

## 8. Acceptance of the implementation issue, in PR-sized steps

Order matters: step 1 is the prerequisite from #1125; step 4 depends on #1110's implementation only for the keyed rules.

1. **Owning check (#1125, own issue).** `Match.Check` stamped by every validator and copied by derived matches.
   Files: `internal/detector/detector.go`, `internal/validators/**`, `internal/redactors/consolidated.go`.
2. **Policy and overlap rule, no user surface.** `redactors.StrategyPolicy`, `OverlapGroup.Strategy(policy)`, writers
   take the resolved strategy. Files: `internal/redactors/{overlap.go,redactor.go}`,
   `internal/redactors/replacement/**`, the writers under `internal/redactors/{plaintext,office,rtf,legacyole,audio,video,isobmff}/**`.
   - [ ] zero policy: golden redact and sink snapshots byte-identical;
   - [ ] a disagreeing group is `simple` over the union; an agreeing group runs `RenderGroup` unchanged; 200 seeded shuffles resolve identically;
   - [ ] the adjacent pair keeps both strategies; unattributed with a non-empty policy is `simple`, with an empty one reads no `Check`;
   - [ ] a table over every redactor registered with the manager, policy `{default: format_preserving, PERSON_NAME: simple}`; a registered redactor without a row fails.
3. **CLI, config, parser.** `ParseStrategyOverrides`, the flag, `redaction.strategy_overrides` (schema for strict and
   lenient loads), precedence, discovered-config refusal, web-mode incompatibility list, help. Files:
   `cmd/main.go`, `cmd/stdin.go`, `internal/config/{config.go,schema.go}`, `internal/core/redact.go`, `internal/parallel/worker_pool.go`.
   - [ ] `record.txt` of #1121, default `format_preserving`, overrides `PERSON_NAME=synthetic,EMAIL=synthetic,PHONE=synthetic,SECRETS=format_preserving`: its acceptance lines hold, via flag, `--stdin`, `--config`, a profile;
   - [ ] `overlap.txt`, `{SECRETS: simple, PERSON_NAME: synthetic, SSN: format_preserving}`: line 2 is exactly `password = "[API_KEY_OR_SECRET-REDACTED]"`, in every shuffle;
   - [ ] each refusal of section 2 exits 1, names key or value and the valid set, writes no output directory; the four precedence rows hold with the notice; an override for a check not enabled warns once, exit 0.
4. **Audit and report lines.** Section 5 fields and stderr lines; `strategy_reason`; `--verbose`. Files:
   `internal/redactors/{index.go,index_manager.go}`, `cmd/main.go` (print only).
   - [ ] every entry records the strategy applied and its reason; `redaction_summary.strategy_overrides` is the effective map; the index validator rejects a bad strategy name in either.
5. **`pkg/redact` and `pkg/scan`.** Section 7 fields; the Lambda example. Files: `pkg/redact/**`, `pkg/scan/**`, `examples/lambda-redact/**`.
   - [ ] nil versus empty versus non-nil request map; range-checked values; unknown key is an error; API-compat gate shows additions only.
6. **`synthetic_keyed` rules** (after #1110's implementation): section 6 key errors. Files: `cmd/main.go`.
7. **Docs.** `docs/user-guides/README-Redaction.md` (section, test-data recipe, overlap rule, audit fields),
   `docs/configuration.md`, `config.yaml` commented example, `THREAT_MODEL.md` (discovered-config entry beside TM-13), CHANGELOG fragment.

Recall gate across steps: re-scanning a `synthetic` default output with `SECRETS=format_preserving` shows no SECRETS type in 5 runs.

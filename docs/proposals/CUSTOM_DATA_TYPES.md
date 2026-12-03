<!--
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Custom data types: one declaration, one check, add-only

**Status:** Decision record, no code. Part of #1120 (the issue closes when the implementation in section 9 lands).
Nothing named below as new exists today: no `custom_types` key, no `CUSTOM_TYPES` check, no `internal/checksum`.

Citations are `file:line` on `main` @ 109bf13f. Statements about what code does are from reading it. Statements marked
*measured* come from the #1120 re-verification on 109bf13f (the issue's section 1 to 7 tables) and were not re-run for this note.

## 1. Problem and non-goals

A user who wants to find an organisation identifier (say `EMP-` plus six digits) has four config keys that take a regex.
Each was built for another job and each gives a different wrong answer. *Measured* on `Employee ID: EMP-000001`:
`cloud_resources.custom_patterns` gives `CLOUD_RESOURCE_ID` 65, `social_media.platform_patterns` gives a Type named after the
key at 100, `intellectual_property.internal_urls` gives `INTELLECTUAL_PROPERTY` 95 on every line, and
`intellectual_property_patterns` replaces the built-in pattern (2 findings become 0). None can require a keyword or a
checksum, and none runs in the default hook (rc 0, 0 bytes). A `custom_types:` block is dropped with an unknown-key warning
(`internal/config/config.go:310`).

In scope: the declaration, how it reaches pre-commit, `--checks` and the formatters, the fate of the four routes, trust.
Not in scope: relabelling built-in findings (#687), PHONE scoring (#882), negative keywords or allowlists, code plugins,
config in `pkg/redact`, a redaction strategy per custom type (#1121), national identifiers (#1115, #884, #1118).

## 2. Decision: a new opt-in top-level section, not a fix to the legacy routes

**Decided.** `custom_types:` is a new top-level list in the config file. The legacy routes are not repaired into a type
mechanism.

| Option | Decision | Why |
|---|---|---|
| New `custom_types:` section | **Chosen** | One place states the name, the evidence rule and the hook behaviour. Add-only: with no section the scan is byte-identical. |
| Make the four routes carry a type | Rejected | Each route's semantics is load-bearing for its own users: cloud appends and re-types by prefix (`cloudresources.go:925-947`), social replaces the pattern map and upper-cases the key (`socialmedia/validator.go:5030`), `intellectual_property_patterns` replaces the built-in (`intellectualproperty/validator.go:452`). A type field on each changes scores and suppression hashes for configs that work today. |
| `validators.custom_types` | Rejected | `Config.Validators` is `map[string]map[string]interface{}` (`config.go:64`): it cannot hold a list, and every entry in it names a validator. A type is not a validator. |
| Per-profile types | Rejected | Profiles override checks and validators (`config.go:204`). A type that exists only under one profile makes the same file mean different things in the hook and in CI. Types are global; a profile selects them through the check. |

## 3. Decision: one declaration shape

**Decided.** Each entry has these fields, and any other key is a load error (not the lenient warning of
`collectUnknownKeys`, `config.go:358`).

```yaml
custom_types:
  - name: ACME_EMPLOYEE_ID
    description: Acme employee number
    patterns: ['\bEMP-[0-9]{6}\b']
    keywords: [employee id, employee number]
    keyword_mode: boost            # require | boost
    confidence: 95
    confidence_unlabelled: 70      # boost only
    precommit: block               # block | report
    examples:
      match:    ['Employee ID: EMP-000001']
      no_match: ['Order number ORD-000001']
```

| Field | Rule | Load error when |
|---|---|---|
| `name` | The Type, verbatim, `^[A-Z][A-Z0-9_]{2,63}$` | it is in `core.KnownTypes()` (`typemeta.go:382`), `core.CheckNames()` (`factory.go:74`), a social display name (`socialmedia/validator.go:4984`), `CUSTOM_TYPES`, `all`, or a duplicate |
| `description` | Text for SARIF, gitlab-sast and `--explain` | empty |
| `patterns` | RE2, case-sensitive unless `(?i)`; optional `(?P<check>...)` is the checksum input | empty, non-string, `regexp.Compile` fails, more than 16, over 1 KiB |
| `keywords` | Label phrases, matched with `kwmatch.ContainsLabel` (`kwmatch.go:141`) in the same-line window, a previous-line field label (`fieldlabel.go:57`) or a tabular header (`tabular.go:161`) | more than 64, or empty when `keyword_mode` is set |
| `keyword_mode` | `require`: no keyword, no finding. `boost`: `confidence_unlabelled` applies without one | `boost` with no keywords on a pattern that fails the anchor rule |
| `checksum` | One of `luhn`, `verhoeff`, `iso7064_mod97_10`, `iso11649`. A closed list, no user code | unknown name |
| `confidence` | Integer 1 to 100. The band follows `CONFIDENCE_CONTRACT.md` section 1 (90 HIGH, 60 MEDIUM) | out of range; `confidence_unlabelled` not below it, or set with `require` |
| `precommit` | `block` (default) counts toward `FERRET_PRECOMMIT_EXIT_ON`; `report` never blocks | other value |
| `examples` | At least one `match` and one `no_match`, at most 32 each; run through the full rules on every load | any example disagrees |

The confidence is exactly the declared number. There are no negative keywords and no context penalties: a config
author must not get a TM-11 oracle for lowering their own type, and a number the author wrote is the number the report shows.
`mod11` is left out: every valid string of the usual weighting is also a valid ISBN-10 (*measured*, 18,269 of 18,269), so
it ships only with a use case that answers that.

**Anchor rule.** A pattern whose every match carries fewer than 2 literal letters (computed with `regexp/syntax`: literal
letters count, classes 0, concatenation sums, alternation takes the minimum, `+` counts once, `*` and `?` count 0) forces
`keyword_mode: require`. *Why:* on 9.4 MB of public text, `\b[0-9]{10}\b` matched 430 times, Luhn alone passed 42, a keyword
gate passed 0 (*measured*, #1120 section 7a). Only a keyword or a literal letter anchor keeps an unanchored pattern quiet.

**Matching.** Per match: `kwmatch.IsDecimalFractionTail` guard (`decimalfraction.go:37`), checksum, keyword, emit.
Context is built as the social validator builds it (`socialmedia/validator.go:3005-3040`) so one Type, text and line hash
the same from either route. `confidence_factors` carries `custom_type:<name>`, `pattern:<i>`, `checksum:<name>`,
`keyword:<phrase>|none`. Leftmost-longest within a type; no arbitration across types.

## 4. Decision: one check, `CUSTOM_TYPES`, in the built-in hook set

**Decided.** A single validator `CUSTOM_TYPES` owns every declared type. It is a no-op without config.

- It is one entry in `validatorConstructors` (`factory.go:39`), so `CheckNames`, `ParseChecksToRun` (`scanner.go:609`) and
  `--checks` pick it up with no parallel list. Two copies must follow: `validCheckNames` (`internal/config/schema.go:66`,
  guarded by `schema_registry_test.go`) and `checksUnsupportedInMemory` (`pkg/redact/engine.go:163`), where it is listed so
  `pkg/redact` refuses it. `pkg/scan` works through `ConfigPath`.
- It is configured in `configureConfigurableValidators` (`factory.go:214`), which the global and profile passes both call.
- It is appended to `BuiltinPrecommitChecks` (`config.go:605`). That constant feeds the built-in profile (`config.go:658`,
  `:669`), so the default hook runs custom types with no config edit. Without `custom_types` the validator does nothing.
- `--checks CUSTOM_TYPES` selects all declared types. *Rejected: `--checks ACME_EMPLOYEE_ID`.* Names are dynamic and
  `CheckNames` is the closed vocabulary `--checks` validates against; selecting one type is a later request.
- `precommit: report` is applied before `precommit.Resolve` (`internal/precommit/decision.go:69`, called at
  `cmd/main.go:2552`): report-only findings are excluded from the exit decision and the hook prints one line,
  `N findings of report-only custom types did not affect the exit code`. They stay in every report.

*Rejected: one check per type.* It makes `--checks` and the hook set config-dependent, and the schema map above could not
be static.

## 5. Decision: how a custom type appears in output

**Decided.** The Type is the name. Display text comes from a process-local overlay on the type registry, not from the
static maps.

- `typeDescriptors` (`typemeta.go:68`) is a package-level map built once and `knownDetectionTypes` is a compiled list that
  `emitted_types_source_test.go` keeps equal to the source. Neither is mutated. `descriptorFor`
  (`typemeta_inherit.go:439`) gains a third lookup after the two it has, in an `atomic.Pointer` set once at config load:
  `description` becomes SARIF short and full text and the gitlab-sast description, the help text is a fixed sentence.
  *shortcut: the overlay is process-global, so two configs with one name and different descriptions in one process
  (`pkg/scan` callers) change help text only, never detection. Upgrade if a caller reports it.*
- SARIF `helpUri`: `IsKnownType` is false for a custom name, so `rules.go:115` gives `docs/checks.md` with no anchor. The
  overlay's types use `docs/custom-types.md` instead.
- `docs/checks.md` gets one `CUSTOM_TYPES` section (what the check is, its fields, a link to `docs/custom-types.md`). A
  per-type row cannot exist in a committed file for a runtime name.
- Metadata keys published on every custom finding: `custom_type`, `pattern_index`, `checksum`, `confidence_factors`. The
  golden corpus and `metadata-key-census.txt` do not move: no golden case declares a custom type, and the new cases live in
  their own test (section 9, step 3).
- Redaction shape: no per-type shape in this note. A custom Type takes the existing defaults: `simple` gives
  `[<NAME>-REDACTED]` (`replacement.go:682`), `format_preserving` masks every byte (`replacement.go:711`), `synthetic`
  draws a random string of the same length (`replacement.go:980`). None of the three keeps a digit of the original. The
  open hazard is overlap: *measured* in #1120 section 5, a custom match contained in a PHONE finding keeps 4 digits readable
  because the container renders. The requirement on #773's overlap rule is that a contained custom match copies no original
  digit; the implementation adds that case to its redaction sink test and the `scorecorpus` baseline (`baseline.go:45`).
- `--format csv/json/yaml/junit/gitlab-sast/text`: nothing to add. *Measured* in #1120: a non-colliding social key already
  renders in all of them, so a custom Type renders by the same generic path.

## 6. Decision: the four legacy routes stay, the misuse is deprecated

**Decided.** No route is removed and none is mapped onto `custom_types`. Mapping changes Type, score and therefore the
suppression hash (`suppression.go:313`, `:450`), so every committed rule for those findings would go stale. What changes is
the documentation and one misuse.

| Route | Today | Decision | Migration to `custom_types` |
|---|---|---|---|
| `cloud_resources.custom_patterns` | appends; re-typed by prefix, else `CLOUD_RESOURCE_ID` (`cloudresources.go:925-947`); custom base 75 (`:469-472`) | Stays, documented as "extend cloud resource detection" only | Type changes to the declared name; regenerate suppression rules |
| `social_media.platform_patterns` | replaces the pattern map, key upper-cased as Type (`validator.go:5030`) | Stays for platforms. A key whose display name is a built-in type or check (`ssn`, `credit_card`) warns for 2 minor releases, then is a load error | Key `employee_id` to name `EMPLOYEE_ID` with `(?i)`: the same Type, text and line hash, so current-formula rules keep matching where the declared confidence equals today's score |
| `intellectual_property.internal_urls` | appended, flat 95 (`intellectualproperty/validator.go:942`) | Stays, documented as "internal URLs" only | Type changes; regenerate rules |
| `intellectual_property_patterns` | replaces a built-in pattern (`:452`) | Stays | Not a migration: it tunes a built-in, and a replacement is not an addition |

The warning rides the unknown-key channel (`config.go:313`), which `--check-config` already counts as a problem
(`cmd/check_config.go:55-59`). Release names go in the CHANGELOG entry that introduces the warning; the error lands two
minors later. *Rejected: an error now.* A config that loads today would fail on upgrade for no gain a warning does not give.
Also changed: `docs/configuration.md:283` and `:732-752` stop presenting these routes as the way to declare a type.

## 7. Decision: trust under TM-13

**Decided.** A custom type from a discovered config gets no extra gate and no extra freedom. Three facts carry it.

1. *Add-only.* Built-in findings (Type, Text, line, confidence) are identical with and without `custom_types`. A section
   that can only add findings does not widen the TM-13 hazard, which is replacement and disabling (`THREAT_MODEL.md:114`).
2. *Pre-commit refusal covers it.* A config discovered in the working directory is refused in pre-commit mode unless
   `--allow-project-config` is typed (`cmd/prepare_run.go:74`). Custom types ride the same file, so the same refusal applies.
   `reportConfigProvenance` (`cmd/main.go:234`) adds the count: `it defines N custom types`, withheld by nothing new.
3. *Fail loud.* Any violation in section 3 is exit 1 in every mode, including for a discovered file. That is stricter than
   `loadConfiguration`, which falls back to defaults with a warning for a discovered file it cannot parse
   (`cmd/main.go:129-148`): a fall-back would silently drop the user's type, and "a partial definition is wrong
   detection". The loader returns a typed error and `loadConfiguration` exits 1 for that error class only.

Hazards considered: ReDoS (RE2 is linear; caps in section 3; the complexity guard in section 9), report flooding that pushes
a built-in out of the default `--limit` (*measured*, #1120 section 6: 200 of 1,501 shown; `ApplyLimit` truncates after the
sort, `structures.go:411`, `:436`, so a per-check reservation is the fix and it needs #1125's `Match.Check`; it is its own
step), `precommit: report` (weakens only its own type), a name that shadows a built-in (rejected at load). With #293
layering, a discovered layer redefining a trusted name is an error and it may mark only its own types `report`; that is
for the layering work, not this one.

## 8. Alternatives not taken

- A plugin or script hook for validation: arbitrary code from a file that can sit in the scanned tree (TB-7).
- User-written checksum formulas: a closed list gets published vectors and a decoy test per algorithm; a formula field
  gets neither.
- Negative keywords and allowlists on a custom type: the social route carries both and they are the shape this section must
  not copy (`socialmedia/validator.go`, `allowlist_patterns`).
- Keeping `--check-config` out: it already exists (`cmd/check_config.go:30`, #1086). The implementation extends it with a
  per-type report and example results; it is not new.

## 9. Implementation: PR-sized steps and acceptance

Filed as the issue drafted at `1120-custom-types-impl.md`. Each step lists the files it owns.

| Step | Scope | Owns |
|---|---|---|
| 1 | `internal/checksum`: `luhn`, `verhoeff`, `iso7064_mod97_10`, `iso11649`, published vectors, the invalid twins, a rate test | `internal/checksum/**` |
| 2 | Loader and validation: `custom_types` parse, every load error, anchor rule, examples run, typed error, exit 1 in `loadConfiguration` | `internal/config/custom_types.go` (+tests), `internal/config/config.go` (one field, one call), `cmd/main.go` (the error class) |
| 3 | The `CUSTOM_TYPES` validator and wiring: constructor, `configureConfigurableValidators`, `validCheckNames`, `checksUnsupportedInMemory`, `BuiltinPrecommitChecks`, hook `report` handling | `internal/validators/customtypes/**`, `internal/core/factory.go`, `internal/config/schema.go`, `pkg/redact/engine.go`, `internal/config/config.go:605`, `cmd/main.go:2552` call site |
| 4 | Output: registry overlay, SARIF helpUri, `docs/checks.md` `CUSTOM_TYPES` section, provenance count, `--check-config` per-type report | `internal/core/typemeta_inherit.go`, `internal/formatters/sarif/rules.go`, `docs/checks.md`, `cmd/main.go:234`, `cmd/check_config.go` |
| 5 | Evidence: `goldencorpus` custom-type cases in a new file with their own config input (`Case` has no config field today, `corpus.go:73`), add-only test, hash equality test, overlap redaction pair, a `scorecorpus` sink baseline with `whole_leak: 0` and `residue4: 0`, 1 MiB dense-line complexity guard (`internal/perfguard`, CPU ratio) | new `_test.go` files, `internal/scorecorpus/testdata/baseline.json` through `make score-update` |
| 6 | Legacy routes: the social key warning, then the error two minors later; docs rewrite; hook line when a legacy section is configured and the hook set omits its check | `internal/validators/socialmedia/**`, `docs/configuration.md`, `docs/PRE_COMMIT_INTEGRATION.md` |
| 7 | Per-check reservation in `ApplyLimit`, after #1125 | `internal/formatters/shared/structures.go` |
| 8 | `docs/custom-types.md`, README and `THREAT_MODEL.md` TB-7/TM-13 text, CHANGELOG fragments | docs only |

Acceptance (the boxes of the implementation issue):

- [ ] Every row of the section 3 load-error table is rejected with exit 1 naming the type and field, under `--pre-commit-mode` too; none loads with a warning.
- [ ] `\b[0-9]{10}\b` with `boost` or no keywords is rejected; the seven anchor probes from #1120 return their counts.
- [ ] Each checksum passes its published vectors and fails its invalid twin; random pass rates sit within one point of the measured table.
- [ ] A labelled value that satisfies its checksum reports at the declared confidence; a twin, a decoy and an unlabelled value report nothing under `require`.
- [ ] Built-in findings are identical across three runs: no `custom_types`, one that matches nothing, one that matches heavily.
- [ ] The social key `employee_id` and the custom `EMPLOYEE_ID` produce one suppression hash for the same line.
- [ ] Default hook: a `block` type at 90 or above exits 1; a `report` type exits 0 and prints the line; `pkg/redact` rejects `CUSTOM_TYPES`; `pkg/scan` reports the type.
- [ ] A custom match contained in a PHONE finding keeps no original digit; the `scorecorpus` sink baseline reads `whole_leak: 0`, `residue4: 0`.
- [ ] SARIF `helpUri` for a custom rule points at `docs/custom-types.md`; `docs/checks.md` has a `CUSTOM_TYPES` section; goldens and the census are unchanged.
- [ ] The social-key warning names the key and the release; `--check-config` counts it.
- [ ] `docs/custom-types.md` examples load and pass in a test; the CHANGELOG fragments cover Added and Changed.

## 10. Pointer edits for the PR body (not made here)

`docs/configuration.md:283` and `:732-752` re-scoped (step 6); `docs/checks.md` index gains `CUSTOM_TYPES` (step 4);
`THREAT_MODEL.md:114` gains one sentence on custom types (step 8); `README.md:79` and `docs/architecture-diagram.md:249`,
`:631` validator counts derive from `core.CheckNames()` with #1123's guard.

# API compatibility of pkg/scan and pkg/redact

`pkg/scan` and `pkg/redact` are the library other modules import. `pkg/redact` promises that
"breaking changes will be reflected in a major version bump" (its package doc, `# Versioning`), and
the module path carries the major version (`github.com/awslabs/ferret-scan/v2`). This page says what
that promise covers, how a test holds the code to it, and what to do when the test fails (#1127).

## What the promise covers

Covered, and checked by `TestExportedAPISnapshot` in each package:

- every exported constant (its type and exact value), variable, function, type, struct field and
  method, with parameter and result types; parameter names are not part of the API;
- the method sets of every type `T` and of `*T`, promoted methods included, and the method list of
  every exported interface (a method added to an interface breaks every implementation outside);
- whether a struct is comparable: a struct recorded as comparable must stay so, because callers
  compare it with `==`, use it as a map key or pass it as a `comparable` type argument;
- the check names: `scan.CheckNames()` and `redact.ValidCheckNames()` never lose a name within a
  major version without a recorded exception, because a caller validates its configured checks
  against them.

Not covered: behaviour (what a function returns for an input, error values it starts to return,
finding `Type` strings, confidence bands; v2.6.0 made `Engine.Redact` and `RedactFile` return an
error wrapping `ErrIncomplete` where they returned none, and no signature changed), struct tags and
JSON shapes, the order of struct fields (unkeyed composite literals of these structs are not
supported), name collisions an embedding caller may get from a new field or method, and
`reflect.DeepEqual` results. A pointer field keeps a struct comparable, but `==` then compares that
field by identity.

`scan.Finding` is not comparable, and has not been since v2.4.5: that patch release added
`ClusterMembers []Finding` (#650) and so broke `==`, map keys and `comparable` type arguments for
the type, while its CHANGELOG entry called the field additive. A break of that kind now fails the
test. To deduplicate findings, key on a struct of `Filename`, `LineNumber`, `Type` and `Text`.

## The files

| file | what it is |
|---|---|
| `pkg/<package>/api.txt` | the record: one sorted line per feature, written by `internal/apisnapshot` |
| `pkg/<package>/api_exceptions.txt` | recorded lines the package may no longer provide, each with its reason |
| `pkg/<package>/api_snapshot_test.go` | `TestExportedAPISnapshot`, which compares the package with its record |
| `internal/apisnapshot/` | the generator and the checks, with their own tests over fixture packages |

A line reads like `pkg github.com/awslabs/ferret-scan/v2/pkg/scan, func ScanText(context.Context,
string, TextOptions) (*Result, error)`. The package comment of `internal/apisnapshot` lists every
line form. The lines come from the compiler's export data (`go list -export`, read with
`go/importer`), so the snapshot is the API the compiler sees, and they are keyed by import path, so
two packages that declare the same name never hide each other's change.

The test runs under `go test ./...`, so on the three CI runners (Linux, macOS, Windows) and in
`make pr-checklist`. Nothing skips it. It needs the `go` command, which `go test` provides.

## When the test fails

**"the package provides N lines api.txt does not record yet".** You added API. If that is
intended, record it and commit the new lines with the change:

```sh
UPDATE_API=1 go test -run '^TestExportedAPISnapshot$' ./pkg/scan
```

A patch release may add API as well as a minor one; the test does not tell them apart.

**"the package no longer provides N lines of api.txt".** You removed or changed a feature, which
breaks a caller: a changed signature, field type or constant value is the old line removed and the
new one added. Restore it. A struct that lost its `comparable` line gained a field that cannot be
compared (a slice, a map or a function): carry the data behind a pointer or in a new type instead.
`UPDATE_API=1` refuses to drop or change a recorded line, leaves `api.txt` as it was and fails.

When the break was decided in an issue (as #211 decided to remove a check name in v2.2.0), keep the
line in `api.txt` and record the exception in the package's `api_exceptions.txt`, then call the
break out in the release notes:

```text
line: pkg github.com/awslabs/ferret-scan/v2/pkg/redact, checkname SOCIAL_MEDIA
reason: no in-memory validator can produce it, removed on purpose (#211)
```

The reason must name the issue or pull request (`#NNN`). Every exception in effect is printed on
every run (`go test -v` shows it).

**"stale exception".** The exception allows nothing: the package provides its line again, or
`api.txt` does not record it. Delete it.

**"api.txt was edited by hand".** The file is not one sorted line per feature. `UPDATE_API=1` puts
it back in order; it still refuses to drop a line.

**The generator refuses the package.** It does not render type parameters, type-set interfaces, an
exported field promoted through an unexported embedded struct, a package with no exported
identifier, or a package that compiles different files on different platforms (a build constraint
or a `_GOOS`/`_GOARCH` file name in a non-test file): any of these would make the record incomplete
or different on the three runners. Its error names the declaration or the file.

## A new importable package

`internal/apisnapshot`'s `TestEveryImportablePackageHasASnapshot` lists every package of the module
that is not a command, has non-test Go files and is not under `internal/`. Each one needs an
`api.txt` and a `TestExportedAPISnapshot` that calls `apisnapshot.CheckPackage`, or an entry with a
reason in that test's `scopeExclusions`. Today the scope is `pkg/scan`, `pkg/redact` and
`tests/helpers`, which is excluded as test support.

## What the test cannot see yet

The test compares the code with the `api.txt` in the same tree, so a pull request that deletes a
line from `api.txt` by hand passes it; review the diff of every `api.txt` (a `-` line is a break).
`TestCommittedSnapshotsKeepEveryReleasedLine` catches the deletion of a line released in v2.5.3 or
v2.8.0. Comparing with the pull request's base and with the previous release tag, and the release
workflow running the test before it publishes, are the next steps of #1127.

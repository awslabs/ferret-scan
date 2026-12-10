# Release snapshots

The API of `pkg/scan` and `pkg/redact` at six releases, written by this package's generator, so the
tests can check it against the two breaks that shipped before the snapshot existed (#1127) and check
that the committed `api.txt` files still hold every line of a release.

| file | what the tests read it for |
|---|---|
| `v2.4.4/pkg-scan.api.txt`, `v2.4.5/pkg-scan.api.txt` | patch v2.4.5 added `Finding.ClusterMembers []Finding` (#650) and so made `scan.Finding` non-comparable: the pair differs by exactly that removed `comparable` line and the added field |
| `v2.1.3/pkg-redact.api.txt`, `v2.2.0/pkg-redact.api.txt` | minor v2.2.0 removed `SOCIAL_MEDIA` from `redact.ValidCheckNames()` on purpose (#211): the pair differs by exactly that removed `checkname` line |
| `v2.5.3/*.api.txt`, `v2.8.0/*.api.txt` | every line of these two releases is still in `pkg/scan/api.txt` and `pkg/redact/api.txt` |

`v2.5.3/pkg-scan.api.txt` is identical to `v2.4.5/pkg-scan.api.txt`, and `v2.5.3/pkg-redact.api.txt`
to `v2.2.0/pkg-redact.api.txt`: no API change between those releases.

How they were made: each tag was extracted with `git archive <tag>`; the non-test files of
`internal/apisnapshot` and a ten-line `main` were copied into the extracted tree; the `main` called
`apisnapshot.Generate(apisnapshot.Options{Dir: "pkg/scan"})` (and `pkg/redact`), added
`apisnapshot.CheckNameLines` of that tree's own `scan.CheckNames()` and `redact.ValidCheckNames()`,
and wrote `apisnapshot.FormatSnapshot` of the result. Each tree was built with its own `go.mod` and
Go 1.27.5. These files are history: nothing regenerates them, and a change to the line format means
rendering them again the same way.

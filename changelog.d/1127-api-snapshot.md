### 📚 Documentation

- **pkg/scan, pkg/redact (API compatibility):** `scan.Finding`'s doc now says that it is not
  comparable, and has not been since v2.4.5 ([#1127](https://github.com/awslabs/ferret-scan/issues/1127)):
  that patch added `Finding.ClusterMembers []Finding` (#650), which its release note called
  additive, and so `==` on a `scan.Finding`, a `scan.Finding` map key and a `comparable` type
  argument stopped compiling. Deduplicate on a struct of `Filename`, `LineNumber`, `Type` and
  `Text`. The exported API of both packages is now recorded in `pkg/scan/api.txt` (128 lines) and
  `pkg/redact/api.txt` (91 lines), check names included, and `TestExportedAPISnapshot` fails a
  change that removes or alters a recorded line; `docs/development/API_COMPATIBILITY.md` says what
  the v2 promise covers (signatures, fields, method sets, constant values, comparability, check
  names) and what it does not (behaviour, struct tags, field order).

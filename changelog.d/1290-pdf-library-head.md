### 🐛 Bug Fixes

- **pdf (library):** `github.com/ledongthuc/pdf` moves from its version of 2025-05-11 to its head of
  2026-12-09 (`5d80f2d4`), 61 commits. A document encrypted with RC4 whose pages the old version
  could not decrypt is now read: one of 264 public PDFs goes from 6 words to 183 and reports one
  more `DATE_OF_BIRTH` LOW finding. A document whose cross-reference data or object nesting the old
  version could not get through now ends as a normal run, with its text or with a note that it
  could not be read. The library's debug line (`DEBUG: ... Skip dict`), which went into
  `--preprocess-only` output, is no longer printed. The other 263 public PDFs give the same text
  and the same findings with every check
  ([#1290](https://github.com/awslabs/ferret-scan/pull/1290)).
  ⚠ A PDF that could not be decrypted before can now report findings it did not report.

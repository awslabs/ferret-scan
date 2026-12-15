### 🐛 Bug Fixes

- **rtf (routing):** an RTF file whose first 512 bytes hold a picture stored as raw bytes after
  `\binN` (a letterhead or a logo at the top) is now read. The text check judged those bytes and
  skipped the file as an unsupported type, with no finding and exit 0 under `--fail-on-incomplete`,
  or, with only a few raw bytes, refused it as text carrying NUL bytes; the RTF reader, which steps
  over the picture, never saw it. A file named `.rtf` whose first bytes carry the RTF signature
  `{\rtf` now goes to the reader whatever follows, with preprocessors on or off. Public corpus: 2 of
  its 17 RTF files change (one was skipped and one refused; both are now read, with no finding), the
  other 15 give the same result. A file named `.rtf` without the signature is judged by its bytes as
  before, except that one whose bytes are not text (a JPEG, a zip, random bytes) is reported as not
  examined, `cannot parse`, instead of skipped, and an `.rtf` over the 100 MB limit is reported as
  `file too large to scan` whatever its first bytes hold. The RTF reader now also says so when a
  group it skips, such as a picture, is still open at the end of the file, which a wrong `\binN`
  count can leave behind, instead of leaving the rest of the document unread without a word
  ([#1252](https://github.com/awslabs/ferret-scan/issues/1252)).
  ⚠ A run over a tree that holds binary files named `.rtf` now exits 3 under `--fail-on-incomplete`
  where it exited 0 (the Python package's `scan_file`, which always passes that flag, raises
  `IncompleteScanError` for one), and an RTF file that was skipped can now report findings that fail
  a hook or a build: ferret-scan run with the published hook's arguments exits 1 on such a file with
  an SSN where it exited 0.

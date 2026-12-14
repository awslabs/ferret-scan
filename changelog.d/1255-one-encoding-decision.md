### 🐛 Bug Fixes

- **encoding (UTF-8 with a stray byte):** a UTF-8 text file with a few bytes that are not valid
  UTF-8 is now read as UTF-8, each such byte as one U+FFFD, instead of as a single-byte file
  ([#1255](https://github.com/awslabs/ferret-scan/issues/1255)). One byte anywhere but in the last
  three made the whole file read byte for byte, so every multi-byte character became two or three:
  an SSN written with en dashes or in fullwidth digits went from `SSN 100` to no finding and
  ferret-scan run with the published hook's arguments from exit 1 to exit 0, and a name written with
  accents became an `INTELLECTUAL_PROPERTY` finding at 70. Content is UTF-8 when it holds at least
  as many well-formed multi-byte characters as bytes that belong to none (a character cut at the
  very end does not count); the eleven corpus text files that are not valid UTF-8 hold none, 1
  against 1,013, or 14 against 107, and are read as before with the same findings. A file, standard
  input, `--web`, `pkg/scan.ScanText` and `pkg/redact` make this one decision, so they report the
  same findings for the same bytes: `ScanText` handed the bytes over as they were (a finding's
  `Text` could hold one, and a key holding one went unreported) and `pkg/redact` wrote one U+FFFD
  for each run. The 512-byte sniff that decides whether a file with no known extension is text uses
  the same rule, so a Chinese or Russian UTF-8 file with one stray byte in it is no longer skipped
  as binary.
  ⚠ Such files can now report, and block a commit on, values they did not before: of the 13
  placements of a stray byte measured in #1255, 12 now report the SSN and exit 1, where 8 did.
  ⚠ Text that is mostly single-byte stays single-byte, so `pkg/redact` and `ScanText` now read a
  short text with more damaged bytes than multi-byte characters byte for byte, as the CLI always
  did, and a single-byte file that holds at least as many accidental UTF-8 runs (`Ã©` typed in
  Latin-1) as other bytes above 127 is read as UTF-8, its own accented letters becoming U+FFFD.
- **redaction (encoding of the copy):** the redacted copy of a text file is written in the encoding
  the scan read the file in, with each byte that is not valid UTF-8 written back where it was, so
  the copy differs from the original in the masked values only
  ([#1254](https://github.com/awslabs/ferret-scan/issues/1254)). The writer decided the encoding
  again on the file's first 512 bytes: a Latin-1 or Windows-1252 file whose first 512 bytes are
  ASCII came back as UTF-8, its bytes above 127 doubled (6 of the 8 public corpus text files that
  are not valid UTF-8 and get a copy), and a UTF-8 file with one bad byte after them came back with
  every non-ASCII character encoded twice, both at exit 0 with no note. A file and the redacted
  stream of `--stdin` keep such bytes: every byte outside a masked value comes back as it went in.
  The two library entries now return valid UTF-8 for every input: `pkg/redact` always did (one
  U+FFFD for a run of such bytes), while `pkg/scan.RedactText` handed the input's own bytes back with
  its values masked, and the context fields of a `ScanText` finding could hold them. What they
  return is the text as the checks read it, with its values masked. A single-byte text (Latin-1,
  Windows-1252) comes back as its letters, not as U+FFFD, and in any other text each byte that is
  not valid UTF-8 is one U+FFFD (a run of three is three, where `pkg/redact` wrote one for the run).
  A caller who needs its own bytes back has them, and can mask them at the findings it holds, or
  redact a file or standard input with the CLI.
  ⚠ A program that reads a Latin-1 file, calls `ScanText` and `pkg/scan.RedactText` and writes the
  result back now gets a UTF-8 file, and a stray byte comes back as U+FFFD (three bytes) where it
  came back as the byte; the name in that file is now found and masked. A byte order mark in front
  of text that is not valid UTF-8 is dropped, as `pkg/redact` always did. To get a file back byte
  for byte, redact it with the CLI (`--file` or `--stdin`), which writes every byte outside a masked
  value back as it came in.

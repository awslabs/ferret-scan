# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<a name="unreleased"></a>
> **Note on v1.7.0 → v2.5.1:** the 27 releases in that range were folded into `[Unreleased]` before
> release-time promotion existed ([#647](https://github.com/awslabs/ferret-scan/issues/647)); their
> per-version breakdown lives in the [GitHub release notes](https://github.com/awslabs/ferret-scan/releases).
> Nothing here maps a bullet to its tag, and a half-accurate backfill would read as authoritative, so
> none was attempted. Promotion is automatic from the next release onward.

## [Unreleased]

Entries for the next release live as one file per pull request in [`changelog.d/`](changelog.d/)
and become a dated section below this heading when the release tag is pushed;
`make changelog-preview` shows that section now. Nothing else goes under this heading.

## [v2.9.1] - 2026-12-16

### 🐛 Bug Fixes

- **pdf (text):** a PDF that sets the gaps between its words as moves of the pen, as TeX and many
  other typesetters do, now extracts those gaps as spaces and its line moves as newlines, so the
  values on its pages are found ([#1113](https://github.com/awslabs/ferret-scan/issues/1113)). The
  text used to come out as one run of words with no space between them: the issue's page of five
  values set that way reported nothing, and exited 0 with `--enable-redaction` and
  `--fail-on-incomplete`, where the same page with spaces reports 6 findings. It now reports the
  same 6 and exits 3. A gap of 0.15 em or more inside a `TJ` array becomes one space. A run of text
  drawn higher or lower than the run before it by less than half the font size (a superscript, a
  footnote mark raised with a move or with `Ts`, a value drawn as a run of its own a little apart
  from its label) stays on the line, after one space; half the font size or more, another writing
  direction, and `T*`, `'` and `"` start a new line, after one newline. Runs at most 0.05 apart stay
  on one baseline with nothing between them; the 0.05 is in the page's text space units, not in em
  (0.05 em when the font size is set in the text matrix, 0.05 pt when it is set with the font). A
  separator is added only where the page's own text has no white space, and the text keeps the order
  the page draws it in. Of the 61 public corpus PDFs, 17 extract differently: three TeX documents,
  two of which came out with under 1% white space and now have 15% and 17%, and 12 Acrobat Distiller
  or Adobe PDF Library files whose table cells and line ends ran together, among others.
  LibreOffice, OpenOffice, Microsoft Office, Chrome, Quartz and TCPDF files extract byte for byte as
  before, and across 560 PDFs (that corpus, pdfcpu's test files and six others) 50 extract
  differently. The 61 report 691 findings instead of 610. Counted by file, type and matched text,
  129 are new (55 HIGH, 27 of them trademark lines now matched without the word glued in front) and
  48 are gone: false matches of glued text, such as an SSN read across two years of a table, glued
  forms of a value now reported on its own, and two false matches that are no longer reported. Not
  in this release: a word placed on exactly the same baseline by its own position move still runs
  into the next one (it needs the font's letter widths), and a page extracted without word
  separation is not yet disclosed.
  ⚠ A PDF whose text changes can report findings it did not report before, and a finding never
  reported before can trip a gate on findings. Run directly on the 61 public PDFs with the published
  hook's arguments (`--pre-commit-mode --profile precommit --respect-gitignore`) or with
  `--pre-commit-mode --checks SSN`, ferret-scan stops blocking one file (that false SSN); with
  `--pre-commit-mode --checks PERSON_NAME` it newly blocks two, and with
  `--pre-commit-mode --checks EMAIL` one. The hook as published does not pass `.pdf` files to the
  scanner, because its `files` pattern lists only source and text extensions
  ([#1256](https://github.com/awslabs/ferret-scan/issues/1256)), so a repository sees these changes
  only where its own pre-commit configuration passes PDFs to ferret-scan. A value that sat in a long
  glued line can now be on a line of its own, and a check that scores a finding by the words on its
  line then sees fewer of them: on the 61, one PERSON_NAME moves from HIGH to MEDIUM and two from
  MEDIUM to LOW. By design, a value drawn half the font size or more above or below its label is on
  the next line too, and a check that reads the label on the value's own line then scores it lower.
  On a page whose value is drawn 0.51 em above its label, or raised 0.6 em with `Ts`, the SSN used
  to be reported at confidence 100 and is now reported at 60, and ferret-scan run with the published
  hook's arguments exits 0 on it instead of 1. A suppression rule written for a finding in such a
  PDF stops matching, because a rule's hash covers the finding's line number, its line and the text
  around it, and the finding is reported again. The run names those rules in its note that enabled
  rules `matched no finding`, and counts them in `stats.suppression_rules_unmatched`;
  `--generate-suppressions` re-anchors the ones whose finding only moved (42 of the 51 rules of one
  affected public PDF).
- **redaction (values left in cleartext):** a file that could not be redacted now counts the
  findings of its parts as values left in cleartext, under `VALUES LEFT IN CLEARTEXT`, in
  `unredacted[].reported_values` and in `stats.values_not_redacted`: a picture a PDF stores, and a
  picture or an attached document of an Office file the redactor refused
  ([#1197](https://github.com/awslabs/ferret-scan/issues/1197)). The count matched findings to
  files by path, and a part finding is attributed `file.pdf -> page1-Im1.jpg`, so a PDF whose only
  finding was in one of its pictures was left out of the section, and `--fail-on-incomplete` exited
  0 while stderr said the values remained in cleartext. Measured with `--enable-redaction` under all
  three strategies: a PDF whose picture holds a GPS position, and a `.docx` whose attached PDF does,
  each go from no entry and exit 0 under `--fail-on-incomplete` to one entry with 1 value and exit
  3; a `.docx` refused for its attached PDF, with two of its three findings in its picture, goes
  from 1 value to 3. A part finding names only its file's base name, so a part finding of either of
  two refused files with one base name in two folders is counted for both. ⚠ A run with
  `--enable-redaction --fail-on-incomplete` can now exit 3 where it exited 0, and the count of
  values left in cleartext can grow.
- **output (columns):** a finding of the `DATE_OF_BIRTH`, `PHONE`, `SSN`, `IP_ADDRESS`,
  `BANK_ACCOUNT`, `VIN` or `MEDICAL_ID` check is now reported at the column of its own value when
  the same text occurs earlier on its line in a place the check rejects
  ([#1206](https://github.com/awslabs/ferret-scan/issues/1206)). The column came from searching the
  line for the finding's text, which finds the first copy, so a date of birth written after an IPv4
  address ending in the same three groups was reported inside the address; a bank account number, a
  routing number, a VIN or an NPI written after an ARN holding the same characters was reported
  inside the ARN; and an SSN or a phone number after a longer digit run holding its digits was
  reported inside that run. These checks now record the offset of the value they matched. Where the
  phone check reads the digits inside an ARN as a phone number, its finding now points at those
  digits, where it pointed at a later copy before. The columns in `json`, `yaml`, `csv`, `text` and
  `junit`, and the `sarif` region, move for those findings only: 2 of the 15,791 findings on the
  639-file public corpus, both `PHONE`. Findings, confidence, the pre-commit exit code, suppression
  hashes, SARIF fingerprints, `gitlab-sast` ids and redacted output are unchanged. The other checks,
  an SSN assembled from a glued digit run, and a value found only after a dash or a no-break space
  is normalized keep the searched column.
- **nationalid (Chile's RUN):** a number after a key that ends in `run` is no longer reported as
  `CL_RUT` ([#1219](https://github.com/awslabs/ferret-scan/issues/1219)). Every 8 or 9 digit number
  after `last_run:`, `dry_run=`, `test_run:`, a JSON `"last_run":` or `run:` was a `CL_RUT` finding:
  of 200 random nine-digit numbers per form, 22 HIGH (the ones whose last digit happens to pass the
  check digit) and 178 LOW, so a pre-commit hook that runs the `NATIONAL_ID` check failed on CI and
  job files (the published hook's built-in profile does not run that check). The label `run` now
  counts only as a word of its own, so a snake_case name ending in it (`last_run`, `LAST_RUN=`,
  `BUILD_RUN=`) names nothing, and in lower or mixed case only before a colon, `=`, `#` or an
  ordinal sign and a RUT written with its dots (`run: XX.XXX.XXX-D`). Those forms now report
  nothing, and so do date-stamped run ids (`run: YYYYMMDD-N`: 12 HIGH and 188 LOW of 200 before).
  `RUN` in capitals counts as before in every form (`RUN:` before a bare number still gives 22 HIGH
  and 178 LOW of 200), and so do `RUT`, `rut` and the long forms; their confidence and suppression
  hashes do not change. No longer reported: a RUT after a lower-case `run` with only its dash
  (`run: XXXXXXXX-D`), a RUT after a key that ends in `run`, and a lower-case `run:` before a bare
  digit run; a redacted copy now leaves those in cleartext. `sin` is unchanged. On the public
  corpus (639 files, 542.6 MB) no finding is new, lost or changed, and the Go 1.27.5 source tree
  reports no `NATIONAL_ID` finding before or after.
- **social media (help):** the configuration block that `ferret-scan --help SOCIAL_MEDIA` prints now
  loads and detects. Copied into a file, the old block failed to load (`yaml: line 5: found unknown
  escape character`: 19 of its values held a single backslash), and with that repaired its nine
  `<platform>_patterns` keys were each ignored as an unknown config key, so it found nothing. The new
  block lists each platform under `platform_patterns`, the key the validator reads: `--check-config`
  says `config check: OK`, and on 88 lines holding 30 synthetic profile URLs of the nine platforms it
  lists, each URL is reported once, as its platform. It leaves out what reports one URL twice: a
  second pattern for the URL without its protocol
  ([#1227](https://github.com/awslabs/ferret-scan/issues/1227)), a second Facebook pattern for
  `profile.php?id=` URLs, and the bare `@handle` pattern, which also claimed the `@name` of every
  YouTube and TikTok profile URL. Its Instagram and TikTok patterns no longer require a trailing
  slash, and it no longer sets keyword lists, which replace the built-in ones. The help no longer says
  that the validator has sensible defaults and works without configuration: it ships no patterns and
  reports nothing without them. Under `--debug`, the example that printed `linkedin_patterns:` and its
  siblings under `platform_patterns` (it loads, but no platform keyword then applies) is replaced by a
  pointer to `--help SOCIAL_MEDIA` and `--check-config`. No finding, confidence or suppression hash
  changes ([#1226](https://github.com/awslabs/ferret-scan/issues/1226)).
- **otp (recovery codes):** a hyphenated piece of an e-mail address is no longer reported as
  `RECOVERY_CODES` ([#1229](https://github.com/awslabs/ferret-scan/issues/1229)). On a line that names
  backup, recovery, emergency, 2fa or mfa, the local part and a domain label of one address each
  matched the recovery-code pattern when they held a digit or were upper case, and both were reported
  next to the address. The address is still reported once, by the `EMAIL` check, at its own
  confidence, and a code written next to an address is unchanged. The check reads the bytes of the
  line (a local part, one `@` and a dotted domain), so `--checks OTP` alone gives the same answer. On
  the issue's five-line reproduction this removes the 6 pieces (all LOW) and keeps the 6 e-mail
  findings. On the private test corpus (77,471 findings, scanned with `main` at f8edf75b) it removes
  150 findings, 113 LOW, 34 MEDIUM and 3 HIGH, and changes no other: all 150 are the tag of a plus
  address, such as `abc12-reports` in `name+abc12-reports@…`. The Go source tree (11,339 files)
  reports the same 727 findings before and after.
  ⚠ A pre-commit hook that runs the `OTP` check stops blocking a line whose address pieces were its
  only HIGH findings. The published hook's built-in profile does not run `OTP`, so it is unaffected.
  When the local part and the first domain label are each three groups of four letters, on a line
  that names MFA, two-factor and a recovery code, both pieces scored 100 HIGH while the address
  scored 53 LOW, and such a hook exited 1; it now reports the address alone and exits 0. With
  `format_preserving` redaction the domain label such a piece covered is no longer masked, as no
  other address's label is, and under `--checks OTP` alone the address is left as it was, since an
  address is the `EMAIL` check's.
  A `+` or a `%` ends the local part, so a code joined to an address by `+` or `%20` in URL-encoded
  text is still reported, and a code-shaped mailbox name before a `+` is reported as before.
- **sarif, gitlab-sast (long-line snippet):** with `--show-match`, the snippet of a line longer than
  1,024 bytes is now centred on the finding's own column, so a value that appears more than once on
  the line shows each finding its own occurrence
  ([#1230](https://github.com/awslabs/ferret-scan/issues/1230)). The window was placed by searching
  the line for the value, which finds the first occurrence: in a one-line 2,488-byte JSON file
  holding one address at bytes 107 and 2,302, both SARIF snippets and both gitlab-sast context
  windows were bytes 1 to 1,024, and the second address was in neither. The second now shows the
  last 1,024 bytes, which hold it. The SARIF `region.snippet` and `contextRegion` and the
  gitlab-sast `**Context:**` block move together; the 1,024-byte cap, the `...` markers, lines
  within the cap, a finding at its value's first occurrence and every gitlab-sast `id` stay as they
  were. On the public corpus (15,791 findings) 3 snippets moved, and one of them did not hold its
  finding before.
- **sarif (column unit):** every SARIF run now declares `"columnKind": "utf16CodeUnits"`, and each
  region's `startColumn` and `endColumn` count UTF-16 code units of the finding's line
  ([#1230](https://github.com/awslabs/ferret-scan/issues/1230)). They were UTF-8 byte columns with
  no `columnKind`, which SARIF 2.1.0 §3.14.27 requires and which has no byte unit, so a viewer
  marked the wrong characters when a non-ASCII character came before a finding: after
  `Ansprechpartnerin für Rückfragen – Büro München: ` an address starts at character 50, and the
  region said 56. On the public corpus (639 files, 15,791 findings) 217 regions changed, 121 start
  columns and 96 end columns after non-ASCII text inside the finding; read in UTF-16, every one of
  them pointed elsewhere before (175 at other text, 41 past the end of the line, 1 at another copy
  of the value), and every region now names its finding's text. All other regions are byte for
  byte the same. UTF-16 rather than code points because GitHub code scanning does not read
  `columnKind` and its own analyzer, CodeQL, writes `utf16CodeUnits`; the two units differ only
  after a character outside the Basic Multilingual Plane, such as an emoji. A span that cannot be
  converted (no line, or a column outside the line or inside a character) is written without
  columns, which SARIF reads as the whole line. Each byte that is not valid UTF-8 counts as one
  column, as the report's snippet shows one U+FFFD for it. json, yaml, csv, text and junit still
  print byte columns, so their columns and SARIF's now differ on such lines.
- **normalized second pass (two spellings on one line):** a value written twice on one line, once in
  ASCII and once with a character the pass folds (an en dash, a non-breaking hyphen, a figure dash, a
  minus sign, a no-break space, a fullwidth digit, a zero-width space), is now two findings, and the
  redacted copy masks both under `simple`, `format_preserving` and `synthetic`
  ([#1241](https://github.com/awslabs/ferret-scan/issues/1241)). The pass counted the second spelling
  as a duplicate of the first because both fold to the same text, so only the ASCII copy was reported
  and the other stayed in cleartext in the redacted copy, with exit 0 under `--fail-on-incomplete`. A
  match of the pass is now a duplicate only when a first-pass finding is on the same bytes. The pass
  also placed a value on the first copy of its text on the line, so when that copy was the digits of a
  token the check rejects (the value's ASCII digits glued to another digit, then the value with en
  dashes), it reported and masked the digits inside the token and left the value: the finding is now
  the value's own copy, at its own column, and the token is left as it is. PHONE reports a number once
  per line, so a second spelling of a number it reported is now reported as a copy of that finding. A
  spelling glued to another token is still not reported, as in ASCII. On the public corpus (639 files,
  542.6 MB) no finding is new, lost or changed; on this repository's Go sources one finding is new, a
  fullwidth SSN in a test fixture beside its ASCII spellings, which the redacted copy had kept. With
  only SSN, one line of 8,000 values written with en dashes took 12.3 s and now takes 0.7 s; 1 MiB of
  documentation with one en dash is unchanged with every check (9.5 s CPU).
  ⚠ A line holding one value in two spellings now reports two findings, so a gate on findings counts
  one more and `--generate-suppressions` writes two rules for it. A rule written for the misplaced
  finding of the wrong-bytes form no longer matches, since that finding now names the value's bytes.
- **redaction (embedded parts):** a picture or an attached document inside an Office or OpenDocument
  file is no longer copied through unchanged when it stores a reported value in another form than
  the one the scan reports. The decision to leave a part alone searched the part's bytes for the
  reported text, so a GPS position (EXIF fractions, reported as decimal degrees), the UTF-16LE text
  of an attached `.doc`, `.xls` or `.ppt`, a deflated PNG `zTXt` or `iTXt` chunk, Latin-1 or
  percent-encoded PNG text, RTF escapes, a UTF-16 `.txt` or `.csv` attachment and a PDF inside an
  attached document were reported at 100, left in the copy at exit 0, and reported again by a scan
  of the copy. The container now also reads itself back through the scan's own reader, rewrites a
  part whose text there holds a reported value, and checks a rewritten part the same way; a picture
  that holds nothing reported still comes out byte for byte. Measured on 40 synthetic part kinds in
  `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods` and `.odp` under the three strategies: 25 kinds were
  left in the copy before and none are now. The 107 Office and OpenDocument files of the public
  corpus redact to the same outcome under every strategy, in 5.9 s instead of 5.7 s; a document with
  200 plain pictures and one finding in its body takes 1.16 s of CPU instead of 0.98 s
  ([#1251](https://github.com/awslabs/ferret-scan/issues/1251)).
  ⚠ A document is now refused instead of written when such a part cannot be rewritten: a TIFF
  picture that holds a position, a legacy attachment whose value is UTF-16LE under `synthetic`, a
  PDF inside an attached document. No copy is written and the file is named under
  `redaction incomplete`; none of the 107 public files is.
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
- **metadata (blank fields):** a metadata field that holds no value is no longer reported. A field
  is blank when nothing but white space and ASCII quote marks follows its `:` or `=`: one space, a
  tab, a no-break space, an ideographic space, `""`, `''` or `" "`. Before, such a field was
  reported with its label as the text, and the label collected the field's boost: a Word file whose
  Manager property held one space gave `MANAGER_INFO` 100 HIGH `Manager:`, while the same property
  holding a name gives 65 MEDIUM, so a hook that runs the METADATA check blocked the empty file,
  passed the full one, and a redacted copy of the empty file reported the same findings again
  ([#1253](https://github.com/awslabs/ferret-scan/issues/1253)). Measured sources: Office
  properties (`.docx`, `.xlsx`), MP3 and WAV tags, PNG text chunks, Exif fields (reported with a
  blank text), any field holding `""`, and the text of a legacy `.doc` or `.ppt`, where a form line
  such as `Reviewer's Comments:` was reported at 100 HIGH. A placeholder (`-`, `N/A`, `none`,
  `unknown`) and a zero-width character are values and are reported as before, and so is a line
  with no separator, which is all value. Measured on the 639-file public corpus: 27 findings in 12
  files are gone, 9 of them HIGH, each a field with nothing after its separator; the other 1,565
  METADATA findings keep their type, text and confidence, and nothing is new. The published
  pre-commit hook does not run METADATA and is not affected. **Suppression hashes:** no finding gets
  a new text or hash. A rule written for one of the findings that are gone matches nothing, and a
  run with every check names it in the `matched no finding` note.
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
- **pre-commit (published hook):** the hook is handed every staged text file, whatever its name
  (`types: [text]`), instead of only files with one of 31 extensions
  ([#1256](https://github.com/awslabs/ferret-scan/issues/1256)). `.env`, key files with no extension
  (`id_rsa`), `.pem`, `.key`, `.tfvars`, `.tf`, `.properties`, `.ini`, `.conf`, `.toml`, `.csv`,
  `.log`, `.html`, `Dockerfile`, `Makefile`, `.ipynb` and the like never reached the scanner, and
  the hook reported Passed. Its arguments now end with `--`, so a staged file whose name starts
  with a dash is read as a file name; it used to exit 2 and block the commit. Documents, pictures,
  audio and video are not handed over yet: the time the scanner needs to read a PDF at commit time
  is not bounded yet, so PDFs follow in a second step, once reading one has a bound, and Office and
  OpenDocument files, which can carry other documents inside them, follow in the same step.
  ⚠ A configuration that sets its own `files` pattern keeps it, and `types: [text]` now applies
  with it. If that pattern names documents (`files: '\.(pdf|docx)$'`), the hook is no longer
  handed them after the upgrade, and a commit of a PDF it used to block goes through: add
  `types: [file]` next to the pattern to keep handing them over.
  ⚠ A commit that passed can now be blocked by a finding in a file the hook did not see before.
  Measured with real commits through pre-commit, one hook process at a time: the first commit of
  the Go 1.27.5 source tree hands 9,354 names instead of 7,561 and takes 50.7 s instead of 47.4 s,
  and 85 more files would block it (31 `.pem`, 11 `.s`, 9 `.patch`); caddy hands 581 instead of 297
  (4.9 s instead of 4.3 s, 12 more files would block, among them two test private keys);
  terraform-aws-eks 182 instead of 62 (1.3 s instead of 1.1 s, 3 more); the Python Data Science
  Handbook 188 instead of 16 (42.5 s instead of 0.4 s, 11 more: notebooks, two `.csv`, a
  `Makefile`). A notebook whose cells hold pictures is the slowest kind: 21 s for one 2.1 MB
  notebook. A commit of four changed files takes 0.7 s or less in all four trees, as before.
- **redaction (Office custom properties):** a custom document property of a `.docx`, `.xlsx` or
  `.pptx` is now reported as the value Office shows and removed from the redacted copy. A property
  whose name holds a colon (`Records:Owner`) was reported as `Owner: <value>`, a value written with
  `&`, `<`, a character reference or a CDATA section was reported in its stored spelling
  (`Okonkwo &amp; Brandt`), and a value of 989 bytes or more was not read at all. Each was left in
  the copy at exit 0, with `--fail-on-incomplete` and under all three strategies, and a scan of the
  copy reported it again. The reader now decodes the value and reads it whole, a colon in the name
  is shown as `꞉` (U+A789) so the value stays the value, and a custom property finding whose text
  the property part does not hold refuses the document instead of being written past. The 357
  files with findings of the public corpus redact to the same 272 copies, byte for byte, under
  `simple` and `format_preserving` ([#1262](https://github.com/awslabs/ferret-scan/issues/1262)).
  ⚠ For such a property the reported text changes (`Owner: Tobias Achterberg` becomes
  `Tobias Achterberg`, `&amp;` becomes `&`), so a suppression rule written for it has to be
  regenerated. A long value is now scanned, so what it holds is reported: an SSN in a 989-byte
  property takes ferret-scan run with the published hook's arguments from exit 0 to exit 1. Each
  line of a multi-line value, and each element of a `vt:vector`, is now its own `CUSTOM_PROPERTY`
  finding.
- **secrets (unquoted value with `#`, `;` or `,`):** in a file whose unquoted right-hand side is a
  literal, an unquoted value now runs on through a `#`, `;` or `,` glued to more of it, or a run of
  them (`#;`, `,,`), at any position from its second byte, instead of ending there. Before, a `.env`
  password of 17 bytes with a `#` after its third byte, or after its seventh, reported nothing, and
  with the `#` after its tenth byte reported the first ten bytes, and the redacted copy kept the
  other seven while the run said it was complete. Now each reports the whole value, and the copy
  holds none of it under `simple`, `format_preserving` and `synthetic`. The files: `.env`, `.env.*`,
  `*.env`, `.envrc`, `.properties`, `.ini`, `.cfg`, `.conf`, `.cnf`, `.yaml` and `.yml` (all three
  bytes), and shell scripts, `Dockerfile` and `Containerfile` (`#` and `,`; a `;` there ends the
  command). A `;` or `,` before the next `key=` pair or a `$NAME` reference still ends the value, and
  so does one between two credentials of a list (`KEY=<v1>,<v2>`), which report what they did; a
  list of short identifiers (`sha256,pbkdf2,bcrypt`) is no new finding. A finding reported before
  keeps its type, its ceilings and at least its confidence; only its text and the span the redactor
  masks grow. A token another check types (GitHub, Stripe, Slack, a JWT, the AWS secret key) keeps
  its own span, so a tail glued to it stays in the copy as before, and a placeholder that was dropped
  stays dropped. Program text, JSON, markup, prose and input with no file name are unchanged
  ([#1268](https://github.com/awslabs/ferret-scan/issues/1268)).
  ⚠ A commit that passed the hook can now be blocked: by a password the scanner did not see before,
  or by one that was MEDIUM only because the piece before the glued byte was short and is HIGH as a
  whole (`Tr0ub4dor;3xyzQ` goes from 75 to 100). A finding whose reported text grows gets a new
  suppression hash: a rule written for the shorter text no longer matches it and has to be
  regenerated.
- **rtf (fields, text boxes, comments):** the RTF reader now reads the result of a field (the shown
  text of a hyperlink, a mail-merge value, what was typed into a Word form field), the text of a text
  box (`\shptxt`) and the text of a comment (`\*\annotation`), as the `.docx` reader reads them. All
  three were dropped, so a Social Security number typed into a form field, merged into a letter or
  written in a text box or a comment gave `SSN` 100 HIGH in the `.docx` and no finding in the `.rtf`,
  and an e-mail address typed in Word, which Word turns into a hyperlink, was never reported. The
  result of a generated field (`PAGE`, `NUMPAGES`, `SECTIONPAGES`, `PAGEREF`, `DATE`, `TIME`,
  `CREATEDATE`, `SAVEDATE`, `PRINTDATE`, `EDITTIME`, `TOC`) is still not read, since a table of
  contents repeats the headings of the body, and neither are a field's instruction, the shape
  properties and the Word 95 copy of a text box, which would report its text twice. The text of a
  text box and of a comment is set off from the text around it by a line break. Public corpus, 17 RTF
  files: no finding added, lost or moved, and no suppression rule changes. 588 RTF files from the
  LibreOffice, Tika and pandoc test suites: 2 findings added (`PERSON_NAME` 92 HIGH and
  `DATE_OF_BIRTH` 5 LOW, both in a field result) and 3 moved to another line in 2 files, so 5
  suppression rules there stop matching and 7 new ones are generated
  ([#1270](https://github.com/awslabs/ferret-scan/issues/1270), steps 1 to 4; the document
  properties are step 5).
  ⚠ An RTF file can now report values it did not: ferret-scan run with the published hook's arguments
  exits 1 on a file whose SSN is in a field result, a text box or a comment, where it exited 0.
  Regenerate the suppression rules for findings in RTF files that hold such text
  (`--generate-suppressions`), since their line numbers change.
- **rtf (redaction):** a redacted RTF copy is now refused when it still holds a reported value in any
  group. The check of the copy read only what the scan reads, so a value reported in the body and
  written again somewhere else was left in the copy, which was written at exit 0: a name with a
  letter outside ASCII (`Jos\'e9`) in the author and last editor of the properties, a repeat written
  in two formatting runs in a text box or a comment (now redacted, since that text is read), the Word
  95 copy of a text box, a style name, or the target of a `mailto:` link that writes `@` as `%40`.
  The check now also reads every group except pictures, embedded objects and other hex or binary
  data, field instructions included, and reads percent-escapes in them. Such a copy is not written;
  the run says which type is left, as it does for any value the redactor cannot remove, and exits 3
  under `--fail-on-incomplete`. In the issue's files, `repeat.rtf` and `letter.rtf` now get a copy
  without the number with every strategy, and `author.rtf` is refused, where all three were written
  with a value in them.
  ⚠ A run that wrote such a copy now writes none and says so. Public corpus and test-suite files:
  no copy that was written is refused.
- **redaction (Office):** a value that a `.docx`, `.pptx` or `.xlsx` stores across two text runs is
  now removed from the redacted copy also when the redactor's own reading of the text sees it whole:
  when the run boundary is next to a space, when the value is in a header, a footer, a footnote or
  another part after the first text part, or when the same value is also written whole in that part.
  Such a document was refused (`still present in the document's own parts`, exit 3 under
  `--fail-on-incomplete`), or, when a shorter reported value such as the author's first name sat
  inside one of the runs, a copy was written at exit 0 that kept the rest of the value (the surname),
  under all three strategies; an OpenDocument text got the same partial copy. On 1,548 public Word
  documents, 10 of the 34 refused with those words now get a copy and 1 is refused for another value
  instead; of the 1,403 copies written before, one changes (it no longer keeps two letters of a
  value) and the others are byte for byte the same. The public corpus gives the same 272 copies, one
  of which, a presentation, no longer keeps a surname
  ([#1274](https://github.com/awslabs/ferret-scan/issues/1274)). Under `format_preserving`, such a
  value in a slide or an OpenDocument file that was already removed now has its mask whole in the
  first run instead of cut at the run boundary, as a split value in a Word file already had.
- **rtf (characters):** the RTF reader now reads the characters an RTF file writes as control words,
  control symbols and `\'hh` bytes, as the `.docx` and `.txt` readers read them: typographic dashes,
  quotes and the bullet (`\emdash`, `\endash`, `\bullet`, `\lquote`, `\rquote`, `\ldblquote`,
  `\rdblquote`) as those characters, `\~` and the em, en and quarter-em spaces as a space, `\_` as a
  non-breaking hyphen, and `\tab` as a tab instead of a line break. They were deleted, so a value
  beside one joined the next word (an SSN followed by `\emdash on file` gave no finding where the
  `.docx` and `.txt` twins gave `SSN` 100 HIGH), and a label and its value typed with a tab between
  them landed on two lines (`SSN` 60 MEDIUM and `DATE_OF_BIRTH` 5 LOW instead of 100 and 90 HIGH). A
  `\'hh` byte, and a byte above 0x7F written as itself, now reads in the code page of its font
  (`\fcharsetN` or `\cpgN` in the font table) or of the document (`\ansicpgN`), else 1252, instead of
  as Latin-1, so `\'96` is an en dash and `\'99` a trademark sign; the four double-byte code pages
  keep a lead byte and its trail byte together and read the pair as U+FFFD. `\ucN` now ends with its
  group, and a `\uN` escape's fallback is redacted with it. A value that holds one of these
  characters, a tab included (a first name, `\tab` and a last name are one `PERSON_NAME`, as in the
  `.docx` and `.txt` twins), is redacted with it. Public corpus, 17 RTF files: no finding
  added or lost, but 58 of their 59 findings move to another line or column in the 4 files that hold
  tabs, so 58 of the 59 suppression rules generated for them stop matching. 588 RTF files from the
  LibreOffice, Tika and pandoc test suites: 4 `INTELLECTUAL_PROPERTY` HIGH added (a `\'99`), 2
  `PERSON_NAME` MEDIUM gone (a Cyrillic company name that was read as Latin-1 letters), 2 `PHONE`
  findings from 70 to 85, both MEDIUM, and 8 moved
  ([#1276](https://github.com/awslabs/ferret-scan/issues/1276)).
  ⚠ An RTF file can now report values it did not, and higher: ferret-scan run with the published
  hook's arguments exits 1 on such a file with an SSN beside a tab, a dash or a bullet where it exited
  0. Regenerate the suppression rules for findings in RTF files that hold tabs
  (`--generate-suppressions`), since their line numbers change.
- **rtf (unclosed groups):** a group the RTF reader skips (the font table, the document properties, a
  picture) whose `}` is missing no longer takes the rest of the document with it. Such a file ends
  with a group open, and a paragraph mark inside a group that cannot hold one shows where the group
  was meant to end, so the reader now reads on from there; a hex escape cut to one digit no longer
  swallows the `}` after it. One `}` deleted from the font table read 0 of a 32-word document, with
  the SSN unreported and exit 0 under `--fail-on-incomplete`; it now reads all 32 words and reports
  the SSN. A file that ends inside a group, cut short or missing a `}`, is now reported as not fully
  examined (coverage cut short) with a note that says so. Public corpus: 0 of the 17 RTF files get
  the note; of the 588 test-suite files, 1 gets it that did not (a `\bin10` whose ten bytes include
  the picture's closing brace) ([#1264](https://github.com/awslabs/ferret-scan/issues/1264)).
  ⚠ A run over such a file now exits 3 under `--fail-on-incomplete` where it exited 0, and the
  Python package's `scan_file`, which always passes that flag, raises `IncompleteScanError` for it.
- **redaction (Excel):** a value the scanner reads across the cells of a worksheet, such as a first
  name in one column and a last name in the next (`Margaret<TAB>Thompson`), a house number and its
  street, or a copyright notice read together with the next cell, is now removed from
  `xl/sharedStrings.xml` of the redacted copy too. The redactor masked the cells and left the
  original text in the shared string they had pointed to, in a copy written at exit 0 under every
  strategy, with nothing on stderr, and a scan of the copy reported nothing. A shared string that no
  cell points to after the redaction now takes the text its cell was given; the entry stays, so no
  cell index changes, and a shared string that another cell still shows keeps its text. On the public
  corpus one of 22 workbooks (`poi--Tables.xlsx`) changes, from two reported values left in
  `xl/sharedStrings.xml` to none, and the other 271 copies are byte for byte the same
  ([#1277](https://github.com/awslabs/ferret-scan/issues/1277)).
  ⚠️ A workbook in which cells were rewritten across a boundary and another sheet cannot be parsed
  is now refused (`could not locate ... reported value(s)`) where a copy that kept the text was
  written before.
- **Word reader:** a Word document is now read the way Word shows it. (1) The position and size
  numbers of a floating picture or text box (`wp:posOffset`, `wp14:pctWidth`, `wp14:pctHeight`, the
  alignment words, the link details of an embedded object) are no longer read as text. They stood
  in front of the first word of the paragraph the drawing was anchored in, so an SSN, a card number
  or an address that started or ended the paragraph was not reported (the hook's arguments exited 0
  where the same paragraph with the picture inline exits 1), and the numbers themselves were reported
  as cards or phone numbers, which made the redaction of the document refuse. Only the text
  elements are read (`w:t`, `w:delText`, the field instructions, and the text of equations and
  shapes), and a space stands where a drawing, a picture or an embedded object stood
  ([#1278](https://github.com/awslabs/ferret-scan/issues/1278)). (2) A spelling or grammar mark
  (`w:proofErr`), a raised or lowered run (`w:position`), an editable range, a content control's
  placeholder and a positional tab no longer end the line: only `w:p` is a paragraph, and `w:ptab`
  is a tab. A surname that Word flagged as misspelled is read with its first name again, and an SSN
  whose label was flagged is HIGH instead of MEDIUM
  ([#1279](https://github.com/awslabs/ferret-scan/issues/1279)). On 1,548 public Word documents: 41
  findings are lost in 26 files (33 of them numbers of drawings, 7 names and one date), 19 are added
  in 5 files, 5 move to a higher band, and 22 of the 34 files whose redaction was refused with "still
  present in the document's own parts" now get a copy; the 1,408 copies that were written before are
  the same bytes, and 5 differ because their findings changed. The public corpus changes in one
  finding, which is on another line.
  ⚠ Findings in Word documents with paragraph properties or drawings move to another line (622
  findings in 82 files of the sample), so their suppression rules no longer match once: regenerate
  them (677 of the sample's 7,185 rules, in 101 files). ⚠ A document whose body holds only a
  floating picture is now listed as "no body text" (74 more files of the sample): a plain scan
  still exits 0, `--fail-on-incomplete` exits 3 (it was 0), and the published hook's arguments
  still exit 0 and print the "not examined" note. ⚠ A name whose two words stand on the two sides
  of a drawing, an embedded object or a positional tab is now reported (it was not), and its
  redaction is refused with the words of a value across a boundary, as for a name across a tab.
  ⚠ A value with an inline picture inside it (`498-62-`, picture, `7315`) was reported and is not
  any more, because the picture now reads as a space; the hook's arguments go from exit 1 to 0 on
  that shape. Text that stood directly in a run outside `w:t`, and the tail of a picture's
  alternative text after a `>`, were read by accident and are not any more. A value split by a
  spelling mark is reported and its copy is written clean.
- **secrets (a password after `export`, `ENV` or `ARG`, in a list item or under a dotted key):** a
  password written `export DB_PASSWORD=<pw>`, `declare -x`, `typeset`, `readonly`, `local`, `set`
  (also `set "K=v"` in a batch file), `ENV` or `ARG`, as a YAML list item that holds a key
  (`- DB_PASSWORD=<pw>`), or under a key with a `.` or a `-` (`spring.datasource.password=<pw>`,
  `db-password: <pw>`) is now 100 HIGH, as the same value after `DB_PASSWORD=` in a short `.env` is.
  Before, it was 85 MEDIUM wherever the file's other lines were commands: the 15 points of a
  `Configuration` document are decided once per file from the share of its lines that start with
  `identifier=` or `identifier:`, and none of those forms does, so ferret-scan run with the published
  hook's arguments exited 0 on a `deploy.sh`, a Dockerfile, a batch file or a Spring file that held a
  password. The candidate's own line now adds the same 15 points when it is one of those forms, holds a
  secret keyword of its own, the document type added nothing, and the file has no programming-language
  extension (`.go`, `.py`, `.js`, `.java` and the others score as before). The prefix words are
  matched in lower case or upper case, with flags and several assignments (`ENV A=1 DB_PASSWORD=<pw>`);
  a plain `DB_PASSWORD=<pw>` among commands, a flag (`mysql --password=<pw>`), an assignment after a
  command, a commented line and a sentence are unchanged. The redacted copies, the suppression
  rules' hashes and every other check are unchanged. On 6,510 configuration files, scripts and
  Dockerfiles from 25 public repositories, 3 findings go from MEDIUM to HIGH (two Python lines of a
  Helm template and the literal default of a Spring `${NAME:default}` placeholder, none a live
  credential) and 2 findings that scored just under the reporting floor appear at MEDIUM.
  Part of [#1280](https://github.com/awslabs/ferret-scan/issues/1280); a plain `KEY=<value>` line in a
  script of commands (`DB_PASSWORD=<pw>` among `cd` and `./run`) stays 85 MEDIUM and is left to a
  second change.
  ⚠ A hook that runs the SECRETS check, and ferret-scan run with the published hook's arguments, now
  exit 1 on a line of these forms that they let through before. A suppression rule keeps matching: its
  hash does not include the confidence.
- **secrets (lists under a plural key):** every credential of a list under a plural key is now
  reported, as under the singular key. `API_KEYS=<k1>,<k2>`, `TOKENS=<k1>,<k2>,<k3>`,
  `PASSWORDS=<k1>;<k2>`, `JWT_SECRETS=<k1>,<k2>`, `api_keys: <k1>, <k2>` in YAML and INI, and the same
  lines in a `.txt`, a `.properties` file, a script or a Dockerfile reported `<k1>` alone. A JSON report
  counted one finding, and every redacted copy (`simple`, `format_preserving`, `synthetic`) kept the
  later keys in clear text while `--fail-on-incomplete` exited 0. Each member is now reported in the band
  of the first and masked in every copy. A list in the word of an expansion is read as for a singular
  key (#1282): `API_KEYS=${API_KEYS:-<k1>,<k2>}` reports `<k1>` and `<k2>` instead of `-<k1>`, and the
  copy keeps the operator and the brace. Lists under a singular key, bracketed collections and YAML
  block sequences report what they did. On 6,510 configuration files, scripts and Dockerfiles from 25
  public repositories and on the public corpus no finding changes
  ([#1281](https://github.com/awslabs/ferret-scan/issues/1281)).
  ⚠ A file with such a list now reports one finding per member, so a pipeline that counts findings
  sees more, and a hook that runs the SECRETS check can block on a later member where the first member
  is below the band it blocks on. A finding inside an expansion under a plural key gets a new text
  (`-<k1>` becomes `<k1>`), and with it a new suppression hash, so a rule written for it has to be
  regenerated.
- **secrets (`${NAME:-word}` expansions):** the name and `:` of an expansion are no longer read as a
  key and a delimiter, with the operator and the closing brace taken as part of the value. The word
  after the operator is judged as the value of a plain assignment instead, and reports what the same
  value after `KEY=` reports. A word that is a reference and nothing else
  (`${DB_PASSWORD:-$POSTGRES_PASSWORD}`, `${TOKEN:-$(read_token NAME)}`, `${A_PASSWORD:-${B_TOKEN}}`),
  a `:?` message (`${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set}`), a placeholder and a rooted path
  now report nothing, as `DB_PASSWORD=$POSTGRES_PASSWORD` does. Before, each was `API_KEY_OR_SECRET`,
  most at 100 HIGH, and the hook's arguments exited 1 on an `entrypoint.sh` or a `docker-compose.yml`
  that holds no credential. A literal word is reported as the word alone (`${DB_PASSWORD:-<pw>}`, the
  nested `${DB_PASSWORD:-${POSTGRES_PASSWORD:-<pw>}}`, Compose's `${DB_PASSWORD:-$$<pw>}`, Spring's
  `${DB_PASSWORD:<pw>}`), in the band it had. The mask then covers the word alone, and the redacted
  copy keeps the operator and every closing brace (`${DB_PASSWORD:-[API_KEY_OR_SECRET-REDACTED]}`),
  so the copy of a script still parses. A word that starts with a reference and goes on
  (`${ENV_NAME}<pw>`, `$(hostname)<pw>`, `${B:-<pw>}_dev`) keeps the reading it had. `$$` is Compose's
  literal dollar sign only in a configuration file (`.env`, YAML, properties, INI); in a shell script,
  a Dockerfile and a file whose name does not say, it is the process id
  (`${SESSION_TOKEN:-$$-$RANDOM-session}` stays 75 MEDIUM). On 6,510
  configuration files, scripts and Dockerfiles from 25 public repositories, 319 findings go (174
  HIGH, 145 MEDIUM, in 210 files), none of them a credential, and 70 files are no longer blocked by
  the hook's profile. One literal word goes (`-invalid}`: the word `invalid` is too short), and one
  Spring default that the brace had hidden is new at 85 MEDIUM, as its plain form reports
  ([#1282](https://github.com/awslabs/ferret-scan/issues/1282)).
  ⚠ A suppression rule written for a finding inside an expansion stops matching. A rule for a
  reference or a message is no longer needed. A rule for a literal word has to be regenerated,
  because the finding's text, and with it the rule's hash, is now the word without the operator and
  the brace. A literal word whose first `#`, `;` or `,` follows one to six bytes is now reported where
  `DB_PASSWORD=<v>` with the same value is (#1268: `.env`, `.yaml`, `.properties` and the other
  configuration files, and for `#` and `,` scripts and Dockerfiles), so a commit can be blocked that
  passed before. Two costs: the word of `:?` is a message and is never reported
  (`${DB_PASSWORD:?<pw>}` reports nothing), and a tail glued after the closing brace of a reported
  word (`${DB_PASSWORD:-<8 bytes>}<tail>`) stays in the redacted copy.
- **pdf (text):** the text reader now reads a page's content itself, with the streams of a
  `/Contents` array read as one stream, as the PDF standard defines them. A page that its producer
  divides between two streams inside an array, as some Adobe InDesign, Acrobat Distiller and
  QuarkXPress files are written, is now read with its text; the scan of a file with such a page did
  not finish. A string divided between two streams is read whole. Of 264 public PDFs (the 61 of the
  public corpus and 203 research papers) three papers have such a page and are now read, with
  11,250, 9,198 and 1,678 words; the other 261 extract byte for byte as before, and every check
  reports the same findings on the public corpus. The reader works to the limits listed in the
  extractor's README, among them 64 MiB of decoded content for one page, 32 MiB of text for one
  document, 4 MiB for one string and 524,288 values between two operators
  ([#1289](https://github.com/awslabs/ferret-scan/pull/1289)).
  ⚠ A page past one of these limits is reported as a page that could not be read, so
  `--fail-on-incomplete` exits 3 and none of its text is scanned as if it were complete, where a
  page that large was read before. None of the 264 public PDFs has one.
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
- **Word reader:** a manual line break (Shift+Enter, `w:br` of any type, and `w:cr`) now ends the
  line, in the body and in headers, footers, footnotes, endnotes and comments. The reader dropped it
  and glued the text on its two sides into one word, so a value that ended a line was read as the
  start of the next word and was not reported (an SSN line, a break and a second sentence gave
  nothing, and the same two lines as paragraphs give SSN 100 HIGH), an e-mail address was reported
  with the next word attached (BUSINESS 55 LOW instead of 100 HIGH), and an address block written
  with breaks was mostly lost. A redacted copy lost the word after the break too, and now keeps it.
  ferret-scan run with the published hook's arguments exits 1 instead of 0 on a document with an
  SSN, a card number or an e-mail address before a break
  ([#1293](https://github.com/awslabs/ferret-scan/issues/1293)). A paragraph's tab-stop list
  (`w:tabs`) is no longer read as tab characters: a paragraph with one stop started with two tabs,
  which made a serial number after a label read as SSN 70 MEDIUM instead of 30 LOW. On 1,548 public
  Word documents: 41 findings are new in 2 files (36 of them names written one per line), 4 are gone
  in 2 files (one is an e-mail address that was reported with the next word attached), 450 move to
  another line or column in 17 files, 14 serial numbers in one file go from SSN HIGH to LOW, and no
  file is newly refused for redaction (1,435 copies before and after, 2 of them differ). The
  public corpus changes in nothing.
  ⚠ Findings in a Word document with breaks or tab-stop lists move to another line, so their
  suppression rules no longer match once: regenerate them (440 of the sample's 7,163 rules, in 9
  files).
  ⚠ A name or a label whose neighbouring line stood on the same line before is read with less
  context: a label, a break and its value is two lines, as with two paragraphs (an `SSN:` label, a
  break and the number is SSN 60 MEDIUM, it was 100 HIGH, and `password:`, break, the value is no
  longer reported), and on a private set of 377 real Word documents 8 names went from HIGH to
  MEDIUM.
  ⚠ A value split in two by a break (`498-62-`, break, `7315`) was reported and is not any more, as
  with two paragraphs. A non-breaking hyphen (`w:noBreakHyphen`) is still read as nothing: a value
  typed with them is reported without its hyphens.
- **office (spreadsheets):** the limit on the text read from one document (200 MB) now holds while a
  worksheet is read, not only between worksheets, so the text of one worksheet can no longer pass it.
  A workbook cut at the limit is now reported as not fully examined (coverage cut short), as other
  cut documents are. ⚠ A workbook whose text passes the limit can newly end a run at exit 3 with
  `--fail-on-incomplete`; before, the cut was not reported. The text of a workbook under the limit is
  unchanged byte for byte, and the findings on 1,110 public workbooks are identical.
- **office (old formats):** the text recovered from a `.doc`, `.xls` or `.ppt` file is held to the same
  limit.

### ⚡ Performance

- **secrets (line gate from the patterns):** SECRETS runs its keyword patterns only on a line that
  holds a provider prefix, a JWT or PEM marker, or a keyword stem beside an `=` or a `:`, which is
  what every one of those patterns needs. Three looser admits are gone: a hand list of substrings
  (`key`, `api`, `pass`, `auth`) beside an `=` or `:`, and any line of 20 bytes or more with a quote,
  or with an `=` or `:`. They sent 27% of the lines of 1 MiB of this repository's documentation, 33%
  of 1 MiB of its Go source and every line of a 1 MiB `key=value` log through those patterns, which
  found nothing on them; now 0.8%, 0.3% and none. Measured CPU of a scan with only SECRETS: 2.48 s to
  0.77 s on the documentation, 2.31 s to 0.63 s on the Go source, 3.89 s to 0.53 s on the log and
  2.60 s to 0.63 s on a 1 MiB JSON catalog. With every check: 7.17 s to 5.27 s of CPU on the
  documentation, and 3.10 s to 1.38 s of wall time on 16 cores, where SECRETS had been the longest
  check; one `10–12` line in that file now costs 1.12x the CPU of the file without it, down from 1.35x.
  The gate is built from the stem lists the patterns are compiled from, so a pattern added later is
  gated with no second edit, and a test walks every pattern's syntax tree to prove each one needs
  what the gate checks. No finding, confidence or suppression hash changes (part of
  [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).

### 🔨 Internal

- **ci**: a push to `main` whose tree self-scan fails only because a suppressed line moved is now
  repaired by the workflow instead of leaving `main` red until someone re-anchors the ledger by hand.
  Two pull requests that are each green can do this together: one adds lines above a line the other
  has a rule for (on 2026-12-11, 19 merges left `main` red for 1 h 38 min). The new job
  `repair-ledger` runs `scripts/ledger-repair.sh`, which commits the re-anchored ledger, and nothing
  else, as `github-actions[bot]` with `[skip ci]`, only when `--regenerate` reports no new finding and
  no renamed rule, only reasons-preserving anchor changes differ, and the candidate ledger scans HIGH 0.
  A finding that is really new still fails and nothing is committed. The job is the only one with
  `contents: write` and runs for a push to `main` of this repository alone; see
  [docs/testing/SELF_SCAN.md](docs/testing/SELF_SCAN.md). Fixes
  [#1235](https://github.com/awslabs/ferret-scan/issues/1235).

## [v2.9.0] - 2026-12-11

### 🔒 Security

- **pkg/scan, detector (fmt, slog):** `pkg/scan` and the internal detector no longer print matched
  values through `fmt` or `log/slog` ([#1124](https://github.com/awslabs/ferret-scan/issues/1124),
  finishing what #1137 started for `pkg/redact`). `scan.Finding`, `scan.Result`,
  `scan.RedactFileResult`, `scan.RedactCoverage`, `scan.RedactConfigWarnings`, `detector.Match`,
  `detector.ContextInfo` and `detector.SuppressedMatch` now implement `fmt.Formatter` and
  `slog.LogValuer`, so `%v %+v %#v %s %q %x`, `fmt.Errorf`, `log.Printf` and both slog handlers show
  counts, byte lengths, type, line, confidence, a quoted filename and metadata key names, never
  `Text`, `ClusterMembers`, `Rationale`, the `json:"-"` context fields or a metadata value.
  `json.Marshal` output and the CLI's reports are unchanged. Read `Finding.Text` or `Match.Text`
  directly when you need the value. A bare `[]scan.Finding` or `[]Match` handed to slog's JSON handler
  still marshals `Text`, as `json.Marshal` does: log the `scan.Result` or `len(findings)`. `%p` is
  outside `fmt.Formatter`: given a value instead of a pointer, fmt prints the raw fields in its
  bad-verb diagnostic. That holds for `redact.Result` and `redact.Request` too, and the three
  packages' comments now say so.
- **build (go 1.27.5):** move every Go pin to **1.27.5**, which carries the fixes for six
  standard-library advisories open against Go 1.27.4
  ([#1179](https://github.com/awslabs/ferret-scan/issues/1179)): CVE-2026-97044 (`net/http`, CPU
  use in IDNA processing), CVE-2026-97047 (`net/http/httputil`, `ReverseProxy` trailers),
  CVE-2026-97048 (`net/http` and `mime/multipart`, allocations in media type parsing),
  CVE-2026-97049 (`mime/multipart`, Content-Disposition headers kept in memory), CVE-2026-97050
  (`encoding/json`, memory use from unused decoding errors) and CVE-2026-97053 (`net/http`, HTTPS
  proxy HTTP/2 connection pooling). The web server parses uploads with `ParseMultipartForm` and
  decodes JSON bodies, so `--web` and the container's web UI are in the class of the multipart,
  media-type and JSON advisories. ferret-scan imports no `ReverseProxy` and makes no HTTP request,
  so those two do not apply. The six open code-scanning alerts on `main`, 3847 to 3852 (Trivy), are
  readings of the image whose embedded `stdlib` is go1.27.4. `.go-version` is the single source: the
  GitHub workflows install it, and `scripts/go-version.sh all` propagated it to `.gitlab-ci.yml` and
  the Dockerfile builder, whose `golang:1.27.5-alpine` digest `sha256:373193bc…` was resolved from
  and checked against the registry. Binaries, wheels and images published before this change keep
  the 1.27.4 standard library.

### 🚀 Features

- **national ID (column headers and keys):** a `NATIONAL_ID` value is now reported, and redacted
  under `--enable-redaction`, when its label heads its column in a CSV, TSV or Markdown table, or is
  spelled as an identifier key ([#1115](https://github.com/awslabs/ferret-scan/issues/1115),
  [#1118](https://github.com/awslabs/ferret-scan/issues/1118)). The label search read only a label
  printed as prose before the value on its own line, so a PESEL under a `pesel` column, an NRIC under
  an `nric` column and the keys `{"steuerIdNr": ...}`, `tax_file_number: ...`, `"employeePesel": ...`
  and `peselNumber: ...` reported nothing and stayed in cleartext in a redacted copy. A header cell is
  now read as the key of every value in its column, from the table the other label-gated checks read,
  and a key may join a label's words with `_`, `-` or nothing, end a camelCase key, or carry a camelCase
  filler word (`No`, `Nr`, `Number`). A value the prose label already reads keeps its label and its
  score, so its suppression hash does not change. Under a header, as beside an inline label, a value
  whose check digit fails is LOW (`checksum_valid=false`). A strict acronym (`NAS`, `FIN`, `EPIC`) as a
  header names nothing, and neither does Chile's `RUN` as a key or a header, since `run` is an everyday
  word there (`lastRun`, `dryRun`, a `test run` column); beside the value it is read as before. A
  generic header (`tax_id`) names nothing either: that is the generic-label tier, still open. On the
  public corpus (639 files, 542.6 MB) no finding is new, lost or changed. ⚠
  A table or a structured file holding national IDs can newly report `NATIONAL_ID` findings, and a
  finding never reported before can trip a gate on findings.
- A config file can now declare a `custom_types:` list. This release loads and validates it only: nothing scans for the declared types yet. A declaration that breaks a rule of the design note (a bad name, pattern, keyword mode, checksum, confidence or example, an unknown key, or a pattern with fewer than two literal letters per match under `keyword_mode: boost`) stops the run with exit 1 and a message that names the type and the field, for an explicit `--config` and for a discovered config alike, with or without `--pre-commit-mode`. A config without `custom_types:` loads exactly as before. (#1150)
- **pdf (pictures):** a JPEG picture a PDF stores as an image XObject (`/Filter /DCTDecode` alone) is
  now read as an embedded part, under the Office reader's limits (50 MB per picture, 4,096
  pictures, the 200 MB budgets), and its findings are attributed `file.pdf -> page1-Im1.jpg`, the
  page it is first drawn on and its resource name
  ([#1197](https://github.com/awslabs/ferret-scan/issues/1197)). Nothing read the pictures: the same
  geotagged JPEG reported `GPS 100` on its own and inside a `.docx`, and nothing inside a `.pdf`,
  with no note. A picture a limit keeps out is disclosed only when it holds an Exif, XMP or IPTC
  block. A JPEG behind a second filter, a JPEG 2000 stream and an inline image are not read. There is
  no PDF redactor, so a finding in a picture is left in cleartext as every PDF finding is; it is not
  counted under `VALUES LEFT IN CLEARTEXT`, which counts the findings attributed to the file itself.
  ⚠ A PDF that holds pictures can newly report image metadata findings (the public corpus: 1 more
  finding, in 1 of its 61 PDFs), and a finding that was never reported before can now trip a gate on
  findings.
- **rtf (pictures):** the bytes of a picture stored with `\bin` no longer reach the prose. Inside the
  skipped `\pict` they were read one by one, so a `}` among them closed the group and the rest of the
  picture was scanned as text: an SSN shape in a picture's bytes was reported as an SSN of the
  document. A `\bin` length past the end of the file is disclosed as `coverage cut short`; a length
  near the integer limit overflowed and the file read as `cannot parse`, its body unreported. The
  pictures themselves are not read yet: an RTF picture has no path to the image reader.

### 🐛 Bug Fixes

- **secrets (quoted values):** a quoted value that holds a quote is now reported whole, as its raw
  bytes, instead of stopping at that quote (part of
  [#1112](https://github.com/awslabs/ferret-scan/issues/1112), Resolution 4). A double-quoted value
  ends at the first unescaped `"`, so an escaped `\"` and a `'` are part of it; a single-quoted value
  ends at the next `'`, so a `"` is part of it; what neither closes, such as mixed quotes, is matched
  as before. A JSON password of 10 characters, an escaped quote and 11 more was reported as its first
  10 characters and the backslash, and `--enable-redaction` left the other 11 in cleartext and wrote
  a copy that did not parse, under `simple`, `format_preserving` and `synthetic` alike; now the whole
  value is redacted and the copy parses. A value with fewer than 8 bytes before an escaped quote was
  not reported at all and now is. The new reading only adds: every finding the old reading reports
  on a line is either reported with the same Text and Confidence, or contained in a reported finding
  whose Confidence is at least as high. So where the inner quote really closed the value (a
  backslash before a quote in PowerShell, batch or INI, a mixed quote) and the long reading scores
  lower, runs into a later assignment to the same key or over a URI user info, curl `-u` or
  `Authorization` credential, those findings are reported as before, next to the long reading, and
  keep their band: the pre-commit hook blocks where it blocked. **Suppression hashes:** only a
  finding whose value holds a quote, and that is reported whole, gets a new Text and hash, so a rule
  written for its old, truncated Text stops matching and the run lists it in the `matched no
  finding` note; every other finding keeps its hash. Measured: no existing golden case and no
  finding of the 639-file public corpus changes (15,790 findings before and after).
- **creditcard (sentence punctuation):** a card number that ends a sentence is now reported. A `.`,
  `!` or `?` right after the number ends it when the line ends there or white space and then a
  letter or a quotation mark follow, so `My card is <card>.` and `Is the card <card>? yes` report the
  card at the confidence of the same line with a space in place of the mark; before, they reported
  nothing, and `--enable-redaction` left the number in the copy unless the same text was reported
  on another line. `#` before the number (`CC#<card>`) and `&` after it (`?card=<card>&lang=en`)
  are boundaries too. `-`, `.`, `/` and `_` before the number and `/` after it stay refused, so
  negative and decimal literals, path segments and rational literals are still not reported, and
  the digits between a Track 2's `=` and its `?` end sentinel are not taken for a card
  ([#1113](https://github.com/awslabs/ferret-scan/issues/1113), part E1). Findings are only added:
  over the Go 1.27.5 source tree (12,042 files) and the 639-file public test corpus no finding was
  added, lost or rescored, and a suppression rule written by the previous build still matches.
- **ssn (camelCase labels):** an SSN label written as a camelCase, PascalCase or concatenated key now
  counts as its spaced spelling does: a dashed SSN after `socialSecurityNumber:` reports 100 instead
  of 60, and nine bare digits after `"socialSecurityNumber":`, `employeeId`, `taxId` or `TAXID=`
  report 100 instead of 50 (part F of
  [#1113](https://github.com/awslabs/ferret-scan/issues/1113)). The keywords that raise a finding are
  matched with the label matcher other validators already use for this (`kwmatch.ContainsLabel`), and
  such a key also counts the shorter keywords its spaced spelling contains. Keywords that lower a
  finding are unchanged, so `partNumber` lowers nothing, as before, and the key must be the whole
  label: `fakeSocialSecurityNumber`, `testSSN` and `employeeSsn` score as before. A value in a URL
  path under such a key is now reported, as it already was under the spaced label. Only `Confidence`
  changes: suppression rules written by `--generate-suppressions` keep matching, a legacy v1 rule
  (whose hash includes the confidence) stops matching and its finding is shown again, and a finding
  can move to HIGH under `--confidence` and `--fail-on`.
- **output:** the `json`, `yaml`, `csv`, `text` and `junit` formats now report the within-line
  column that #331 computes, so two findings for the same value on one line are no longer
  identical (#321, #1126). `json` and `yaml` gain `start_column` and `end_column` (1-based byte
  columns into the decoded line, end exclusive, omitted when a finding has no literal span).
  `csv` adds `Start Column` and `End Column` after `Text`, `text` prints `line 1:62`, and `junit`
  prints `Line 1, column 62:`. Columns are position and length only, so they appear without
  `--show-match`. Finding counts, suppression hashes and `gitlab-sast` ids are unchanged, and
  `sarif` and `gitlab-sast` output is untouched.
- **suppressions (--generate-suppressions):** the second stderr line now names the rule file that was
  written, `Edit <path> to enable specific rules by setting 'enabled: true'`, in `--file` and
  `--stdin` modes, whether the path came from `--suppression-file`, from `suppressions.file` or from
  the default in the config directory; the first line (`Updated suppression rules: ...`) is
  unchanged ([#1185](https://github.com/awslabs/ferret-scan/issues/1185))
- **odf (pictures):** a picture stored in an OpenDocument file (`.odt`, `.ods`, `.odp` and the
  template forms) is now read, and redacted under `--enable-redaction`
  ([#1195](https://github.com/awslabs/ferret-scan/issues/1195)). The part test knew the OOXML folders
  only (`/media/`, `/embeddings/`), and an OpenDocument package keeps its pictures under `Pictures/`,
  so every picture was skipped without a note and the file read as fully examined. A JPEG with a GPS
  position and an Artist reported `GPS 100` on its own and inside a `.docx`, and nothing inside an
  `.odt`. The package type now decides, read from the `mimetype` entry: a `Pictures/` entry is
  admitted only in an OpenDocument package, and `embedded.Kind` and the router still decide what is
  read. The redactor admits the same parts, so a reported value is rewritten in the copy. The
  per-part size limit and the part-count limit apply to these parts and are disclosed as not
  examined, as in OOXML. ⚠ An OpenDocument file that holds pictures can newly report image metadata
  findings (the public corpus: 4 LOW findings in 3 of its 40 OpenDocument files, `IMAGE_SOFTWARE` 3
  and `AUTHOR_INFO` 1, each attributed to its part as `file.odt -> part.png`), and a finding that
  was never reported before can now trip a gate on findings.
- **pkg/scan (`ScanFile`, `RedactFile`, `RedactFileContext`):** an Office or OpenDocument file named by a
  path that climbs above the working directory (`../in.docx`) is now scanned by its absolute path. Before,
  the Office reader refused the path on its own, the document properties and every embedded part were
  dropped, and the result said the file was fully examined (`Incomplete` false, `NotExamined` empty): a
  `.docx` holding a geotagged picture gave 0 findings by `../in.docx` and 3 by its absolute path. The
  names in the result stay the string passed. Any other path is used as given
  ([#1198](https://github.com/awslabs/ferret-scan/issues/1198))
- **scan (Office metadata reader):** when the Office metadata reader refuses a file's path while the text
  reader succeeds, the file is now reported as not fully examined (cause `coverage cut short`, naming
  `office_metadata`) instead of as complete. A file the reader merely fails to parse is reported as before
  ([#1198](https://github.com/awslabs/ferret-scan/issues/1198))
- **redaction (--stdin):** `--stdin --enable-redaction` now prints the note the `--file` run prints
  when a suppression rule kept a value out of redaction, `Note: N suppressed finding(s) were left in
  the redacted output ...`, on stderr. The suppressed value was already written to stdout in
  cleartext, as it stays in the `--file` run's redacted copy, but nothing said so: with every finding
  suppressed stderr was empty in every format. The note is printed in every format, under `--quiet`
  and in pre-commit mode; the one exception is a machine-readable findings document on stderr (no
  `--output`), which keeps parsing and states the count itself, for example `stats.suppressed` in
  json. stdout and the exit code are unchanged
  ([#1211](https://github.com/awslabs/ferret-scan/issues/1211))

### ⚡ Performance

- **normalized second pass (line scope):** one en dash, no-break space or fullwidth digit next to a
  digit no longer re-runs sixteen of the nineteen document validators over the whole file. They re-run
  only the lines the normalization changed, one line either side (four for PHYSICAL_ADDRESS, six for
  CREDIT_CARD) and, in a table, its header and sampled rows. Measured CPU on 1 MiB of this repository's
  documentation with one `See pages 10–12 for details.` line appended: 16.37 s to 10.42 s, against 8.0 s
  without that line (2.05x to 1.30x); 1,000 files of 1 KB with that line: 17.38 s to 12.19 s, against
  8.2 s without it (2.12x to 1.50x). SECRETS, CLOUD_RESOURCES and SOCIAL_MEDIA still re-run the whole
  document, and SECRETS is most of the cost left. No finding, confidence or suppression hash changes
  (part of [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).
- **otp, bankaccount, address (lowercase once):** OTP, BANK_ACCOUNT and PHYSICAL_ADDRESS lowercase a
  line once for all of their keyword tests instead of once per keyword. Measured CPU of a scan with
  only that check, on 1 MiB of mixed-case text with no candidate: 0.71 s to 0.36 s, 0.60 s to 0.36 s
  and 0.77 s to 0.58 s; with every check, 7.08 s to 6.25 s on that text and 9.26 s to 8.23 s on 1 MiB
  of this repository's documentation. A mixed-case line now costs 2, 4 and 1 allocations more than
  the same line in lowercase, down from 99, 86 and 61. No finding, confidence or suppression hash
  changes (part of [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).
- **phone (line gate):** PHONE no longer runs its patterns on a line that holds no ASCII digit.
  Measured CPU of its pass: 1 MiB of this repository's documentation (86% of its lines hold no digit)
  1.16 s to 0.35 s, a tree of 3,000 source files of 1 KB 2.85 s to 1.40 s, a file with a number on
  every line unchanged. The gate is derived from the compiled patterns (a `regexp/syntax` walk in the
  new `internal/validators/patterngate`), once per pattern set: every pattern must be shown to need a
  digit, and a pattern added later that can match a digit-free line switches the gate off by itself.
  No finding, confidence or suppression hash changes (part of
  [#1114](https://github.com/awslabs/ferret-scan/issues/1114)).

### 📚 Documentation

- **social media (help):** the allowlist example under `ferret-scan --help SOCIAL_MEDIA` is now one
  named handle, `(?i)(?:twitter|x)\.com/companybrand\b`, instead of `(?i)test.*social`. An
  allowlist pattern is matched against the whole line, so the old example also dropped unrelated
  profiles without a word: of 8 synthetic profile lines it dropped 4, two handles that contain both
  words and two that only sit between them on the line, and `--enable-redaction` left all 4 in
  cleartext. The new example drops only `twitter.com/companybrand` and `x.com/companybrand`
  ([#1117](https://github.com/awslabs/ferret-scan/issues/1117)).
- **threat model (library embedders):** `THREAT_MODEL.md` gains TM-14, a Go program that imports
  `pkg/scan` or `pkg/redact` and logs a value the library returned. It records the `fmt.Formatter`
  and `slog.LogValuer` methods that keep matched values out of such a log (measured: 0 of 3 planted
  values under `%v %+v %#v %s %q %x %X %d`, `fmt.Errorf`, `log.Printf` and both slog handlers) and
  the four routes that still print them: `%p` of a value, a struct that holds one in an unexported
  field, slog's JSON handler given one inside a container (a bare `[]scan.Finding`, for one), and
  a logger or test helper that reflects over fields (`zap.Any`, logrus's JSON formatter, testify's
  `assert.Equal`). The `ScanConfig.LogWriter` comment now names the CLI gate,
  `cmd/no_payload_in_output_test.go`, and `internal/payloadguard`
  ([#1124](https://github.com/awslabs/ferret-scan/issues/1124)).
- **output (columns):** the README's Output formats section now says where each format puts a
  finding's column (`start_column` / `end_column` in `json` and `yaml`, `Start Column` /
  `End Column` in `csv`, `line N:C` in `text`, `Line N, column C` in `junit`, the region in
  `sarif`; none in `gitlab-sast` or in the `--pre-commit-mode` `csv` and `text` layouts), that a
  column counts UTF-8 bytes from 1 with an exclusive end, and that a finding with no literal span
  has none. The README example output shows `line:column`, and the metadata guide's result example
  uses the keys a result has instead of `file`, `line` and `column` (#1126).
- **README (pip):** the exit-code table lists `4`, which only the pip package's launcher returns
  (no binary, a failed download or checksum check, or a binary it could not start), and the install
  table names the Python API (#1116).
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
- **explain proposal:** `docs/proposals/AI_ENHANCEMENT_FERRET_EXPLAIN.md` specifies the Phase 3
  call and prompt bounds, value masking, the sinks model output may and must never reach, and a
  prompt-injection risk, and corrects stale statements. It now says that the HIGH clamp is enforced
  in `Annotate`, and twelve line cites point at the current code
  ([#1130](https://github.com/awslabs/ferret-scan/issues/1130)).

### 📦 Code Refactoring

- **output:** reports no longer write a `SecureText` key. It was always null, and appeared in a
  suppressed finding (`--show-suppressed`: JSON and YAML) and in a cluster's members
  (`--show-match`: JSON, YAML and SARIF, and CSV with `--verbose`). The field behind it had no
  writer since the initial commit and is deleted
  ([#1124](https://github.com/awslabs/ferret-scan/issues/1124)).

### 🔨 Internal

- **redaction (keyed synthetic scope):** `internal/redactors` gains `NewKeyedSyntheticScope`, the
  library half of the `synthetic_keyed` strategy that `docs/proposals/SYNTHETIC_KEYED_SCOPE.md`
  decides ([#1111](https://github.com/awslabs/ferret-scan/issues/1111)). A value's fake is drawn once,
  at attempt 0, from a stream derived from `HMAC-SHA256(key, "ferret-scan/synthetic-keyed/v1")` and
  the value, and never re-drawn, so one key gives the same bytes in two processes, with 1 or 8
  workers and in any file order; two values that draw one fake keep it, and the scope counts them per
  family. Nothing reaches it yet: there is no flag, config key or strategy name, a guard test allows
  the constructor in `cmd/` only, and every existing strategy writes what it wrote before.
- **explain (HIGH clamp):** `explain.Annotate` now enforces at the seam that a finding with
  confidence 90 or more never carries a verdict other than `likely_real`, whatever the explainer
  returned; the default `SignalSynthesizer` already answers that, so its output is byte-identical
  and no golden or `make score` figure moves. The comments above `Annotate` and in
  `internal/core/scanner.go` no longer say the suppression hash depends on Confidence
  ([#1130](https://github.com/awslabs/ferret-scan/issues/1130)).
- **ci (Go Tests):** the complexity guards run once per runner instead of twice
  ([#1155](https://github.com/awslabs/ferret-scan/issues/1155)). The gate step now passes `-v`, so
  it prints every ratio and margin line itself; the report step that repeated the same command to
  add `-v` (60-91 s on each of the three runners) keeps only the detector guards' reading under
  `-race`. A newer push to a pull request cancels the test matrix of the head it replaced; a run
  on `main` is never cancelled.

## [v2.8.0] - 2026-12-09

### 🚀 Features

- **suppressions:** a suppression file can now hold a value rule, `value_type` + `value_text` and no
  `hash`, that suppresses every occurrence of one reviewed value (same finding type, same text once the
  surrounding whitespace is trimmed) in any file at any line, instead of one hash rule per occurrence.
  It is written by hand in the same `rules:` list, takes `enabled`, `expires_at` and `reason` like any
  rule, is counted in `stats.suppressed`, named by `--show-suppressed` (`suppressed_by` is its `id`) and
  kept out of redaction; a hash rule that matches the same finding is the one named. There is no new flag.
  The text is stored in clear (a digest of a low-entropy value is as sensitive as the value), matched
  exactly (no case folding, pattern or canonical form), and a half rule, or one that also has a `hash`,
  is refused and named on stderr. `--generate-suppressions` output is unchanged and leaves a value rule
  as it is, and no hash moves. A binary from before this change refuses the rule (unknown key) and
  reports the findings. (#1117)
- **national ID (Asia-Pacific):** the `NATIONAL_ID` check reads 18 Asia-Pacific personal identity, social-security
  and tax numbers beside their own label, in the scheme's own script where it has one: `AU_TFN`, `AU_ABN`,
  `AU_ACN`, `NZ_IRD`, `IN_AADHAAR`, `IN_PAN`, `IN_GSTIN`, `IN_EPIC`, `SG_NRIC_FIN`, `TW_NATIONAL_ID`, `HK_HKID`,
  `JP_MY_NUMBER`, `KR_RRN`, `CN_RESIDENT_ID`, `TH_NATIONAL_ID`, `MY_MYKAD`, `PK_CNIC` and `ID_NIK`. A value with a
  valid check digit is HIGH; a labelled value whose check digit fails is LOW (`checksum_valid=false`); `IN_PAN`,
  `IN_EPIC`, `MY_MYKAD`, `PK_CNIC` and `ID_NIK` have no check digit and stay MEDIUM (70); `AU_ABN`, `AU_ACN` and a
  company's `IN_GSTIN` are on public registers and stay LOW (30); `KR_RRN` is HIGH with its pre-2020 check digit and
  MEDIUM without it. Every strategy redacts them, and a synthetic replacement fails the scheme's shape so a redacted
  copy never re-detects ([#1118](https://github.com/awslabs/ferret-scan/issues/1118)). A label followed by a
  fullwidth colon or an ideographic space now reads. ⚠ Labelled Asia-Pacific IDs that were unreported (or read as
  PHONE, SSN or CREDIT_CARD) now also produce a `NATIONAL_ID` finding, so a hook that gates on HIGH can newly fail;
  `--checks` without `NATIONAL_ID`, or a suppression rule, opts out. The existing findings of other checks do not
  change. Not in this release: `AU_MEDICARE` (`MEDICAL_ID`), unlabelled values, a label heading a column.
- **metadata:** `.heic`, `.heif` and `.avif` files are read. A HEIF container keeps its Exif block and its XMP
  packet as items listed in the `meta` box, so a HEIC photo (the iPhone's default format) was skipped as an
  unsupported type and its GPS, camera make and model, software and author were never reported. The same
  picture with the same EXIF block reported `GPS 100` as `.jpg` and nothing as `.heic`. The container is
  recognised by the brand in its `ftyp` box, not by the extension, so a HEIC saved as `.jpg` is read and a
  JPEG saved as `.heic` is still read as a JPEG. The Exif item goes through the decoder the JPEG path uses, so
  the finding text is the JPEG's; an XMP item is reported under the labels the JPEG path gives XMP. The image
  data is compressed HEVC or AV1, so none of the raw byte scans run inside a HEIF container: the item table is
  the only source. A meta box, item table or item that is truncated, over a size limit or uses a layout this
  reader does not implement is disclosed as `image metadata may be incomplete: ...` (coverage cut short, exit 3
  under `--fail-on-incomplete`); a HEIF file with no Exif and no XMP item is processed with no note.
  ⚠ Redaction is not added: `--enable-redaction` on a HEIC writes no copy and reports the value as left in
  cleartext with the cause `no redactor for this file type`, as it does for `.tiff` and `.webp`. A folder
  of iPhone photos that was skipped as `.heic × N` is now scanned, so a run can newly report GPS and device
  findings ([#1158](https://github.com/awslabs/ferret-scan/issues/1158)).

### 🐛 Bug Fixes

- **intellectual property:** a copyright or confidentiality marker inside a document's software-provenance
  metadata field (PDF `Creator`/`Producer`, Office `Application`/`AppVersion`, image `Software`/`CreatorTool`),
  such as `Acme PDF Library 5.2.1 Copyright (c) 2026 Acme Inc`, no longer reads HIGH or MEDIUM.
  The `INTELLECTUAL_PROPERTY` finding is held at 55 (LOW) with `confidence_ceiling=55`; it is still reported and,
  where the format has a redactor, still redacted.
  The same sentence in body text is unchanged ([#1087](https://github.com/awslabs/ferret-scan/issues/1087)).
  ⚠ A vendor copyright line in a producer field drops from HIGH or MEDIUM to LOW, so a hook that gates on
  HIGH or MEDIUM stops failing on it.
- A date inside a dotted-quad number and a number inside an ARN are no longer reported a second time
  as another type (#1093). Three groups of `12.19.85.4` or `10.20.30.1994` were reported as
  `DATE_OF_BIRTH`; the account id, resource id or bucket part of `arn:aws:iam::123456789012:role/x`
  was reported as `US_BANK_ACCOUNT`, `DATE_OF_BIRTH`, `VIN`, `NPI`, `SSN` or `RECOVERY_CODES`. The
  address or the ARN is still reported once, and a bare date or a bare account number on its own is
  unchanged. The check is shape-based, so it holds with the `ipaddress` and `cloudresources` checks
  disabled. On the private test corpus (82,135 findings, scanned with `main` at 109bf13f) these were
  2,936 findings that sat inside another finding on the same line: 2,640 `DATE_OF_BIRTH` in an
  address, 222 `US_BANK_ACCOUNT`, 28 `DATE_OF_BIRTH`, 25 `VIN`, 13 `NPI`, 6 `SSN` and 2
  `RECOVERY_CODES` in an ARN.
- **cli (--help):** `--help` now lists all 43 registered flags: `--show-suppressed` and `--bind` were
  missing, so `--help` never said the web UI has no authentication. Three wrong statements are
  fixed: the `--suppression-file` default is `suppressions.yaml` in the config directory (or
  `suppressions.file` from the config), not `./.ferret-scan-suppressions.yaml`, which is not read
  unless named; `--fail-on-incomplete` names all 8 NOT FULLY EXAMINED causes plus the
  not-redacted condition and says where the report goes; the project config names are the five
  `FindConfigFile` checks, `config.yaml` first. CONFIGURATION prints the resolved config paths.
  New tests fail when a registered flag has no `--help` row, when a row names an unregistered flag,
  and when a validator count in README.md or docs/architecture-diagram.md differs from the check
  registry; `docs/architecture-diagram.md` said 19 validators and now says 20. No finding, exit code
  or structured output changes
  ([#1123](https://github.com/awslabs/ferret-scan/issues/1123)).
- **pdf:** the document information (Title, Author, Subject, Keywords, Creator, Producer) is read
  through a PDF parser instead of a regular expression over raw bytes, so the author is found
  whatever the layout of the Info dictionary (a dictionary over several lines, no space after `obj`,
  parentheses in the value, UTF-16 hex or octal-escaped text, an object stream, an appended
  revision) and in the XMP packet (`dc:creator`, `dc:title`, `dc:description`, `pdf:Keywords`).
  Measured on the 61 public corpus PDFs, the validator receives the Info author for 20 of 21 files
  (11 before; the 21st is a 40-bit RC4 file that is now disclosed) and an author for both XMP-only
  files (0 before); on 359 private PDFs, 130 of 134 authors (58 before). A value that XMP repeats is
  reported once; a different one is reported as well. `internal/xmpmeta` now reads the text of
  `rdf:li` entries as the property that holds them, so the MP4, MOV and M4A extractors also read
  `dc:creator` and similar array-form values. The extractor's own placeholder
  `[Encrypted or malformed data]` (8 of 61 public and 37 of 356 private PDFs) and the ciphertext of
  an encrypted Info dictionary are no longer reported as findings; an encrypted file whose
  information could not be decrypted, an undecodable XMP packet and an XMP packet cut at its limit
  are disclosed as `coverage cut short`. Non-ASCII values (UTF-16, UTF-8) are reported as readable
  text. ([#1157](https://github.com/awslabs/ferret-scan/issues/1157))
- **video (location):** a `.mov` or `.mp4` that carries its location in the Apple key
  `com.apple.quicktime.location.ISO6709` reported two `GPS` findings at 100 on some files: the
  coordinate and the text `Apple QuickTime Location`, a label the extractor wrote itself and the
  METADATA validator reported as a location. Whether it appeared depended on the size and box order
  of the file (2 of 4 files built from the same tags). The extractor no longer writes the label, the
  validator no longer lists `gps_source` among the sensitive video fields, and the location key is
  now marked decoded like every other key of the table, so the raw text scrape never answers it
  again. The coordinate is reported once on all four files
  ([#1159](https://github.com/awslabs/ferret-scan/issues/1159)).
- **image metadata:** a crafted EXIF/TIFF block in a JPEG, PNG, TIFF or WebP file can no longer make the scan
  allocate gigabytes of memory or loop until it is killed. The bounded structure check that HEIC/HEIF files
  already had is now applied to the Exif block of every image format before it is decoded. A block that
  loops, runs past its own length or declares more values than it holds is not decoded, and the file is
  reported as not fully examined (the same disclosure as a HEIC whose Exif item cannot be read), so
  `--fail-on-incomplete` counts it ([#1163](https://github.com/awslabs/ferret-scan/issues/1163)).
  ⚠ A TIFF with more than 16 IFDs in its chain (a long multi-page scan) is now reported as not fully examined
  instead of read.
- **gitlab-sast:** `--show-suppressed` now lists suppressed findings in the report. They were
  dropped, so GitLab showed a suppressed finding as one that was never detected, and the only trace
  was a count in `scan.messages`. Each is emitted at severity `Info` with the id, location and
  identifiers of an active finding (so suppressing a finding changes the severity of its existing
  GitLab record instead of resolving it), and a description that begins with the rule id, the
  reason and the expiry. The `scan.messages` count now says "are listed at severity Info". Without
  `--show-suppressed` the report is byte-identical
  ([#1166](https://github.com/awslabs/ferret-scan/issues/1166)).
- **cli:** a repeated `--file` kept only the last value, so `--file a --file b --file c` scanned `c`
  alone and exited 0. `--file` now repeats and every value is scanned, as the positional form is;
  `--file -` (stdin) mixed with another `--file` is refused instead of dropping one side
  ([#1167](https://github.com/awslabs/ferret-scan/issues/1167)).

### 📚 Documentation

- **suppressions:** `docs/suppression-system.md` no longer claims that rules are hashed "for privacy" or
  that confidence is filtered once in the scanner, its rule example matches a generated rule (no
  `created_by`, no 7-day expiry, with `last_seen_at`), and the web response example drops the
  `suppressed_count` field no code emits. The 620 ns lookup table and the contradictory file-size limits are
  replaced by what was measured, the regex "Pattern Suppressions" plan is retired with its reason, and
  the hash section gains a worked example whose hash a test recomputes. The proposal
  `AI_ENHANCEMENT_FERRET_EXPLAIN.md` points at the current `suppression.go` lines, and the documented
  suppression-file guard also extracts and checks value rules. (#1122)
- **sarif:** `internal/formatters/README.md` now states the suppressed-result representation that
  v2.7.0 emits: `kind: "external"`, `status: "accepted"`, the rule reason as `justification`, and
  `"suppressions": []` on every active result of a run that holds a suppressed one
  ([#1128](https://github.com/awslabs/ferret-scan/issues/1128)).

### ✅ Tests

- **gitlab-sast, preprocessors:** the 22 functions in `internal/formatters/gitlab-sast` and
  `internal/preprocessors` that no test executed (18 in the formatter: error types, validator
  helpers, `EnsureNoSensitiveData`, `ToJSON`; 4 in the extractors: EXIF `Walk` and
  `GetSortedKeys`, `extractCoreProps`, PDF `Truncated`) now run under real assertions, so the
  package count of 0.0% functions goes from 22 to 0 ([#1092](https://github.com/awslabs/ferret-scan/issues/1092)).
- **redactors, router, web, platform:** the 125 functions in `internal/redactors/...`,
  `internal/router`, `internal/web` and `internal/platform` that no test of their own package
  executed (platform 23, redactors 79, router 14, web 9: the output manager's copy and path
  helpers, the audit-log accessors, the image/office/PDF/RTF/plain-text redactor accessors and
  `RedactContent`, the position correlator's heuristic path, card-track synthesis, the web UI's
  static handlers and `/health`, `/config-info`) now run under real assertions, so the package
  count of 0.0% functions goes from 125 to 0 ([#1092](https://github.com/awslabs/ferret-scan/issues/1092)).

### 🔨 Internal

- **office-text-extractor:** `(*ooxmlPackage).matching` lost its `suffix` parameter, which all
  ten callers passed as `".xml"`; the suffix is now fixed inside the function. No behaviour
  change ([#1090](https://github.com/awslabs/ferret-scan/issues/1090)).
- **web:** `(*scanStore).get` lost its `missing` result, which no caller read (the export handler
  deliberately does not echo the id); it now returns the scans and whether every id resolved. No
  behaviour change ([#1090](https://github.com/awslabs/ferret-scan/issues/1090)).
- The fixed-line match-count guard in `TestAssignLineColumnsComplexityDistinctValues` is measured on the CPU clock through `internal/perfguard`, not a wall-clock best of 3. Test-only; no behaviour change (#1147).
- **ci:** a pull request no longer repeats work it has already done
  ([#1155](https://github.com/awslabs/ferret-scan/issues/1155)). The scan job and the Python package
  job each build what they use instead of waiting for a separate `build` job, which sent them back
  into the runner queue. `build-shared.yml` is gone, and with it a second Go-cache step that ended
  in tar errors on every run and saved a copy of about 920 MB for each pull request: eight copies
  held 7.2 GB of the repository's 10 GB cache quota. The Python job's Go cache has a key of its own
  and so holds the six cross-compiled targets: 6 s for those builds on an unchanged tree, against
  149 s. Its tests run against the linux-amd64 binary built for the wheel instead of compiling
  another one. `CHANGELOG`, `Ferret Scan Security Check`, `Build Python Package` and
  `Multi-Architecture Docker Build` cancel the pull-request run that a newer push, label or edit
  supersedes; a run on `main` or on a tag is never cancelled. `Build Python Package` starts on a
  pull request only when Go source, an embedded file under `cmd/`, `internal/` or `pkg/`,
  `python-package/` or the workflow itself changed. A code pull request goes from 16 jobs that run
  to 12. Nothing a tag push builds, publishes or attaches changes.

## [v2.7.0] - 2026-12-03

### 🔒 Security

- A config file found in the working directory (`config.yaml`, `ferret.yaml`, `ferret.yml`, `.ferret-scan.yaml`, `.ferret-scan.yml`) is now refused in pre-commit mode, on `--file` and `--stdin`: nothing is scanned, the exit code is 1 and stderr names the file and both ways out. Pre-commit mode is `--pre-commit-mode` or any of `PRE_COMMIT`, `_PRE_COMMIT_RUNNING`, `PRE_COMMIT_HOOK`, `GIT_HOOK_TYPE`. Before, a config added by the commit under review could redefine the `precommit` profile as one check, and the hook then exited 0 with its only output (a stderr note) hidden by pre-commit, which prints a passing hook's output only with `verbose: true` ([#293](https://github.com/awslabs/ferret-scan/issues/293), THREAT_MODEL TM-13, now mitigated in both halves). The new `--allow-project-config` flag uses the file as before; it is command-line only, so no config key or environment variable can set it. A config from the user config directory, or named with `--config <path>`, is unaffected, and so is a run outside pre-commit mode.
  ⚠ A hook that relies on a project config file must add `--allow-project-config` (or `--config <path>`) to its `args`, or it now exits 1 with the error. The shipped `.pre-commit-hooks.yaml` does not carry the flag.
- `pkg/redact`: `Result` and `Request` no longer print their payload through `fmt` and `slog`. Both now implement `fmt.Formatter` and `slog.LogValuer`, so `%v`, `%+v`, `%#v`, `%s`, `%q`, `%x`, `fmt.Errorf` and slog's text handler show counts and byte lengths (and `Incomplete`) instead of every matched value and the redacted body. `Findings()`, `AuditRecord()` and `FindingsWithMatchText()` are unchanged. ([#1124](https://github.com/awslabs/ferret-scan/issues/1124)).

### 🚀 Features

- **`--check-config`:** reads the configuration the way a scan would (`--config`, else discovery; `--profile`,
  else the built-in `precommit` profile in pre-commit mode), builds every validator from it, scans nothing,
  and prints to stdout the config in use and where it came from, a load failure, unknown keys, disabled
  detection sub-types, every configured value a validator could not use (the `Warning: config value …` lines
  a scan prints), the profile, a line saying that pre-commit mode would refuse a config discovered in the
  working directory (#293), and a `config check: OK` / `config check: N problem(s)` summary. It exits 1 when
  anything configured did not take effect and 0 otherwise. It reads a working-directory config even in
  pre-commit mode, but there, without `--allow-project-config`, it counts the refusal the scan would make as a
  problem and exits 1. `--web --check-config` is refused at startup. This is the deliberate check that
  `--version` used to give by accident ([#1086](https://github.com/awslabs/ferret-scan/issues/1086)).
- **national ID (Europe):** the `NATIONAL_ID` check reads 19 European personal identity, social-security and
  tax numbers beside their own label: `ES_DNI`, `ES_NIE`, `IT_CODICE_FISCALE`, `FI_HETU`, `CH_AHV`,
  `PL_PESEL`, `DE_STEUER_ID`, `FR_NIR`, `SE_PERSONNUMMER`, `NL_BSN`, `HR_OIB`, `DK_CPR`, `GB_NINO`,
  `BE_NRN`, `NO_FNR`, `TR_KIMLIK`, `BG_EGN`, `RO_CNP` and `EE_ISIKUKOOD`. A value with a valid check digit is
  HIGH; a labelled value whose check digit fails is LOW (`checksum_valid=false`); `DK_CPR` and `GB_NINO` have
  no check digit and stay MEDIUM (70). Every strategy redacts them, and a synthetic replacement fails the
  scheme's shape so a redacted copy never re-detects
  ([#1115](https://github.com/awslabs/ferret-scan/issues/1115)). ⚠ Labelled European IDs that were
  unreported (or read as PHONE, SSN or CREDIT_CARD) now also produce a `NATIONAL_ID` finding, so a hook
  that gates on HIGH can newly fail; `--checks` without `NATIONAL_ID`, or a suppression rule, opts out. The
  existing findings of other checks do not change.
- **python-package:** `ferret_scan` now has a structured API: `scan_text`, `scan_file` and
  `redact_text` return frozen `ScanResult` / `RedactResult` dataclasses of `Finding`s and raise
  `FerretScanError` (with `returncode` and `stderr`) or, on exit 3, `IncompleteScanError` (with the
  `partial` result). Each call runs the binary once with the built-in configuration, no suppression
  file, every confidence level, `FERRET_PRECOMMIT=0` and `--fail-on-incomplete`, and returns matched
  text only with `include_match_text=True`. The package ships `py.typed` and `python -m ferret_scan`
  works. `FERRET_SCAN_BINARY` names a binary to run instead of the bundled or downloaded one. (#1116)

### 🐛 Bug Fixes

- **python-package:** the `ferret-scan` pip wrapper now downloads the GitHub release that matches
  the installed package version (`releases/tags/v<version>`) instead of `releases/latest`, so
  `pip install ferret-scan==2.6.1` runs the 2.6.1 binary, and checksums are verified against that
  same release. A version that is not a plain `X.Y.Z` (`0.0.0`, a dev or pre-release build) falls
  back to the latest release with one notice on stderr; a plain version with no matching tag exits
  non-zero naming the tag. ⚠ A pinned pip version now runs that version's binary, and the binary is
  cached as `ferret-scan-<version>-<os>-<arch>`, so the first run after upgrading downloads again;
  the old unversioned cached file is ignored. (#1078)
- **`--version`, `--help`:** both are now answered before any configuration is read, so neither depends on
  a config file in the working directory or the user config dir. Before, each ran the scan's front half
  first: a configured regex RE2 rejects printed its `Warning: config value …` line above the version, a
  malformed config printed its load failure there, and with the pre-commit refusal of a discovered config
  (#293) a hook environment would have exited 1 before the version printed. `--version` is one line on
  stdout and nothing on stderr in every directory; `--help`, `--help checks` and `--help <check>` print
  what they printed (the help text is the validators' own, built from the defaults). The warnings
  themselves are unchanged where they matter: every `--file` and `--stdin` run still prints them
  ([#1085](https://github.com/awslabs/ferret-scan/issues/1085)).
- **A long source file is no longer typed Configuration on a marginal share of `key = value` lines:**
  the document-type guess typed a file Configuration at a share of 0.30, which adds 15 to every
  secrets finding in it. Appending three helper functions to `internal/validators/secrets/validator_test.go`
  took its share from 0.284 to 0.301 and lifted 33 findings from MEDIUM to HIGH. A file with a
  programming-language extension (`.go`, `.py`, `.js`, `.ts`, `.java`, `.c`, `.cs`, `.rs`, `.rb`,
  `.php` and the other extensions listed in `sourceExtensions`) and at least 20 configuration lines
  now needs a share of 0.60 to be typed Configuration, and is Unknown below it. Short files, shell
  scripts, SQL, Terraform and every configuration format keep the 0.30 bar.
  **⚠ Finding confidences change in long source files:** a secrets finding in a source file whose
  share was between 0.30 and 0.60 loses the +15 Configuration boost it was getting. No confidence
  rises, and nothing changes in a file at 0.60 or above, in a short file or in a file of another
  type ([#1100](https://github.com/awslabs/ferret-scan/issues/1100)).
- **python-package:** `FerretScanCLI().run()` no longer returns 2 without starting the binary when
  `sys.stdout`, `sys.stderr` or `sys.stdin` is an `io.StringIO` (or any object without a file
  descriptor); the stream is piped through. The wheel's own binary is used when `--version` names the
  installed package version, instead of always downloading one. The tracked `__pycache__` file and the
  `python-package/.pre-commit-hooks.yaml` that declared 8 hook ids pre-commit never read are gone.
  ⚠ A failure of the wrapper itself (no binary, download or checksum failure, could not start it) now
  exits 4 instead of 2, which the binary also uses for an undefined flag. (#1116)
- **docs:** the stdin subprocess recipe no longer recommends `--pre-commit-mode` to learn whether
  anything matched: the flag, like `PRE_COMMIT=1` in the environment, applies the 6-check `precommit`
  profile and left a MEDIUM AWS ARN in cleartext at exit 0. The recipe now sets `FERRET_PRECOMMIT=0`,
  `--fail-on-incomplete` and pinned config and suppression files, and states the per-call cost. (#1116)
- **sarif:** suppressed results (shown with `--show-suppressed` or `show_suppressed` in config) now
  describe ferret-scan's suppressions correctly. `kind` is `external` (the rules file is an external
  store, SARIF 2.1.0 §3.35.2) instead of `inSource`, each suppression carries `status: "accepted"`,
  and when a run contains any suppressed result every active result carries `"suppressions": []`, as
  §3.27.23 requires. ⚠ SARIF bytes change for runs that contain suppressed results: a consumer that
  matched `kind == "inSource"` must match `external`, and active results in those runs gain an empty
  `suppressions` array. Reports without suppressed results are byte-identical; suppression rule
  hashes are unchanged. (#1128)
- `--debug`, `FERRET_DEBUG`, `defaults.debug` and a profile's `debug` now include the parallel processor and worker pool in the debug output: one `parallel_processor` / `process_files` record per run, one `worker_pool` / `process_job` record per file, and a `parallel_processor` / `file_processing` `success:false` record for a file that could not be processed. On a 3-file scan `--debug` goes from 36 to 40 JSON records. Records carry counts, durations and paths only, never a matched value. Runs without debug are unchanged and still write nothing. (#1129)
- The observer's writer is now safe for concurrent workers, and a `nil` writer is treated as `io.Discard` instead of risking a nil dereference at debug level. (#1129)

### ⚡ Performance

- **Output / memory:** the five document-level context values no longer ride on every finding's `metadata`:
  `context_domain`, `context_doctype`, `context_confidence`, `semantic_context` (written by both document
  bridges) and `context_doc_type` (the secrets validator's second spelling of the document type). They were
  the same value for every finding of a file. The document context is still computed and still drives the
  confidence adjustment; only the per-finding copy is gone. 60,000-line input, 120,000 findings, peak RSS
  minimum of 3: text 557 -> 410 MB (-26.4%), json 1222 -> 804 MB (-34.2%), sarif 1953 -> 1592 MB (-18.5%);
  output size json 126.7 -> 91.4 MB (-27.8%), sarif 244.0 -> 201.8 MB (-17.3%), text unchanged. On the 639-file
  public corpus json is 20.0 -> 15.4 MB (-23.3%), yaml -23.6%, sarif -12.3%, and findings are 0 new, 0 lost,
  0 changed. The per-finding retention budget in `finding_retention_test.go` drops from 1200 to 1100 B
  (590-630 B measured). Fixes [#621](https://github.com/awslabs/ferret-scan/issues/621).
  ⚠ Four undocumented per-finding `metadata` keys (`context_domain`, `context_doctype`, `context_confidence`,
  `semantic_context`) and `context_doc_type` are gone from `json`, `yaml` and `sarif` output; a consumer
  keyed on them sees them missing. The values remain in the document context, not in the report.

### 📚 Documentation

- **national ID (rule text):** the SARIF `fullDescription` and the GitLab remediation text of the
  NATIONAL_ID family now name the Mexican RFC beside the other five numbers, and no longer say each
  one identifies one person, because an RFC can identify a company
  ([#884](https://github.com/awslabs/ferret-scan/issues/884)). ⚠ The SARIF `fullDescription` of the
  five NATIONAL_ID family rules (`AR_CUIL`, `BR_CPF`, `CA_SIN`, `CL_RUT`, `MX_CURP`) and the GitLab SAST
  remediation text change; the SARIF `help` text does not; no finding, score or exit code changes.
- **web (`--debug`):** `docs/configuration.md` and `docs/user-guides/README-WebUI.md` state that under
  `--web` only the `--debug` flag turns on the server's debug log; a `debug:` key in a config file or
  profile does not ([#1072](https://github.com/awslabs/ferret-scan/issues/1072)).
- **README:** the pre-commit snippet pins `rev: v2.6.2`.

### 🔨 Internal

- `pkg/redact`'s Engine has a test-only seam for seeding the synthetic scope (an unexported field set from `export_test.go`), so synthetic output can be asserted on the Engine path; no flag, environment variable or configuration key reaches it. (#1070)
- `PlainTextRedactor.RedactString` is unchanged: it delegates to the new `RedactStringInScope` with a nil scope and still draws a scope of its own per call.
- Removed unused code from the CLI, core, formatters, suppressions and pre-commit packages (the old warning writers and `isExcluded` in `cmd`, the pre-commit exit-code mapper, unused formatter, type-registry and suppression-manager helpers) and marked the test-only functions that stay with the reason; no scan output changes ([#1088](https://github.com/awslabs/ferret-scan/issues/1088), [#1089](https://github.com/awslabs/ferret-scan/issues/1089)).
- Removed unused code from the preprocessors, resilience, parallel and router packages (an unused circuit breaker and its worker-pool wiring, the unused `aws_service` retry profile, the old ID3 and moov-box helpers, and other unreferenced helpers); no scan output changes ([#1088](https://github.com/awslabs/ferret-scan/issues/1088), [#1089](https://github.com/awslabs/ferret-scan/issues/1089)).
- Removed code in the validators, redactors, redactverify, scorecorpus and olefixture packages that nothing called (unused fields and patterns, superseded helpers, the personname confidence boosts that every branch overwrote), and moved test-only helpers into `_test.go` files; no output changes. (#1088, #1089)
- **`staticcheck ./...` is clean:** the deprecated `strings.Title` (gitlab-sast fallback names) is replaced by
  a word-boundary helper that matches it byte for byte, `net.Error.Temporary` is dropped from the
  resilience network-error check, local `min`/`max`/`close` helpers and variables no longer shadow the
  builtins, and a set of redundant `if`/`return` forms, `fmt.Sprintf` calls without verbs and ineffectual
  assignments are simplified. No scan output changes (the one behaviour edge: an error whose only network trait was `Temporary()` without `Timeout()` is no longer classed as a network error; a local-file scanner does not produce one). The intentional test sites carry `//lint:ignore` with a
  reason ([#1090](https://github.com/awslabs/ferret-scan/issues/1090)).
- **Two timing tests no longer fail on a loaded runner:** the kwmatch separator-scan growth guard
  measures CPU time through `internal/perfguard` (GC off, ratio of minimums, inputs sized above the
  clock floor) instead of a wall-clock ratio over a 257 µs base reading, and the pkg/scan mid-scan
  cancellation test calibrates its deadline from an unbounded run of the same call instead of a fixed
  20 ms that a slow runner spends on setup. Both failed on `main`'s macos-latest job on 2026-12-01
  (0b3b1bc1, a17dec17) for correct code; neither assertion is weakened
  ([#1103](https://github.com/awslabs/ferret-scan/issues/1103)).

## [v2.6.2] - 2026-11-26

### 🐛 Bug Fixes

- **config warnings, `--stdin --enable-redaction`:** an input with no finding now discloses a configured
  value the validators could not use (a custom pattern RE2 rejects). Before, stderr stayed empty, so a
  gateway reading stderr as the findings document saw nothing, and the scan that found nothing may have
  found nothing because the pattern was dropped. With `--format json`, `yaml` or `sarif`, stderr is the
  report with an empty result list and the warning in `stats.config_warnings` (or SARIF's
  `toolConfigurationNotifications`); with any other format, or on a terminal, stderr carries the same
  `Warning: config value …` line `--file` prints. ⚠ A zero-finding gateway run whose config holds an
  unusable value now writes to stderr where it wrote nothing; a run with a usable config still writes
  nothing. `RedactFileResult.ConfigWarnings` (the other half of the issue's box 6) was already in
  [#987](https://github.com/awslabs/ferret-scan/pull/987)
  ([#903](https://github.com/awslabs/ferret-scan/issues/903), box 4).
- **web:** `/export` reports now carry the CLI's `scan` scope block and `stats` block, in every format that has a slot for them (#904). `/scan` keeps the scope it computed and the run's stats beside the findings, and `/export` renders them, adding the stats when several scan ids are exported together. A narrowed web scan exported to JSON, YAML, SARIF, JUnit, GitLab SAST or text now says what it did not run, as the CLI's `--file` report does.
  ⚠ Exported JSON and YAML gain `stats` (and `scan` when the run was narrowed) keys, so a script that compared whole export bodies sees new content.
- **`--web`, eight flags decided:** `--profile`, `--disable-ip-types` and `--validator-budget` now apply to every
  `/scan` the way they apply to `--file` (before, `--profile` and `--disable-ip-types` were accepted and ignored,
  and `--validator-budget` was refused), and `--debug` writes the scan's debug log to the server's stderr (it was
  accepted and ignored). An unknown `--profile` refuses to start. ⚠ `--respect-gitignore` and `--limit` were
  accepted and did nothing with `--web`; they are now refused at startup (exit 1, the message names the flag),
  because an upload has no directory tree and the page shows every finding. `--list-profiles` and
  `--max-live-bytes` stay refused, now with reasons that say what to use instead. A script that passed
  `--respect-gitignore` or `--limit` to `--web` must drop them
  ([#925](https://github.com/awslabs/ferret-scan/issues/925)).
- **redaction, `.txt` `.csv` `.html` and every text-substituting redactor:** a reported value of 8 or more
  bytes is now also masked where it starts or ends a longer token (a name followed by more letters, a
  member ID followed by `_` and a suffix). Before, the completeness sweep left any occurrence alone when
  a letter, digit or `_` abutted it: two public corpus files kept 33 reported values (174 occurrences)
  in the copy under `simple` and `format_preserving`, none of them standalone. An occurrence with a
  word byte on both sides (a value inside a hex constant) is still left alone, and values of 4 to 7
  bytes keep the standalone-only rule. The sweep now also repeats when a `format_preserving`
  replacement, which keeps a value's last characters, spells another reported value again with the
  bytes after it. Detection, reports, counts and suppression hashes are unchanged
  ([#968](https://github.com/awslabs/ferret-scan/issues/968)).
- **`--quiet`, config notes:** a `--quiet` typed on the command line now withholds the two TM-13 Notes on
  stderr, `Note: using project config … found in the working directory` and `Note: config disabled N …
  detection sub-type(s)`, on `--file` and `--stdin`. Both facts are in the report itself since #1007 (the
  scope block names the config source and the narrowed checks; `stats.disabled_detection_types` lists the
  sub-types), so the stderr copy was duplication. ⚠ Two things still print: under `--format csv`, which
  has no scope block, stderr is the only place the facts appear; and `Warning: config asked to disable …
  they had NO effect`, which says the config did not take effect. A pre-commit run without `--quiet`, a
  `--quiet=false`, and a `quiet: true` set in a config file or profile keep both Notes: a config file
  shipped in a pull request can disable detection, and it must not be able to silence the Note that names
  it ([#1008](https://github.com/awslabs/ferret-scan/issues/1008), item 3).
- **passport (MRZ):** a passport's second MRZ line (document number, date of birth, sex, expiry) is
  now reported and redacted when its personal-number field is unused and the issuing State prints
  `<` rather than `0` as that field's check digit, which ICAO Doc 9303 Part 4 (4.2.2.2, position
  43) allows ([#1010](https://github.com/awslabs/ferret-scan/issues/1010)). The check-digit gate
  wanted `0` there, so such a line 2 was never reported: `--enable-redaction` masked line 1 (the
  name) and left line 2 in clear. `<` is accepted only there and only when positions 29-42 are all
  fillers; it is still rejected for every other check digit and beside a non-empty personal number.
- **gitlab-sast, vulnerability id:** the `id` of each vulnerability is now a hash of the path the report
  prints in `location.file` (relative to the scan root, `../` stripped), the line and the check type. It
  hashed the absolute scanned path, so one finding got a different id in every checkout directory
  (`ferret-f557c13aa6628998` and `ferret-f708e9a7630d037d` for one file in two directories), and a different
  one again from the web UI's export of the same content. The CLI id is now stable across checkout
  locations and equals the web's for the same upload name. ⚠ Every gitlab-sast id changes once, at this
  release: GitLab triage state keyed on an old id (dismissals, linked issues) detaches from its finding,
  which shows as new until it is triaged again. Findings, lines and types are unchanged
  ([#1017](https://github.com/awslabs/ferret-scan/issues/1017)).
- **bankaccount, cloudresources:** ⚠ two published example values now read LOW. The IBAN the SWIFT
  IBAN registry gives as Germany's example (`DE89 3704 0044 0532 0130 00`, any spelling) read `IBAN`
  100 HIGH and is now held at LOW 15, as the GB example has been since #971. An `AWS_ARN` whose
  account is `123456789012`, the account the AWS IAM User Guide uses in its ARN examples
  (`arn:aws:iam::123456789012:role/MyRole`, any service or partition), read 95 HIGH and is now held at
  15. Both are still reported, so still redacted, and the ceiling is published so a document cannot
  lift it. Any other IBAN, and an ARN with any other account (one digit away included), keeps its
  score; so does a real account that happens to be `123456789012`, which is the cost of the hold.
  The `PHONE` finding on the IBAN's digit run is the phone check's and is unchanged.
  ([#1024](https://github.com/awslabs/ferret-scan/issues/1024),
  [#1027](https://github.com/awslabs/ferret-scan/issues/1027))
- **phone:** a French national number written as a `0`, a digit 1-9 and four pairs with ONE separator,
  a space, a dot or a dash (`01 42 34 56 78`, `01.42.34.56.78`, `01-42-34-56-78`), is now reported and
  reads the confidence the compact `0142345678` and `+33 1 42 34 56 78` read (100 with a phone label).
  Before, none of the three spellings produced a finding, so they stayed in clear under
  `--enable-redaction`. ARCEP's reserved fiction blocks hold at LOW 15 in these spellings too
  (`01 99 00 47 18`). A mixed separator (`01 42.34 56-78`), a sixth pair (`01.42.34.56.78.90`) and a
  missing one stay unreported. ⚠ A run that scans text with such numbers now reports (and redacts)
  them, so finding counts rise on French documents; so does a date-like `01.02.03.04.05`, as it
  already did when written compact. ([#1052](https://github.com/awslabs/ferret-scan/issues/1052))
- **formatters (json, yaml, sarif, gitlab-sast):** a finding's `metadata` now carries the validators'
  own verdict keys `country`, `checksum_valid`, `check_digit_valid` and `confidence_ceiling`. The
  report's metadata allowlist (`safeMetadataKeys`) did not list them, so nationalid's `country` and
  its `checksum_valid=false` on a LOW finding, and phone's `country` and `confidence_ceiling`, were
  dropped unless `--show-match` was set, while phone's `format` and `pattern_name` reached the
  report. None of the four can hold the matched value: a country label or code, two booleans, a
  number ([#1053](https://github.com/awslabs/ferret-scan/issues/1053)). ⚠ The set of metadata
  keys a report can carry grows by these four: a consumer that compares the `metadata` object of a finding byte for byte, or rejects unknown keys, sees them on findings
  whose validator sets them.
- **email (TLD snapshot):** the embedded IANA root zone is refreshed from `# Version 2026110304`
  (1436 TLDs) to `# Version 2026112302` (1435 TLDs). One TLD, `xihuan`, was withdrawn from the
  root zone since the last snapshot and is now treated as unrecognised, so an address on it is
  capped into the LOW band by `unrecognisedTLDCeiling` (measured: `user@example.xihuan` 53 → 43);
  no TLD was delegated, so no real address changes band in the other direction. Regenerated with
  `scripts/check-tlds.sh update`, which reproduces the committed file byte-for-byte against an
  unchanged root zone; `check` now reports the snapshot current
  ([#1064](https://github.com/awslabs/ferret-scan/issues/1064)).

### ⚡ Performance

- **redaction (Office documents):** redacting a `.docx`, `.xlsx` or `.pptx` no longer searches the
  document's whole extracted text once per distinct reported value, twice (to find where the value
  lives, and again to find which parts still hold it). Both questions are now answered for every
  value in one pass, so the cost grows with the document instead of with values times document size
  ([#1054](https://github.com/awslabs/ferret-scan/issues/1054)). On a synthetic file with one distinct
  email per finding the redaction step took 0.73 s at 8,000 values and 2.41 s at 16,000 (3.3x per
  doubling); it now takes 0.22 s and 0.44 s (2.0x). The redacted copies and the audit log are
  byte-identical to the previous release's.

### 📚 Documentation

- **CREDIT_CARD rule text, `--quiet` help, doc leftovers:** the CREDIT_CARD rule description now says that a
  number a payment processor publishes as a test card is still reported and redacted but capped at 15 (LOW),
  in `docs/checks.md` and in the SARIF rule's `help` text; the `--quiet` line of `--help` matches the help
  page (it also withholds the suppression, exclusion and config-provenance notes); the phone check's help
  lists the French national form; the threat model, `docs/suppression-system.md`, `docs/configuration.md` and
  the passport README no longer carry statements that #1056, #1002, #1072 and #992 made false.
  ⚠ The SARIF `help.text` of the `CREDIT_CARD` rule (and of the card-brand rules that inherit it) gains one
  sentence, and the `--quiet` flag's usage string changes; no finding, score or exit code changes
  ([#883](https://github.com/awslabs/ferret-scan/issues/883), [#933](https://github.com/awslabs/ferret-scan/issues/933)).

## [v2.6.1] - 2026-11-20

### ⚠️ Breaking Changes

- **creditcard (types):** a whole card track (Track 1, Track 2, EMV tag 57) is now reported as
  `CARD_TRACK_DATA` and a labelled card security code as `CARD_SECURITY_CODE`, instead of the PAN's
  brand type (`VISA`, ...) and `CREDIT_CARD` with `metadata.card_frame`
  ([#905](https://github.com/awslabs/ferret-scan/issues/905)). `--checks CREDIT_CARD` still reports
  both, `card_frame` is unchanged and `card_type` still names the brand; a frame finding no longer
  carries `vendor`. The `simple` strategy writes `[CARD_TRACK_DATA-REDACTED]` and
  `[CARD_SECURITY_CODE-REDACTED]` for them instead of `[CREDIT-CARD-REDACTED]`. A suppression rule
  written in v2.6.0 for a frame or code finding hashes the old type and stops matching (38 of the
  issue's 118 findings): regenerate it. Brand findings for the PAN itself are unchanged.

### 🔒 Security

- **build (go 1.27.4):** move every Go pin to **1.27.4**, which carries the fix for the one open Go
  1.27.3 standard-library advisory, GO-2026-6859 / CVE-2026-97054 in `net/http`: for HTTP/1 servers,
  when `MaxBytesReader`'s limit is exceeded, `Connection: close` was set without synchronization and
  could race with a header the handler sets, crashing the server with a runtime panic
  ([#1013](https://github.com/awslabs/ferret-scan/issues/1013)). The web server reads `/export` and
  suppression bodies through `MaxBytesReader`, so it is in the advisory's class. The two open
  code-scanning alerts on `main`, #3844 (Trivy) and #3846 (Grype), are readings of the
  `ghcr.io/awslabs/ferret-scan:main` image whose embedded `stdlib` is go1.27.3; the fixed versions
  both name are 1.26.11 and 1.27.4. `.go-version` is the single source: `release.yml`,
  `pypi-publish.yml` and `go-test.yml` install it, and `scripts/go-version.sh all` propagated it to
  `go.mod` (unchanged at `go 1.27`), `.gitlab-ci.yml` and the Dockerfile builder, whose
  `golang:1.27.4-alpine` digest `sha256:70bd7dde…` was resolved from and checked against
  `public.ecr.aws`. `make check-go-version` is green on the branch. The `:main` image and its two
  alerts refresh on the merge to `main`; the published release artifacts stay on 1.27.3 until the
  next tag is cut from this pin.
- **web (session cookie):** the `ferret_scan_session` cookie, which scopes stored scans to one
  browser session for `/export`, now carries the `Secure` attribute when the request arrived over
  HTTPS: a TLS connection to the server, or a reverse proxy that terminated TLS and sends
  `X-Forwarded-Proto: https` ([#1014](https://github.com/awslabs/ferret-scan/issues/1014), CodeQL
  `go/cookie-secure-not-set`). Over plain HTTP the cookie is unchanged, so the documented
  `http://localhost` path (the loopback bind reached directly or through an SSH port-forward) keeps
  working in every browser; Safari refuses to store a `Secure` cookie from `http://localhost`, and on
  a loopback connection nothing is in transit for the flag to protect. `HttpOnly` and
  `SameSite=Strict` are as before.

### 🚀 Features

- **pkg/scan**: `RedactFile` on a format that refuses the requested strategy (synthetic on legacy
  `.doc`/`.xls`/`.ppt`, audio or video) now returns an error for which
  `errors.Is(err, scan.ErrStrategyNotSupported)` is true, so a library caller can pick another
  strategy without matching the message. Every other failure leaves it false (a cancelled scan is
  `ErrIncomplete` only), and the message text is byte-identical to v2.6.0's.
  ([#863](https://github.com/awslabs/ferret-scan/issues/863))
- **nationalid:** a new `NATIONAL_ID` check reports five Americas national identification numbers
  under types of their own: Brazil's CPF (`BR_CPF`), Chile's RUT/RUN (`CL_RUT`), Argentina's CUIL
  and personal CUIT (`AR_CUIL`), Canada's Social Insurance Number (`CA_SIN`) and Mexico's CURP
  (`MX_CURP`). A value is reported only beside its own label on the same line and only when its
  check digit and structure pass; a valid value with no label is not reported. Before this, the
  #884 new-hire file kept all five numbers byte for byte in its redacted copy. Redaction masks every
  letter and digit and keeps the separators (`format_preserving`), or writes a replacement in the
  same shape that fails the check digit, so the copy never re-detects (`synthetic`).
  ⚠ `--checks all` (the default) now runs `NATIONAL_ID`, so labelled CPF, RUT, CUIL, SIN and CURP
  values in a scanned tree are new HIGH findings, and a `--checks` list or config naming checks
  explicitly does not get them until it adds `NATIONAL_ID`.
  ([#884](https://github.com/awslabs/ferret-scan/issues/884))
- **nationalid:** the `NATIONAL_ID` check gains a sixth type, Mexico's RFC (`MX_RFC`, a company's 12
  characters or a person's 13), verified by the SAT's check-digit table; the SAT's two generic RFCs
  (`XAXX010101000`, `XEXX010101000`) are reported at LOW (15). A labelled value of the right shape
  whose check digit fails is now reported at LOW (40) with `checksum_valid=false`, instead of not at
  all, so it is still redacted. A Chilean RUT is read with no separators, under its label.
  ⚠ New findings: labelled check-failing CPF, RUT, CUIL, SIN, CURP and RFC values, and every RFC under
  an `RFC` label, appear in a scan (LOW, so a `--confidence high,medium` gate does not see them), and
  `--checks NATIONAL_ID` output gains the `MX_RFC` type and the `checksum_valid` metadata key.
  ([#884](https://github.com/awslabs/ferret-scan/issues/884))
- **passport (national shapes):** `PASSPORT` reports a German passport number with a digit second
  (`C1234567K`, and older numbers with a `0` such as `C01X00T47`), the current Canadian series of
  1 letter, 6 digits and 2 letters (`R123456KX`) and the French 2 digits, 2 letters and 5 digits
  (`12CF34567`, the layout France Titres (ANTS) states), at 100 under `Passport Number:`, in prose
  (`my passport no is ...`) and in a passport CSV column, and at 90 under a label on the line above
  ([#888](https://github.com/awslabs/ferret-scan/issues/888)). All three need the passport label
  right before the value, in any letter case: with only the existing context rules 12 of the
  issue's 12 national decoys (`passport scanner model L1024N160`, `Passport renewal invoice
  24FR00317`, ...) reported at 77.5-100; behind the label, none. A value that fits both the German
  and the Canadian shape (`R123456KX`) is the Canadian bucket's. A German number with a letter
  second stays `EU`. ⚠ `metadata.country` gains three values, `Germany`, `CanadaCurrent` and
  `France`; it names the shape bucket, not the issuing state. Clean files can report new findings.
- **secrets (HTTP auth carriers):** detect credentials in HTTP authentication carriers that were
  previously unreported, so `--enable-redaction` rewrites them instead of exiting 0 with the value
  in cleartext ([#902](https://github.com/awslabs/ferret-scan/issues/902), Part A): `Authorization`
  and `Proxy-Authorization` `Basic` (base64 `user:pass`, decoded only to validate and never
  disclosed) and `Bearer`/`Token` headers, the `.npmrc` `_auth=` line, the `.netrc` `password` field
  and `curl -u user:pass`. On the issue's 23-file reproduction these reported nothing on v2.5.3 and
  now report each planted credential at 85-100 (`http_basic_auth`/`http_bearer_auth`/`npmrc_auth`/
  `netrc_password`/`curl_userinfo`); a base `simple` and `format_preserving` redaction run left 4 of
  4 planted values in cleartext before and 0 after. The detectors are structural: a span already
  reported by a provider literal or the keyword path (a `Bearer ghp_<...>` run, a quoted
  `auth_token = "Bearer <jwt>"`) keeps that path's type and single finding. A high-entropy value on
  an `Authorization:` line is now corroborated by the `authorization` keyword, so for example
  `{"Authorization": "<token>"}` reports HIGH where it was LOW (55); the added findings can change
  `--pre-commit-mode` exit codes.
- **sarif (finding identity fingerprint):** every SARIF result, suppressed results included, now
  carries the finding's identity under `partialFingerprints`, as `ferretFindingIdentity/v1`: a SHA-256
  over the current suppression-hash formula's identity composite with the line number left out, so the
  value survives edits that only move the finding to another line. An external suppression store or
  report differ keyed on it keeps matching a moved finding instead of resurrecting it. Everything else
  that is identity participates (type, trimmed line text, file basename, context windows, matched
  value); confidence stays out, as for rule hashes. Identical repeated lines share one fingerprint
  (combine it with the result's location to tell copies apart). The value is an unsalted digest
  emitted for every finding, so a report carrying it can be tested offline against candidate values
  for low-entropy types: treat a SARIF report with the sensitivity of its findings. There is no
  opt-out. A formula change adds `ferretFindingIdentity/v2` beside the `/v1` key rather than changing
  its meaning. Designed and first implemented by @nikmeiser
  ([#983](https://github.com/awslabs/ferret-scan/issues/983)).

### 🐛 Bug Fixes

- **Redaction audit log: `placement` names how a text value was located.** For text files (and SVG
  and RTF) each `content_redactions[].placement` gains `correlation` (`exact`, `fuzzy` or
  `heuristic`, present when `method` is `position_correlation`) and `corrected: true` when the placed
  position held other text and was found again by searching. The issue's `dup.txt` (one card twice
  on a line) logged `score` 0.8 and 0.56 and nothing else; it now says `fuzzy` and `fuzzy`,
  `corrected`. Additive: `method` and `score` are unchanged. A registry oracle and a declared-field
  guard now check every registered redactor's audit log against the run
  ([#865](https://github.com/awslabs/ferret-scan/issues/865)).
- **cli (`--generate-suppressions`):** a regenerate that wrote no rule file now exits 1 and says so
  with an `Error:` line, on `--file` and on `--stdin` (gateway included)
  ([#880](https://github.com/awslabs/ferret-scan/issues/880)). Since #893 a rule file that does not
  parse is never rewritten, but the run printed `Warning: Failed to generate suppression rules: …
  could not be parsed …` and exited 0, so a CI job regenerating its baseline read the refusal as
  success. Measured on main with the issue's reproduction: rc 0 on `--file` and `--stdin`, text and
  json, and on the `--stdin --enable-redaction` gateway; now rc 1 on all five, the rule file still
  byte-identical, and the findings report rendered as before. A save that fails for another reason
  exits 1 the same way. A non-zero exit the run already had (pre-commit findings, a tool error,
  `--fail-on-incomplete`) is kept, and a rule file that does not exist yet is still created at rc 0.
  ⚠ A script that ran `--generate-suppressions` over a malformed rule file and relied on exit 0 now
  fails; fix the file or move it aside.
- **secrets:** provider tokens with a published prefix are reported by their own bytes, bare, in prose, under `cfg = "…"`, in JSON under a neutral key and after `x-api-key:` (#881). New provider rows: GitHub fine-grained `github_pat_`, Hugging Face `hf_`, Anthropic `sk-ant-api03-` and `sk-ant-admin01-`, Stripe restricted `rk_live_` and `rk_test_`, Slack `xapp-`, and the rest of GitLab's token-prefix table (`gloas-`, `gldt-`, `glrt-`, `glrtr-`, `glcbt-`, `glptt-`, `glft-`, `glimt-`, `glagent-`, `glwt-`, `glsoat-`, `glffct-`). Slack `xoxb-` ids may be 11 to 13 digits and `xoxp-` ids 3 to 13. Each prefix cites the vendor page that publishes it in `internal/validators/secrets/provider_rules.go`. Rows added here whose body has no vendor-published length require a digit or an upper-case letter in the body, so a lower-case slug after the prefix is not reported.
  ⚠ Findings for these tokens now carry the provider's type where one exists (`GITHUB_TOKEN`, `GITLAB_TOKEN`, `SLACK_TOKEN`, `STRIPE_API_KEY`) at 93–95 instead of `API_KEY_OR_SECRET` at 55–100, and Hugging Face and Anthropic keys are reported as `API_KEY_OR_SECRET` at 92 (they have no type of their own yet), so a suppression rule or a `--confidence` threshold keyed to the old type or score may need review.
- **suppressions (rules that matched nothing):** a scan now says when an enabled suppression rule for a
  file it examined in full matched no finding, which happens when the finding moved, changed or was
  removed ([#885](https://github.com/awslabs/ferret-scan/issues/885)). One stderr line,
  `Note: N enabled suppression rule(s) for files scanned in this run matched no finding (…): <ids>.
  Run --generate-suppressions to re-anchor the ones whose finding only moved.`, on `--file` and
  `--stdin`, and `stats.suppression_rules_unmatched` in the json and yaml reports (absent when there is
  none). Measured with #885's fixture (5 rules, then one line inserted at the top): main reported
  `active=5 suppressed=0` and named nothing on either path; now both name the 5 rules and count them,
  at the same exit code. A rule for a file the run did not read, or of a type a narrowed run did not
  look for, is not counted, and a `--generate-suppressions` run does not name the rules it re-anchored
  or migrated to the current hash formula. On the `--stdin --enable-redaction` gateway, whose stderr is
  the findings document, the count rides in the document and the note is not printed.
- **redaction (synthetic, exhausted family):** a file refused because the synthetic strategy ran out
  of distinct replacements for one value family is now reported under its own cause, `synthetic
  replacement space exhausted`, in every format's unredacted disclosure (the text report's cause
  group, `unredacted[].cause` in json and yaml, the csv `Not Redacted Reason`, and the junit, sarif
  and gitlab-sast messages), instead of the generic `redaction refused`
  ([#886](https://github.com/awslabs/ferret-scan/issues/886)). The cause is read from the
  redactor's typed error (`errors.Is(err, redactors.ErrSyntheticSpaceExhausted)`), not from its
  wording. Nothing else changes: the file is still refused, still counted in `files_not_redacted`,
  and `--fail-on-incomplete` still exits 3. ⚠ A consumer that matches the cause strings sees a new
  value.
- **cli (`--stdin --debug`):** `--stdin --debug` and `--file - --debug` now print the validators' own
  debug lines, as `--file --debug` does ([#887](https://github.com/awslabs/ferret-scan/issues/887)).
  `core.ScanContent` and `core.ScanFile` built their validators without an observer, so a
  validator's debug output was never written. Measured on main over a one-line copyright notice:
  `--file --debug` printed 4 `[DEBUG]` lines, `--stdin --debug` 0; now `--stdin --debug` prints the
  intellectual-property validator's 3-line legal-notice summary and its observer detail. The fourth
  `--file` line, `[DEBUG] Parallel processing`, describes the file pipeline, which stdin does not use.
  Without `--debug` nothing changes. A `pkg/scan` caller that sets `Debug` now also gets the
  validators' observer lines, on its `LogWriter`.
- **cli (`--stdin --generate-suppressions`):** on the `--stdin --enable-redaction` gateway, whose stderr
  is the findings document, `--generate-suppressions` no longer writes its "Updated suppression rules: …"
  lines ahead of that document ([#887](https://github.com/awslabs/ferret-scan/issues/887)). Measured on
  main with `--format json` and two findings: stderr began with that line and did not parse as JSON, and
  with no finding it held a bare "No findings to generate suppression rules for" where the gateway
  otherwise writes nothing; now stderr is the JSON document (or empty), as `2> findings.json` expects,
  and the rule file is written as before. Everywhere stderr is a human channel the lines are unchanged,
  and a failure to write the rule file is still printed. The generating run's findings,
  `stats.suppressed`, exit code and rules were already those of `--file` and are unchanged.
- **passport (MRZ):** a German passport MRZ, whose issuing state is `D<<` (ICAO Doc 9303 Part 3
  gives Germany the one-letter code `D`), is now reported on line 1 as well as line 2
  ([#888](https://github.com/awslabs/ferret-scan/issues/888)). Line 1 carries the holder's name and
  matched nothing, so under `--enable-redaction` it stayed in clear while line 2 was masked; it now
  scores 80 as `MRZ_TD3`, like the `FRA` twin. A German line 2 scores 85 like `FRA`'s and `CAN`'s
  instead of 75. Identity-card MRZs (TD1, TD2) are still not reported as `PASSPORT`.
- **secrets**: stored password hashes are now reported as `API_KEY_OR_SECRET` with `detection_method`
  `password_hash`, wherever they are written: crypt(3) `$1$`, `$apr1$`, `$5$`, `$6$` (with or without
  `rounds=`), bcrypt `$2a$/$2b$/$2y$`, yescrypt `$y$`, scrypt `$7$`, PHC argon2 and pbkdf2, Django
  `pbkdf2_sha256$`/`argon2$`/`bcrypt_sha256$`, LDAP `{SSHA}`-style and MySQL `*`+40 hex, in shadow and
  htpasswd records, kickstart, cloud-init, `.env`, JSON, SQL, Dockerfile and bare lines. A
  traditional 13-character DES crypt is reported (`password_hash_record`) as field 2 of a shadow or
  passwd record or in an htpasswd file. A quoted hash is no longer dropped when its salt starts with
  a letter (it read as a shell variable): in the issue's salt batches 6 of 120 were reported, now 120
  of 120. A text that is exactly one hash grammar now scores as a specific pattern, so a hash an
  existing path already reported keeps its type, text, line and `detection_method` and may score
  higher (a quoted `password: "$6$..."` with a digit-led salt: 90 to 100). Lookalikes such as `"$USER$HOST$SUFFIX"`, `$1$2`
  and locked `!`/`*` shadow fields report nothing. ([#902](https://github.com/awslabs/ferret-scan/issues/902))
- **secrets**: the private members of a JSON Web Key (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k` in an
  object with a known `"kty"`) are reported with `detection_method` `jwk_private_member` at 60 or
  more; they were seen only by the quoted-entropy path, capped at 55 (LOW). A member that path already
  reported keeps its type, text and line. Public members (`n`, `e`, `x`, `y`) are unchanged.
  ([#902](https://github.com/awslabs/ferret-scan/issues/902))
- **secrets**: private keys written outside 5-dash PEM are now reported: PuTTY `.ppk` files (any
  version, encrypted or not, indented, CRLF or `\n`-escaped in a JSON string) and ssh.com `---- BEGIN
  SSH2 ... PRIVATE KEY ----` blocks as `SSH_PRIVATE_KEY`, any other 4/5-dash `... PRIVATE KEY` armour
  label as `SSH_PRIVATE_KEY`, and OpenVPN static / tls-crypt-v2 keys and age identities as
  `API_KEY_OR_SECRET`, each with its own `detection_method`. In the issue's reproduction the four
  container files go from no finding to 95-100. A PEM written on one line (space-joined or a JSON
  string) is reported once instead of 2-3 times; the multi-line finding is the one kept, so a
  suppression rule written for a dropped copy goes stale. A finding whose whole text is such a
  container keeps its type, text and line and now scores like a PEM (a `.ppk` under
  `"private_key"`: 72 to 100). ([#902](https://github.com/awslabs/ferret-scan/issues/902))
- **config warnings, `--debug`:** a `Warning: config value …` about a value read from a profile's
  `validators:` block now names the profile in its path, as the unknown-key warning does
  (`profiles.zz.validators.cloud_resources.custom_patterns[0]`); before, it read like a value from
  the base config. ⚠ A value that is bad in both the base block and the profile is now two warnings, one naming
  each block, where it was one. `--debug` now writes the validators' configure-time lines
  (`Cloud Resource Validator initialized: … N custom patterns`, the internal-URL pattern counts) on
  `--file` and `--stdin`; the observer was attached after the validators had been configured, so they
  were never written
  ([#903](https://github.com/awslabs/ferret-scan/issues/903), the profile label and box 8).
- **pkg/scan (`RedactFile`):** `RedactFileResult` gains `ConfigWarnings`, the configured values under
  `validators:` the redaction could not use, in the form and order `Result.ConfigWarnings` gives
  ([#903](https://github.com/awslabs/ferret-scan/issues/903)). `core.RedactFile` reported them, but
  `scan.RedactFile` dropped them, so a caller whose pattern RE2 rejects got a redacted copy that looked
  complete although the value that pattern was meant to find was never looked for. The field is a
  pointer, nil when every value was usable, so `RedactFileResult` stays comparable. Additive: no
  existing field or signature changes.
- **cli (`--stdin`, config value warnings):** `--stdin` now prints the
  `Warning: config value <path>: <problem> — <effect>` line `--file` prints for a value under
  `validators:` its validator cannot use, and the report carries the same lines as data
  ([#903](https://github.com/awslabs/ferret-scan/issues/903)). Measured on main over 8 bad configs
  (`cloud_resources`, `intellectual_property`, `social_media`): `--file` printed all 8 and `--stdin`
  none, in default mode, `--quiet` and `--pre-commit-mode`; now `--stdin` prints the same 8 lines. json
  and yaml reports gain `stats.config_warnings` and sarif gains
  `invocations[].toolConfigurationNotifications[]`, on `--file` and `--stdin`, so the `--stdin
  --enable-redaction` gateway, whose stderr is the findings document, carries the warning in that
  document instead of dropping it (0 of 8 on main, 7 of 8 now; the eighth row has no finding, so no
  document is written). Both appear only when a value was unusable: a usable config's report keeps
  every byte. Findings and exit codes are unchanged.
- **redaction (card tracks):** `format_preserving` and `synthetic` no longer keep a Track 1's
  cardholder name (11 of the issue's 11 Track 1 files kept it; now 0), and `synthetic` no longer
  writes a Luhn-valid PAN into a frame: over 10 synthetic runs of the issue's 40 files, re-scanning
  the copies reported 24 card findings on v2.6.0 and 0 now. Synthetic also redacts the 11 files with a
  labelled security code, which it refused before (`files_not_redacted` 11 to 0)
  ([#905](https://github.com/awslabs/ferret-scan/issues/905)).
- **explain (`--explain`):** a `CARD_TRACK_DATA` finding's rationale and drafted suppression reason
  now read "Flagged as card track data" and "Placeholder/example: card track data …" instead of
  "a card track data" ([#905](https://github.com/awslabs/ferret-scan/issues/905)).
  `CARD_SECURITY_CODE` keeps "a card security code". Findings, scores and exit codes are unchanged.
- **redaction (Office/OpenDocument values across text nodes):** a value the scanner reports across a
  boundary between text nodes of an `.xlsx`/`.xlsm`, `.pptx`/`.pptm` or OpenDocument file is now
  rewritten in every node it covers, and a copy that would still carry one is refused instead of
  written ([#914](https://github.com/awslabs/ferret-scan/issues/914)). The scanner joins a slide's runs
  and an OpenDocument paragraph or cell with a space and a sheet's cells with a tab, so a name in one
  paragraph and a word in the next read as one PERSON_NAME and three numeric cells as one PHONE; the
  redactor looked for the value inside one node, found none, rewrote nothing and reported success.
  Measured on v2.6.0 over the public corpus: 65 such values left in the copies of four files, each
  written at exit 0 with nothing in `stats.files_not_redacted`; now 0, under `simple` and
  `format_preserving`. `simple` writes its token in the first node and removes the rest of the value
  from the others; a same-length mask is cut at the node boundaries, so a masked cell keeps its width.
  A covered worksheet cell is rewritten as an inline string, so a shared string other cells show is
  not edited. Every copy is now read back through the scanner's own Office reader before it is
  written; a value it still finds (one spanning a Word `<w:tab/>`, for instance, which is not
  rewritten yet) refuses the file as `reported value not found in the writable bytes`, so it is listed
  in `stats.files_not_redacted`, the not-redacted warning prints, and `--fail-on-incomplete` exits 3.
  Findings are unchanged (golden corpus and `make score` identical).
- **office (text extraction, redaction):** a paragraph is now a boundary the validators respect. The
  Office reader ended a slide's paragraph and an OpenDocument paragraph with a space, so a name at the
  end of one paragraph and a capitalised word at the start of the next were reported as one
  `PERSON_NAME` (`<first> <last> English`); it now ends them with a newline. Runs inside one paragraph
  and an `.ods`/`.ots` sheet's cells stay joined by a space, and `.docx`/`.xlsx` are unchanged. ⚠ The
  line numbers of findings in `.pptx`/`.pptm`/`.odp`/`.odt`/`.ott` files change (a slide was one line;
  it is now one line per paragraph), so a baseline or suppression keyed on a line number in those files
  is re-anchored; findings that crossed a paragraph change or disappear. The redactor's boundary map
  follows the reader. Part of
  [#914](https://github.com/awslabs/ferret-scan/issues/914).
- **redaction (legacy .doc/.xls/.ppt):** a reported number, date or flag stored as a typed property
  (a custom property of type Number is a VT_I4, Date a VT_FILETIME) is now overwritten with zeros in
  its property set, and the copy is checked before it is written: a reported value the redactor
  finds in no stream, or one still readable after the overwrite, refuses the file with the cause in
  `stats.files_not_redacted`, the not-redacted warning and a failing `--fail-on-incomplete`. Such a
  value has no text in the stream, so it was never overwritten and the copy was reported as
  redacted; on the public `govdocs1--000696.doc` a 10-digit VT_I4 custom property was reported again,
  byte for byte, by a re-scan of the copy under both strategies. That re-scan now reports 0 of the
  original 26 findings (was 1, plus 6 findings on masked fields). A property value that is only the
  `*` mask is no longer collected as metadata, so a redacted copy no longer yields
  `Author: *****`-style findings ([#915](https://github.com/awslabs/ferret-scan/issues/915)).
- **redaction (legacy .doc/.xls/.ppt, format_preserving):** every occurrence of a reported value is
  now overwritten, overlapping ones included. The overwrite resumed after the bytes it had just
  written, so an occurrence starting inside the previous one was skipped; `simple`'s mask destroyed
  it anyway, but the format-preserving rendering keeps the value's last characters, and the skipped
  occurrence could be left exactly as it was while the file was reported as redacted. On the public
  `poi--PPT95.ppt` a 9-digit value reported as SSN, stored in a repeating binary pattern, survived
  18 times in the `format_preserving` copy; it now survives 0 times, and the `simple` copy is
  byte-identical to before ([#916](https://github.com/awslabs/ferret-scan/issues/916)).
- **web (`/scan`):** a scan that runs longer than 30 seconds now gets its response instead of an
  empty reply. The server's 30-second write timeout started when the request headers were read, so it
  also covered reading and scanning the upload, and a longer scan found it already expired: on a
  29,938,764-byte CSV the CLI reported 8,812 findings in 41.5 s while `/scan` answered
  `curl: (52) Empty reply from server` after 39.4 s. `/scan` now starts the 30-second write budget
  when its response starts, so the same upload returns HTTP 200 with all 8,812 findings; the read
  timeouts are unchanged ([#922](https://github.com/awslabs/ferret-scan/issues/922)).
- **web: `/export` exports the scan the server ran.** It used to rebuild findings from the JSON the
  browser posted back, which carries neither the explanation, nor the context keywords, nor typed
  metadata: in the parity test 18 of 28 exported bodies lost the explanation, 6 the context keywords
  and 2 the verbose validation block, and because every result travelled in one request under the
  1 MiB body cap, 782 findings answered HTTP 400. `/scan` now keeps its result server-side (per
  browser session, an hour at most, bounded in count and size) and returns a `scan_id`; `/export`
  takes `scan_ids` and formats exactly those results, in all seven formats byte-identical to
  `formatters.Export` of the same scan. 782 and 5,000 findings export. ⚠ An API client that posted
  `results` to `/export` now gets HTTP 400 naming `scan_ids`: keep the `ferret_scan_session` cookie
  `/scan` sets and send `{"format", "scan_ids", "show_match", "verbose"}`.
  ([#923](https://github.com/awslabs/ferret-scan/issues/923))
- **web: a narrowed `/scan` says so.** The response gains the `scan` block the CLI's json report
  carries (checks run and not run, confidence bands, config source), omitted for a full-scope scan
  as on the CLI. ([#904](https://github.com/awslabs/ferret-scan/issues/904))
- **coverage: a file every preprocessor failed on carries the cause `cannot parse`.** The worker
  pool stated no cause for the router's "all preprocessors failed" error, so `/scan` disclosed 12 of
  the 639 public corpus files with an empty cause while the CLI recovered `cannot parse` from the
  prose. ([#924](https://github.com/awslabs/ferret-scan/issues/924))
- **web (`/scan`):** a finding inside an embedded attachment is now named `<upload> -> <member>`, as
  the CLI names it, instead of by the upload alone. Over the 639 public corpus files, 90 findings in
  4 uploads had lost which attachment held them. The suppression hash folds in the file name, so a
  rule the CLI generated for such a finding did not suppress it on the web; it now does, and a rule
  created in the web UI before this change keeps suppressing what it did
  ([#924](https://github.com/awslabs/ferret-scan/issues/924)).
- **web (`/scan`):** a text upload carrying a NUL byte, which the router refuses, is now reported as
  not examined with the cause `cannot parse`, as on the CLI, instead of answering success with no
  finding and no disclosure (2 of the 639 public corpus files)
  ([#924](https://github.com/awslabs/ferret-scan/issues/924)).
- **cli (`--web`):** the port check before the server starts now probes the address `--bind` names
  instead of every interface, so `--web --bind 127.0.0.1` no longer listens on `0.0.0.0` and `[::]`
  for a moment before its loopback bind. It also answers for the right address: with a port held only
  on `[::1]`, as a dev server on `localhost` holds it, `--port <that port>` moved the server to 8080
  with `Port <n> is not available`; it now starts on the port it was given. The server listens once
  and serves that listener, so the check and the bind can no longer disagree
  ([#926](https://github.com/awslabs/ferret-scan/issues/926)).
- **web (`--bind ::1`):** an IPv6 bind address now starts the server. It failed with `could not find
  an available port ... too many colons in address`, and behind that the Origin check answered 403 to
  a POST from a page served on `[::1]`; both now work
  ([#926](https://github.com/awslabs/ferret-scan/issues/926)).
- **bankaccount (published example IBAN):** `GB82 WEST 1234 5698 7654 32`, the worked example the
  Wikipedia IBAN article prints for a "fictitious United Kingdom bank", is reported as `IBAN` at
  LOW 15 instead of 100 HIGH, in its compact, spaced, hyphenated and lower-case spellings and
  whatever keywords surround it. It publishes `confidence_ceiling: 15`, so no document adjustment
  lifts it, and records `not_published_example: false` in `validation_checks`. The value is capped,
  never dropped, so it is still redacted. A mod-97-valid IBAN one account digit away, and every
  other IBAN, keep their score. Part of
  [#930](https://github.com/awslabs/ferret-scan/issues/930): the German example IBAN, the VINs and
  the CMS example NPI stay as they are until the golden and score fixtures that use them as real
  values are replaced.
- **phone:** numbers in Ofcom's TV and radio drama blocks (London `020 7946 0xxx`, the no-area
  `01632 960xxx` and mobile `07700 900xxx`, nationally or as `+44`/`0044`, `(0)` included) are held at
  LOW 15 with the ceiling published, as NANP's `555-0100`..`0199` already is. On a labelled line each
  of 15 forms read `PHONE` 100 HIGH and now reads 15 LOW; every one is still reported, so still
  redacted. A number one digit outside each block keeps its 100. Manchester's `0161 496 0xxx` and the
  other Ofcom blocks are not capped yet. ([#930](https://github.com/awslabs/ferret-scan/issues/930))
- **medicalid (published example NPI):** `1234567893`, the worked example of CMS's NPI check-digit
  specification, is reported as `NPI` at LOW 15 instead of 90-100 HIGH (`NPI: 1234567893` read 90,
  `Provider NPI: 1234567893 on the claim.` 100). It publishes `confidence_ceiling: 15`, so no document
  adjustment lifts it, and records `not_published_example: false` in `validation_checks`. The value is
  capped, never dropped, so it is still redacted. Every other NPI keeps its score, including an
  NPI-Luhn-valid value two digits away. ([#930](https://github.com/awslabs/ferret-scan/issues/930))
- **phone (Manchester drama block):** Ofcom's Manchester drama block `0161 496 0000`..`0999`,
  nationally or as `+44`/`0044`, `(0)` included, is held at LOW 15 with the ceiling published, like the
  London, no-area and mobile blocks: `Phone: 0161 496 0815` read `PHONE` 100 and now reads 15, still
  reported and redacted. `0161 497 0000` and `0161 496 1000` keep their 100. The other area blocks Ofcom
  publishes (0113-0118, 0121, 0131, 0141, 0151, 0191, 028, 029) are not capped yet.
  ([#930](https://github.com/awslabs/ferret-scan/issues/930))
- **secrets:** credential values a vendor publishes as an example are held at LOW 15, as the AWS example access key already was, instead of reading HIGH on the generic and provider paths (#930): the AWS documentation example secret access key on a `secret = "…"` line (the `aws_secret_access_key = …` form was already 15), Stripe's documented `sk_test_…` and `pk_test_…` keys, and Google Authenticator's example TOTP secret `JBSWY3DPEHPK3PXP`. The match is exact against a short list in `internal/validators/secrets/published_example_secrets.go`, each entry citing the page that publishes it; a value one character away, or with a character added, keeps its score. A listed value is still reported, so redaction still rewrites it. ⚠ A finding for one of these four values drops from HIGH to LOW, so a `--confidence high` run, a `--pre-commit-mode` gate or a suppression rule keyed to its old confidence changes.
- **secrets:** three more shapes that are not credentials are no longer read as one on the right of a secret-named key (#931): prose that says where a token goes (`token = your-bot-token-goes-here-replace-me`, `token = replace-with-your-token`; three or more lower-case words joined by `-`, at least two of them marker words such as `your`, `replace`, `here`), an angle-bracket redaction marker (`secret: "<REDACTED>"`), and an index expression (`secret = os.environ["SECRET_KEY"]`). On main these reported `API_KEY_OR_SECRET` at 75 to 100. A passphrase of dictionary words with one marker word in it, a password inside angle brackets and a credential next to any of these keys still report.
- **secrets**: the value of a secret-named assignment is no longer reported when it is not a literal:
  a regular expression (`trade_secret: "\\b(Confidential|Trade\\s+Secret|...)"`, the shipped
  `config.yaml`'s own pattern), a rooted file path (`private_key=/etc/ssl/private/server.key`), a
  member chain, dotted call or concatenation operand (`config.secret_key`, `process.env.JWT_SECRET`,
  `os.getenv(DB_PASSWORD_ENV)`, `+name[2]+`), ferret-scan's own `simple` redaction marker
  (`[API_KEY_OR_SECRET-REDACTED]`, also as a JSON string ending in `\n`) or a separator-keeping `*`
  mask, and a provider prefix around a placeholder body (`glpat-` and a run of `x`, Slack's documented
  `xoxb-not-a-real-token-this-will-not-work`). Each read HIGH (75-100) before; a redacted copy
  therefore re-scanned as still leaking. The rule reads only the value's own bytes. In Python, JS/TS,
  Go and HCL files an unquoted value in code position is still left to the lexical gate (#753).
  ([#931](https://github.com/awslabs/ferret-scan/issues/931), [#981](https://github.com/awslabs/ferret-scan/issues/981))
- **secrets**: an unquoted assignment value now ends where it does. At a two-byte `\n`, `\r` or `\t`
  escape that is followed by the next `key=`/`key:`, another escape or the end of the value (a
  quoted source string such as `"password=x\nuser=y"` no longer reports `x\nuser=y`, and
  `...KEY\n` loses its trailing `\n`); and at `&` in a URL fragment's parameters, as it already did in
  a query string (`cb#access_token=<a>&refresh_token=<b>` reports the two tokens apart instead of one
  span running to `expires_in=3600`). A `#` at the start of a line or after a space still marks a
  commented-out assignment, taken whole. Because the span is what redaction rewrites and what a
  suppression rule hashes, a rule written for one of the old over-long spans goes stale.
  ([#932](https://github.com/awslabs/ferret-scan/issues/932))
- **secrets**: the detect-secrets pragma `pragma: allowlist secret` (which ferret-scan itself appends
  to every `hash:` line of a generated suppression file) no longer counts as a credential label. Its
  word `secret` raised the value beside it: a quoted 64-hex rule hash read 55 (LOW) alone and 95-100
  (HIGH) with the pragma; it now reads the same with and without it. The pragma does not exempt its
  line: a real credential beside it is reported exactly as without the comment (use a suppression
  rule to accept a finding). ([#933](https://github.com/awslabs/ferret-scan/issues/933))
- **intellectualproperty**: source code and markup that merely contain an IP marker word are no
  longer reported as copyright, trademark or confidentiality notices: a keyword that is an
  alternative inside a regular expression (the `trade_secret:` regex in a ferret-scan config), two
  or more keywords quoted as a string list, a lowercase `trademark` or a `™` after a function word
  ("with trademark", "a ™"), a lowercase `(r)` call argument (`basename(r)`), and a year-less `©`,
  `(c)` or `Copyright` followed by a lowercase word (the QuickTime `©xyz` atom name, "copyright
  notice with ..."). On this repository's own `config.yaml`, `docs/configuration.md`, both
  `examples/*.yaml`, the validator's source and the files the issue names, HIGH findings go from 20
  to 0 (178 to 89 at any confidence). Every real-notice control in the package tests keeps its
  confidence. ([#934](https://github.com/awslabs/ferret-scan/issues/934))
- **personname (places and fragments):** a place whose last word is a surname, the tail of a place
  name read by the comma pattern, and a pair of short all-caps syllables the name data does not know
  are no longer reported as `PERSON_NAME`. Measured on main @ 2fb4719 with `--config /dev/null`, this
  repository's own files reported `Hong Kong` at 100, `Middle East` and `Flushing Meadows` at 91,
  `La Paz` at 91, `NEM MIN` and `EI LUO` at 92, and the second word of one city plus the next city as
  `Surname, Given` at 99, each at HIGH. A whole-phrase list (keyed on the entire value, like the
  font-family list, so no word of it is silenced in a real name) takes the measured places; the comma
  pattern no longer starts inside a place after a toponym prefix the name data does not know; and an
  all-caps candidate made only of syllables of three letters or fewer needs every syllable to be in
  the name data. The new golden decoy case reads 10 findings (4 HIGH) on main and none on the branch;
  the names that share a word or a shape with these values keep their confidence. A street name read
  as a person is not part of this change ([#935](https://github.com/awslabs/ferret-scan/issues/935)).
- **personname (street names):** the words of a numbered street (a house number, one to four
  Title-Case words and a street type such as Lane or Blvd) and a street type followed by a town that
  the comma pattern read as `Surname, Given` are no longer reported as `PERSON_NAME`. Measured on
  main @ 3aa380e with `--config /dev/null --confidence all`, four street lines quoted from this
  repository's own comments reported 6 `PERSON_NAME` findings at 67-93 (4 HIGH); the branch
  reports none, and `US_STREET_ADDRESS` still reports both streets, so the bytes stay redacted when
  both checks run. A person whose surname is a street type keeps their confidence when no house
  number is in front of the name or the given name is one the name data knows
  ([#935](https://github.com/awslabs/ferret-scan/issues/935)).
- **personname (comma lists):** in a comma-separated list, the last word of one item and the next
  item are no longer reported together as a `Surname, Given` name. Measured on main @ 3aa380e with
  `--config /dev/null --confidence all --checks PERSON_NAME` over `internal/validators/personname/`,
  11 comma-form spans taken across a list comma (8 at HIGH, 93-100) are gone. The span was what
  redaction rewrote, so it masked the tail of one name and all of the next and left the rest of the
  first in clear; each name in a list is now reported, and redacted, on its own. `Surname, Given`
  written alone keeps its score, and so does a two-item list of single words, which reads the same.
  The inverted first author of a reference list keeps its score too: when the next item is a person
  written `Given Surname`, the list is one of people, not of places. Measured on the 639-file public
  corpus against main: 37 list spans gone, every one a place, office or role read as a name; 3 real
  names newly reported on their own; 2 real-name occurrences no longer covered, both the given name
  after a Spanish double surname, whose surnames are still reported. A list in which every author
  is inverted cannot be told from a list of single words by shape, and only its last item is
  reported ([#936](https://github.com/awslabs/ferret-scan/issues/936)).
- **ipaddress (`::` identifiers, four-part versions):** three shapes that are not addresses no
  longer read `IP_ADDRESS` 100 HIGH. A `::`-separated identifier segment such as `"::EC2"` is not
  reported: `::/96` (the unspecified address, the loopback and the deprecated IPv4-compatible block)
  joins the non-sensitive ranges, and a match followed by a second `::` is a path, not one address.
  A version quoted beside its own product token (`` `4.3.3.2` out of `LibreOffice/4.3.3.2` ``) is
  held to the product-version ceiling, LOW 55, and one directly after a capitalised name (`Acme
  Server Manager 26.8.0.3`) is no longer lifted by an IP keyword elsewhere on the line, so it stays
  at the context-free cap, MEDIUM 75. Measured on this repository's own lines: 4 findings at 100
  HIGH become 1 dropped, 1 LOW and 2 MEDIUM. Versions are demoted, never dropped, so they are still
  redacted; a labelled or URL-authority address and every public compressed IPv6 address keep
  their score ([#937](https://github.com/awslabs/ferret-scan/issues/937)).
- **phone:** an ISO 6709 point string (the QuickTime `©xyz` / XMP GPS form, `+4012.22-07500.25/`,
  `+40.7128-074.0060+000.125/`) and a decimal written after `00` (`00125.37`, `00074.56695-7`) are no
  longer reported as phone numbers. On the issue's lines `PHONE` reported 8 findings (3 HIGH at 95, 5
  LOW at 15) and now reports none; the numbers nearest the rule (the German `+49-911/1234567`, the EPP
  `+1.7035550123`, dotted and `00` forms) keep their findings and scores.
  ([#938](https://github.com/awslabs/ferret-scan/issues/938))
- **ssn, passport (byte counts, passport labels):** a nine-digit value whose own context says what
  else it is no longer reads HIGH. A bare nine-digit run followed by a byte unit (`bytes`, `-byte`,
  `B`, `KiB` and the rest of the IEC and SI family) is reported as `SSN` at no more than LOW 55,
  the ceiling the validator already gives a value whose column header names another identifier,
  and it publishes that ceiling so no document adjustment lifts it; the passport validator no
  longer reports it at all. A value labelled as a passport number, on its line or by a
  `Passport Number` field label on the line above, is held to the same ceiling as an `SSN` unless
  an SSN label is on its line, and keeps its `PASSPORT` finding. Measured on this repository's own
  lines: 4 `SSN` findings at 95 HIGH and 1 `PASSPORT` at 90 HIGH become `SSN` LOW 55 and no
  passport finding, while every value is still reported and redacted; a labelled SSN, hyphenated or
  bare, and a labelled passport number keep their score
  ([#939](https://github.com/awslabs/ferret-scan/issues/939)).
- **otp (`otpauth://` URIs without a secret):** a URI with no `secret=` parameter, an empty one,
  or a placeholder such as `otpauth://totp/...` is no longer reported as `OTPAUTH_URI`; it read
  100 HIGH while the same URI carrying the published example secret read LOW 15. A provisioning URI
  is reported for the secret it holds, which the Key Uri Format makes a required parameter and
  `docs/validators-new.md` already listed as required. Measured on this repository's own lines
  (the validator's help text, its source comment and the validator documentation): 6 findings at
  100 HIGH become 0; every URI that carries a secret, whatever its parameter order or the case of
  the parameter name, keeps its score, and an account name in the URI's label is still reported
  by the email validator ([#940](https://github.com/awslabs/ferret-scan/issues/940)).
- **PDF text extraction**: a PDF whose cross-reference stream or object stream has a corrupt 2-byte
  zlib header is now read instead of skipped. The extractor rewrites each invalid FlateDecode header
  in an in-memory copy (same length, so offsets hold) and retries; the issue's synthetic
  `xref_bad.pdf` and `objstm_bad.pdf` went from 0 findings and "PDF library panic ... zlib: invalid
  header" to the same EMAIL finding as the intact file. Where the stream body is damaged too, the
  disclosure now names the unreadable part ("cross-reference section unreadable", "document catalog
  or page tree unreadable") instead of "PDF library panic".
  [#944](https://github.com/awslabs/ferret-scan/issues/944)
- **web (startup banner):** the `--web` banner no longer suggests exposures. On a loopback bind it
  suggested `--bind 0.0.0.0`, which serves the unauthenticated UI on every interface; it now names an
  SSH local forward of the same port (`ssh -N -L <port>:127.0.0.1:<port> <this host>`). On a
  non-loopback bind it suggested `-p 8082:<port>`, which publishes on every host interface and, with a
  host port other than the server's, fails the Origin check on every POST (403); it now names
  `-p 127.0.0.1:<port>:<port>`. An IPv6 loopback bind is shown as `http://[::1]:<port>`
  ([#951](https://github.com/awslabs/ferret-scan/issues/951)).
- **personname:** a name that appears on one line both bare and inside a longer match
  (`Signed by Jane Doe, witnessed by Dr. Jane Doe.`) is now two findings, so the bare copy is
  redacted too. Overlapping matches were deduplicated by comparing TEXTS, which dropped the bare
  occurrence as "contained" in the titled one wherever it sat; containment is now by span, and the
  occurrence inside `Dr. Jane Doe` still collapses into it. On the issue's fixture `main` left 2
  of 2 names in clear under `simple`, `format_preserving` and `synthetic` (its re-scan reports both
  again); now 0 in `.txt` and `.docx` under all three and in `.doc`, `.xls` and `.ppt` under the two
  they offer. With the titled copy first on the line, `.txt` is fully masked and the OOXML and
  legacy Office writers refuse the file (naming `PERSON_NAME`) where `main` wrote the name in clear
  and reported success. The same text comparison also dropped a name contained in a longer,
  different one anywhere on its line (500 of the 15,931 names on a 256 KiB line of distinct names,
  each a surname prefix of another), and cost O(n²) per line: that line took 35.8 s on `main` and
  5.8 s now.
  ([#966](https://github.com/awslabs/ferret-scan/issues/966))
- **suppressions (generated rules):** `--generate-suppressions` no longer moves a rule it wrote for one
  finding onto another finding of the same run. When a finding with no recorded context and a copy of
  it that records its line were reported together (the secrets validator's one-line PEM findings before
  #979), the copy's empty-context compatibility hash equalled the first finding's hash, generation
  "migrated" the first finding's rule to the copy, and the first finding was reported again on the next
  run: 36 of 36 such PEM findings measured on 2fb4719. A rule whose hash is a current finding's own
  identity is now never migrated
  ([#981](https://github.com/awslabs/ferret-scan/issues/981)).
- **formatters (config provenance):** a project config found in the working directory is now named
  in the report whether or not it narrowed anything, and gitlab-sast and text name it too
  ([#1007](https://github.com/awslabs/ferret-scan/issues/1007)). Before this, `ScanScope` existed
  only for a narrowed run, so a `.ferret-scan.yaml` that disabled nothing was disclosed on stderr
  alone, in every format, and json had no `scan` block at all; gitlab-sast and text dropped the
  config name even on a narrowed run. Now json and yaml carry `scan.config`, junit and sarif their
  config properties, gitlab-sast an `info` entry in `scan.messages[]`, and text a `Config:` line
  after the report. csv stays stderr-only. A run with no config in the working directory keeps
  every byte. ⚠ A json, yaml, junit or sarif report of a run governed by a working-directory config
  now gains the `scan` block (junit and sarif the matching properties), and a gitlab-sast or text
  report one `info` message or `Config:` line; a consumer that compared those documents byte for
  byte against a stored baseline will see the difference.
- **cli (`--quiet`):** a `--file` run no longer prints one `Warning: Skipping <path>: excluded by
  .gitignore` line per path the operator's own `--exclude` or `.gitignore` left out. They are one
  `Note: N path(s) left out as requested (.gitignore: A, --exclude: B)` line, with the paths listed
  under `--verbose` or `--debug`, and `--quiet` withholds it. `--quiet` now also withholds the
  `Suppressed N findings …` line and the `N enabled suppression rule(s) … matched no finding` note on
  `--file`, and the latter on `--stdin` (its `Suppressed` line already was); the counts stay in
  `stats.suppressed` and `stats.suppression_rules_unmatched`. ⚠ A script that grepped stderr for
  `Warning: Skipping` to find excluded paths reads `Note: … left out as requested` (and `--verbose`
  for the list) instead. The pre-commit default (`PRE_COMMIT=1` without `--quiet`) still prints the
  suppression notes, as before; the two TM-13 config Notes are unchanged
  ([#1008](https://github.com/awslabs/ferret-scan/issues/1008), items 1 and 2).
- **tabular (CSV/TSV column headers):** a two-column file is now read as a table when it has the
  evidence three columns do not need ([#1018](https://github.com/awslabs/ferret-scan/issues/1018)).
  The table reader started at three fields, so `phone,qty` held PHONE at 85 with no header credit
  and `name,passport_number` reported no PASSPORT at all, while the three-column spelling of the
  same data gave 100. A two-column file is a table when both header cells are at most three words
  without a digit, every data row has two fields, and the data holds a digit;
  lists of "surname, forename" lines, prose with a comma per line and all-word tables such as `name,city` still
  read as text. Measured on main with synthetic values: `phone,qty` with one data row: PHONE 85, now 100;
  `name,passport_number` with three rows: 0 findings, now 3 PASSPORT.
- **phone:** the sixteen other blocks of 1,000 numbers Ofcom reserves for TV and radio drama are held at
  LOW 15 with the ceiling published, as the four already held are: `0113`, `0114`, `0115`, `0116`,
  `0117`, `0118`, `0121`, `0131`, `0141` and `0151` `496 0000`-`0999`, `0191 498 0xxx`,
  `028 9649 6xxx`, `029 2018 0xxx`, `0808 157 0xxx`, `0909 879 0xxx` and `0306 999 0xxx`, nationally or
  as `+44`/`0044`. On a labelled line the first and last number of each block read `PHONE` 100 HIGH and
  now read 15 LOW; every one is still reported, so still redacted. A number one digit outside a block
  keeps its 100. ⚠ Northern Ireland's block is `028 9649 6xxx`, as Ofcom's page lists it; the
  `028 9018 0xxx` block that older copies of the table give is not held.
  ([#1019](https://github.com/awslabs/ferret-scan/issues/1019))
- **redaction (`--redaction-strategy synthetic`):** a synthetic SSN replacement is never a
  Luhn-valid nine-digit number any more ([#1020](https://github.com/awslabs/ferret-scan/issues/1020)).
  The 666 and 9xx areas the generator draws lead with 6 and 9, which the Canadian SIN check accepts,
  so about one draw in ten passed it and could re-detect as `CA_SIN` in the redacted copy. Measured
  on main over 100,000 draws: 10,111 were Luhn-valid and 7,597 of those lead with a digit a SIN may
  start with; now 0 of 100,000. A draw that would pass has its last digit moved, so the other nine in
  ten are exactly as before.
- **nationalid:** up to two filler words (`is`, `es`, `é`, `number`, `no.`, `nº`) may stand between a
  label and its value, so "Our Social Insurance Number is" and "Employee SIN number is:" followed by a
  valid number are read; before, they reported nothing and the value stayed in clear in a redacted
  copy. At most two words: a longer clause between the label and the digits is still not read.
  ([#1021](https://github.com/awslabs/ferret-scan/issues/1021))
- **phone:** the six blocks of 10,000 numbers ARCEP reserves for audiovisual works (`01 99 00`,
  `02 61 91`, `03 53 01`, `04 65 71`, `05 36 49` and `06 39 98`, each followed by any four digits) are
  held at LOW 15 with the ceiling published, as NANP's `555-0100`..`0199` and Ofcom's drama blocks are.
  Written `+33 1 99 00 47 18`, `+33199004718`, `0033 1 99 00 47 18`, `+33 (0)1 99 00 47 18` or
  nationally without spaces (`0199004718`), the first and last number of each block read `PHONE` 100
  HIGH and now read 15 LOW; every one is still reported, so still redacted. A number one digit outside
  a block keeps its 100. ([#1026](https://github.com/awslabs/ferret-scan/issues/1026))

### ⚡ Performance

- **redaction (plain text):** redacting a text file no longer rebuilds the whole document and
  re-copies it into the position correlator once per finding, so the plain-text redactor's own
  work now grows with the number of values instead of with values times file size
  ([#1005](https://github.com/awslabs/ferret-scan/issues/1005)). The redacted copies and the audit
  log are byte-identical to the previous release's. The completeness sweep that runs after the
  positional pass is unchanged and is still quadratic in the number of distinct values; it now
  accounts for most of the remaining time on files with more than about 8,000 findings.
- **redaction (completeness sweep):** the pass that removes every remaining copy of a reported value
  after a text file is redacted, and the check that no reported value survives in a written copy, now
  look for all values in one pass over the document instead of one pass per value, so their cost
  grows with the number of distinct values instead of with values times file size
  ([#1005](https://github.com/awslabs/ferret-scan/issues/1005)). On a synthetic file with one distinct
  email per finding the sweep took 0.62 / 2.0 / 7.8 / 29 s of CPU at 4,000 / 8,000 / 16,000 / 32,000
  values and takes 0.09 / 0.16 / 0.29 / 0.61 s. The redacted text, the list of swept values, the order
  replacements are generated in and every error message are unchanged.

### 📚 Documentation

- **pkg/redact (package doc):** the thread-safety section no longer names a cross-validator signal
  processor and a confidence calibrator in `internal/validators/enhanced_integration.go`, a file
  the v2 refactor removed with both. The state a shared `Engine` serializes on is the dual-path
  bridge's metrics, which every `Redact` call updates under the bridge's mutexes; the advice to pool
  one engine per worker under high concurrency stands
  ([#774](https://github.com/awslabs/ferret-scan/issues/774)).
- **help (`--help PHONE`), phone README:** the Reasonable Length factor no longer says only "Must be
  7-15 digits". It says that a leading `+` counts toward the 15, and names the E.164 gate a `+` or
  `00` number is also held to since the international forms were added for
  [#889](https://github.com/awslabs/ferret-scan/issues/889): an unassigned country code or more
  than 15 digits caps the number at 15, and so does a national length its code's plan does not
  allow unless phone evidence is on the line. The phone README lists the gate's ceiling and the
  ceiling for a number after a word that is not a phone label beside the two it had.
- **help (`--help CREDIT_CARD`, `--help PHONE`), validator READMEs:** the credit-card page now
  describes `CARD_TRACK_DATA` (Track 1, Track 2, URL-encoded Track 2, EMV tag 57) and
  `CARD_SECURITY_CODE` (labelled CVV2/CVC2/CID): what each matches, how it is scored and how each
  strategy redacts it ([#905](https://github.com/awslabs/ferret-scan/issues/905)). It no longer lists
  a `PRIVATE_LABEL_CARD` type, which nothing emits (a card starting with 8 is reported as
  `CREDIT_CARD`), or JCB prefixes 2131 and 1800, which are not typed as JCB. The phone page names the
  international display forms, `tel:` URIs and vCard `TEL` values added for
  [#889](https://github.com/awslabs/ferret-scan/issues/889), and both the page and the phone README
  list Ofcom's three drama ranges beside NANP's 555-0100 to 555-0199 as reserved numbers held at 15.
- **docs and help**: `--help` text for `--quiet` says it also withholds the suppression and exclusion notes; `--help passport` and the passport README list the German, current-Canadian and French shapes behind a label and Germany's `D<<` MRZ code; the secrets README describes password hashes, JWK private members, non-literal values, value span bounds, the allowlist pragma, the provider table and the published-example ceiling; the README lists `NATIONAL_ID` (twenty validators); `--explain` names the five NATIONAL_ID types by country ("a Brazilian CPF"); `docs/suppression-system.md` documents `partialFingerprints["ferretFindingIdentity/v1"]`; the web `/export` is documented as taking `scan_ids` ([#983](https://github.com/awslabs/ferret-scan/issues/983)).

## [v2.6.0] - 2026-11-10

### ⚠️ Breaking Changes

- **cli (redaction):** a redaction audit log that cannot be written or validated now fails the run:
  `Error: Failed to export redaction audit log: …` and exit `1`, as for an `--output` that cannot be
  written, from `--redaction-audit-log` and from the `redaction.audit_log_file` / `index_file` config
  keys alike ([#865](https://github.com/awslabs/ferret-scan/issues/865)). It was a `Warning:` at exit
  `0`, so a run asked for the compliance record could finish green without one. Measured with
  `--redaction-audit-log /dev/null/audit.json`: exit `0` before, plain and with
  `--fail-on-incomplete`; exit `1` now in both and in pre-commit mode. The redacted copies already
  written are left in place, and the run stops before the findings report. A log path whose
  directory does not exist is such a failure: create the directory first.
- **suppressions:** a suppression rule that carries a key other than `id`, `hash`, `reason`,
  `enabled`, `created_by`, `created_at`, `last_seen_at`, `expires_at`, `reviewed_by`, `reviewed_at`
  and `metadata`, or a `metadata` key with one of those names, no longer suppresses, and a file whose
  `version` is not `"1.0"` suppresses nothing; each case is named on stderr with its line. Before,
  such a rule applied with the key silently ignored, which made a misspelled expiry permanent
  ([#866](https://github.com/awslabs/ferret-scan/issues/866)). To migrate, move a custom rule key
  under `metadata:` (under a name that is not a rule key), correct a misspelled one, and set
  `version: "1.0"`. No finding hash changes, and a file the tool generated is unaffected.
- **suppressions (identity):** rules written or migrated by this version use hash formula v5, which
  older binaries do not read. For a finding with whitespace or a `\r` at the outer edge of its context
  windows or its value, the v5 hash differs from the v2 hash those binaries compute, so they stop
  matching that rule: on this repository's own tree, 8,453 of the 13,330 rules a regeneration writes
  (mostly findings on indented lines), and 17 of the 368 rules for the golden-corpus inputs. Every other
  rule is the same hash under both. Upgrade every binary that reads a shared suppression file before
  regenerating it ([#885](https://github.com/awslabs/ferret-scan/issues/885)).
- **cli:** `--stdin` with an unknown `--profile`, or with a `--suppression-expires` /
  `suppressions.expires_in` value that does not parse, now exits `1` before reading stdin and writes
  nothing to stdout, as `--file` does; it used to scan with the defaults, or accept the value, at
  exit `0` ([#887](https://github.com/awslabs/ferret-scan/issues/887)). In the redaction gateway a
  mistyped profile that adds an internal-URL pattern passed the URL through in clear with 0 bytes on
  stderr. On `--stdin`, `--disable-ip-types` now removes the sub-types it names, so a pre-commit run
  can exit `0` where it exited `1`. On `--file`, `--disable-ip-types` now outranks a profile's
  `disabled_types`, as documented: the flag's list replaces the set config and profile chose, and the
  Note names the flag's sub-types (measured: a profile disabling patent plus the flag disabling
  copyright used to hide patent and report copyright; it now does the reverse). No finding text, line
  or type changes, so no suppression hash moves.
- **phone (suppression rules for widened numbers):** a PHONE finding that now covers the whole
  number has a different text from the one it had, so a suppression rule written for the shorter
  span no longer matches it and the finding is reported again: `+1 297 201 0052` (was
  `297 201 0052`), `1-888-201-0055` (`888-201-0055`), `297-201-0056 ext 27` (`297-201-0056`),
  `+1 (297) 201-0054`, `+39 310 101 1057` and `+44 (0)161 496 0815` (whose tails were US_Dashed
  findings), `+44 207 946 0372` (two findings become one), and `00CC`/`+CC` numbers that were cut
  after a group (`0033 1 99 00 47 18`, `+55 11 91010-1050`, `+49 30 23125-417`). Measured with
  rules generated by the previous release and enabled: of its 52 findings on the issue's
  reproduction set, the 24 that keep their text are still suppressed and counted, the 28 widened
  ones resurface. A finding the E.164 gate caps at LOW keeps matching rules written by the current
  formula, which leaves confidence out, but no longer matches a legacy v1 rule, which hashes it.
  New findings (`tel:` URIs, vCard values, display forms) can make a scan that was clean exit
  non-zero. Review the resurfaced findings and regenerate their rules with
  `--generate-suppressions` ([#889](https://github.com/awslabs/ferret-scan/issues/889)).
- **creditcard (track data and security codes):** with `--redaction-strategy synthetic`, a file or
  `--stdin` input holding a labelled security code is now refused instead of written with the code
  in cleartext: the synthetic card generator keeps a value's first four digits, so it writes a
  three- or four-digit code back unchanged and the output check refuses the result (a file is listed
  as not redacted and `--stdin` exits 1; `pkg/redact` still returns the code unchanged). A frame
  under `synthetic` keeps its Track 1 name and gets random digits after its first four, which left a
  Luhn-valid PAN in 27 to 34 of 300 measured Track 2s (five runs). `--pre-commit-mode` now blocks a
  commit holding a Track 1, a Track 2 or a tag 57 value, which score 100 HIGH (a bare Track 2 PAN is
  75 MEDIUM and did not); a labelled code takes its card's score, and one with no card within three
  lines is 40 LOW and does not block. A rule that suppresses a Track 2 PAN still suppresses it; the
  Track 2 frame on the same line is a new finding
  ([#905](https://github.com/awslabs/ferret-scan/issues/905)).

### 🔒 Security

- **build (go 1.27.3):** move every Go pin to **1.27.3**, which carries the fix for the one open Go
  1.27.2 standard-library advisory, GO-2026-6809 / CVE-2026-111943 in `crypto/x509`: `Verify` now
  refuses a set of intermediate certificates that are no longer trusted, for the platforms whose
  system trust store is not updated without further action. The two open code-scanning alerts on
  `main` — #3842 (Trivy, HIGH) and #3843 (Grype) — are readings of the `ghcr.io/awslabs/ferret-scan:main`
  image built at v2.5.5, where the binary's embedded `stdlib` is go1.27.2, and the fixed versions
  both scanners name are 1.26.10 and 1.27.3. `.go-version` is the single source: `release.yml`,
  `pypi-publish.yml` and `go-test.yml` install it, and `scripts/go-version.sh all` propagated it to
  `go.mod` (unchanged at `go 1.27`), `.gitlab-ci.yml` and the Dockerfile builder, whose
  `golang:1.27.3-alpine` digest `sha256:b8c9b82a…` was checked against `public.ecr.aws` before
  adoption: every platform in the index, including linux/amd64 and linux/arm64, carries
  `GOLANG_VERSION=1.27.3` (built 2026-10-20 to 2026-10-22). `make check-go-version` is green on the
  branch. The `:main` image and its two alerts refresh on the merge to `main`; the published release
  artifacts — the v2.5.5 binaries, Homebrew formula, PyPI wheel and `:latest` container — stay on
  1.27.2 until the next tag is cut from this pin.

### 🚀 Features

- **medicalid (UK NHS and Scottish CHI numbers):** new `MEDICAL_ID` subtypes `NHS_NUMBER`
  (England, Wales, Isle of Man; Northern Ireland's H&C number shares the format) and `CHI_NUMBER`
  (Scotland), reported only beside a label bound to the value
  ([#859](https://github.com/awslabs/ferret-scan/issues/859)). No type owned them before: a
  labelled NHS number was reported only as a US/CA `PHONE`, so format-preserving redaction kept its
  last four digits, and `CHI number: 150100 0004`, `{"nhsNumber": "9990000018"}` and
  `{"chiNumber": "1501000004"}` reported nothing and stayed in cleartext under
  `--enable-redaction`. A bound value with a valid mod-11 check digit (and, for a CHI, a real DDMMYY
  date) scores 90; one that fails either is reported at 40 or less, not dropped. The bindings are a
  label or key right before the value (`NHS number:`, `nhs_number`, `nhsNumber`, `<chiNumber>`), its
  column header, a label line above, the FHIR system `https://fhir.nhs.uk/Id/nhs-number` and HL7
  `^^^NHS^NH`; a bare `NHS` or `CHI` never binds, because the check digit alone passes 9.09% of
  random 10-digit strings and every numeric ISBN-10. NHS England's never-issued `999` range and
  repdigits are capped at 15 with `confidence_ceiling`. `PHONE`, `MRN` and `NPI` findings are
  unchanged, and a value they share with an NHS or CHI finding is now masked in full. Measured on
  the issue's 17 cases: every one reports its new type (the `999` ones at 15) and nothing in
  cleartext; on 1,000 generated values per population every labelled layout is HIGH; `--checks
  MEDICAL_ID` on 25,511 real files and all checks on ferret's own tree are unchanged. The new
  findings appear unsuppressed once, since `Type` is part of the suppression hash.
- **driverslicense (GB DVLA, Ontario, Quebec):** `DRIVERS_LICENSE` reports a Great Britain DVLA
  driver number (`GB_DVLA`: 16 characters, or 18 with the issue number, contiguous or in 5/6/5
  groups) and Ontario and Quebec licences written with hyphens (`CA_ON` `A1234-12345-12345`, `CA_QC`
  `A1234-123456-12`). Each gave no finding of any type on main, under any label, so the number
  stayed in cleartext under `--enable-redaction`; a DVLA number encodes the holder's surname,
  birth date and sex. A GB value must also pass the DVLA layout (birth month 01-12 or 51-62, day
  01-31, surname letters then 9-padding, initials), and an Ontario or Quebec value must not be one
  segment of a longer hyphenated token. On main, 0 of 12 GB display variants were reported; now 12
  of 12 (95, or 85 with the label on the line above); 500 GB-shaped values with an impossible month
  or day stay unreported. The issue's onboarding record now redacts 4 of its 5 licence numbers
  (main: 1); the fifth is an India number, which stays out of scope with the other jurisdictions
  listed in `docs/validators-new.md`. Contiguous Ontario and Quebec numbers keep their US format
  names (`NJ_1L14D`, `FL_MI_1L12D`), and a file with no finding before may report one now
  ([#861](https://github.com/awslabs/ferret-scan/issues/861)).
- **ssn (ITIN):** the SSN validator now reports IRS Individual Taxpayer Identification Numbers as a
  new type, `ITIN`, under `--checks SSN`, as the credit-card validator reports `VISA`. Every area of
  900 or above was rejected as an invalid SSN, so `ITIN: 912-70-3456`, `SSN: 912-70-3456` and
  `Taxpayer ID: 912-70-3456` reported nothing and stayed in cleartext under `--enable-redaction`: 60
  seeded ITINs were 0/60 in each display form and are 60/60 now (HIGH when labelled, MEDIUM as a
  bare `9XX-XX-XXXX`). A separated `9XX-XX-XXXX` or `9XX XX XXXX` is always checked, nine bare digits
  only under an `ITIN` or `Individual Taxpayer Identification Number` label; that gate adds 0
  findings on the Go 1.27.3 tree and the Go module cache (26,858 files) and on 400 Chilean mobiles
  (`+56 9XXXXXXXX`), where accepting every form added 70 and 168. The SSA advertising block
  `987-65-4320`..`4329` and `999-99-9999` are never reported. No existing finding changes type, text,
  line, confidence or suppression hash; `ITIN` is a new SARIF `ruleId`, and a HIGH-gated pre-commit
  hook can now fail on a labelled ITIN ([#884](https://github.com/awslabs/ferret-scan/issues/884)).
- **redaction (synthetic):** a synthetic SSN no longer draws a 9xx area with an ITIN group: with the
  old generator 63-80 of 300 synthetic replacements re-detected as `ITIN`, now 0
  ([#884](https://github.com/awslabs/ferret-scan/issues/884)).
- **suppressions (re-anchoring):** `--generate-suppressions` now moves a rule whose finding moved to
  another line, instead of leaving it matching nothing and appending a disabled duplicate. A rule moves
  only to the same value on the same line text in a file of the same name, only when the move is
  one-to-one (a repeated line is left alone), and only its `hash`, `metadata.line_number` and
  `last_seen_at` change; scan-time matching stays exact, and the run that regenerates is not affected.
  On the issue's 39-file set (473 rules generated at v2.4.0, 612 findings at the v2.6.0 development
  head), one regeneration re-anchored 253 rules and refused 5, and the rescan suppressed 492 findings
  instead of 238; the file holds the 473 rules plus 120 new ones, where it used to grow to 846. The
  search makes at most 500,000 comparisons per run (`MaxReanchorComparisons`, about 0.6 s), and a run
  that reaches the limit says so ([#885](https://github.com/awslabs/ferret-scan/issues/885)).
- **suppressions (generation report):** `--generate-suppressions` prints what it did (rules added,
  refreshed, re-anchored and migrated, and the rules it left alone as ambiguous, unmatched or not
  evaluated) on `--file` and `--stdin`, instead of the fixed "existing rules had last_seen_at updated,
  new rules added" it printed whatever had happened
  ([#885](https://github.com/awslabs/ferret-scan/issues/885)).
- **passport (letter case):** a passport number written with lowercase letters (`gk123456`,
  `Gk123456`, `de1234567`) is now detected and redacted when a passport label sits right before it
  ([#888](https://github.com/awslabs/ferret-scan/issues/888)). The US, Canadian and EU shapes matched
  `A-Z` only, so 0 of 13 labelled lowercase or Title-case values were reported by any validator, and
  `printf 'Passport Number: GK123456\nPassport Number: gk123456\nPassport Number: Gk123456\n' |
  ferret-scan --stdin --enable-redaction --checks PASSPORT` masked the first line only. Now 12 of 13
  are reported, with the confidence and bucket of their uppercase twin, and all three lines are
  masked. A value containing a lowercase letter is reported only when a passport label ends at most
  50 bytes before it (`Passport Number:`, `passport_number:`, `passport no is`, `showed passport`),
  its CSV column header names a passport, or it begins the line under a passport field label, and
  it is not a placeholder (`redacted1`, `tbd123456`, `invalid01`). Without that gate the same change reported 19
  false positives in 10 of 12 decoy files that mention passport near a lowercase id (logs, a
  `passport.js` comment, a `.../passport:v20241012` image tag) and all 9 labelled placeholders at
  85; with it, none. Not covered: a lowercase value whose label comes after it. Uppercase values,
  uppercase placeholders and the MRZ (uppercase only, per ICAO 9303) are unchanged. Letters are
  ASCII only: the patterns spell `[A-Za-z]`, not `(?i)`, which in Go also matches U+212A (Kelvin
  sign) and U+017F (long s).
- **output (narrowed runs):** a report from a run that did not look at everything now says so. When
  a check did not run, a confidence band is hidden or a detection sub-type was disabled (by
  `--checks`, `defaults.checks`, a profile, the pre-commit profile, `--confidence` or
  `disabled_types`), json and yaml gain a `scan` object beside `stats` (`checks_run`,
  `checks_not_run`, `checks_not_applicable`, `confidence_levels`, `profile`, `config.source`,
  `suppressions.rules_enabled` and `tool` with a 12-hex commit), junit gains `<properties>` on the
  `security-scan` suite, sarif gains `ferretScan*` keys in `run.properties`, `ferretScanCommit` on
  the driver and one `warning` on the existing `ferret-scan/detection-disabled-by-config`
  descriptor when checks did not run (`executionSuccessful` stays `true`), gitlab-sast gains
  `scan.messages`, and text gains one `Scope:` line (not in pre-commit text); csv has no slot
  ([#904](https://github.com/awslabs/ferret-scan/issues/904)). Measured on the issue's file with a
  copyright notice and an email address: `--checks SSN`, `defaults.checks: SSN` in a `--config`,
  `--profile ci` and `--profile precommit` gave a report byte-identical to a clean scan of a
  neutral file in all 7 formats, and now differ in all but csv. A run that ran in full gets none of
  this: its output is unchanged byte for byte in every format, as is every golden snapshot. Keys
  are additive only; exit codes and suppression hashes are unchanged. The descriptor's text now
  says checks or sub-types.
- **creditcard (card track data and security codes):** magnetic-stripe Track 1 and Track 2 data
  (ISO/IEC 7813, a URL-encoded Track 2 included), EMV Track 2 Equivalent Data (tag 57, bare or
  inside TLV hex) and a labelled card security code (`CVV: 123`, `cvv=123`, `"cvv": "123"`,
  `CID 1234`) are now reported and redacted
  ([#905](https://github.com/awslabs/ferret-scan/issues/905)). On the issue's 40 synthetic files
  main reported no Track 1, tag 57 or URL-encoded Track 2 at all, PAN included, ended each Track 2
  finding at its `=` and reported none of the 11 labelled codes, so `--enable-redaction` left 15 of
  36 PANs, all 27 expiry and service codes, all 11 cardholder names and all 11 codes in cleartext. A
  frame is now reported whole, beside its PAN, under the PAN's card type with `card_frame`
  (`track1`, `track2`, `emv57`) in its metadata, scored as its PAN plus one card word (100 on the
  issue's files). A code is a `CREDIT_CARD` finding with `card_frame: security_code` whose text runs
  from its label to its last digit, at the confidence of the best card within three lines, or 40
  with none in reach; `cid`, `csc`, `cvn` and `security code` are reported only with a card in
  reach. Under `simple` none of those values survive; under `format_preserving` no PAN, expiry,
  service-code or code digit does, but the card mask still keeps a Track 1 name and a frame's last
  four digits until the frame has a type of its own. Every finding main reports is unchanged, byte
  for byte, and the issue's decoys (`CID 1234 called at 09:14`, `csc : 2014-09-25`,
  `<cid:1234@mail.invalid>`, `cvn := 123`) report nothing.

### 🐛 Bug Fixes

- **secrets (kebab-case keys, `X-Api-Key`):** a key spelled with a dash is detected like the same
  key spelled with an underscore. Every multi-word stem in both keyword lists was spelled `_?`
  (`api_?key`, `private_?key`, `access_?token`, ...), so `api-key=`, `private-key:`, the
  `X-API-KEY:` header and `curl -H "X-Api-Key: ..."` matched no pattern and reported nothing at any
  confidence while `api_key=` reported the same value at 100. The stems are now spelled `[_-]?`, the
  quoted JSON/dict key pattern also takes the HTTP header prefix `x-` (`{"x-api-key": "..."}`,
  `{'X-Api-Key': '...'}`), and the AWS secret-key label gate reads `aws-secret-access-key` (the
  GitHub Actions input name) as it reads `aws_secret_access_key`. Under the same document type the
  dash spelling reports the same value, type, confidence and detection method as the underscore
  spelling; the document-type heuristic does not count a dashed key as a configuration line, so a
  file of dashed keys can score up to 15 lower. Additive: every span the old patterns matched is
  matched at the same position with the same capture, so no existing finding changes its text or
  its suppression hash. Measured on main vs this branch: the issue's 11 dashed lines, nothing to
  `API_KEY_OR_SECRET` 85 (97-100 for the quoted JSON and dict headers); 18,867 files of public
  repositories holding 1,595 dashed-key lines, +67 findings, 0 lost, 0 changed, each of the 67 what
  main reports for the same file with the key spelled with an underscore; 21,439 third-party files
  (Go module cache, Python site-packages, `/usr/share/doc`), no change; golden corpus and
  `make score` unchanged ([#764](https://github.com/awslabs/ferret-scan/issues/764)).
- **secrets (line pre-check):** a `"url"`, `"checksum"` or version/boolean member anywhere on a line no
  longer switches off token and keyword detection for that line
  ([#765](https://github.com/awslabs/ferret-scan/issues/765)). `containsSecretIndicators`, the pre-check
  in front of the keyword pass, ran three whole-line substring checks before its provider-literal
  admits, and a hit dropped the line: one `"url": "https://github.com/…"` member, a
  `"bucket": "shared-assets"` beside a `"checksum"` key (`shared` holds `sha`) or a trailing
  `"verbose": true` hid an AKIA key ID, a `ghp_`/`glpat-`/`xoxb-` token, a JWT or a keyword-assigned
  password anywhere else on it. Nothing reached the redactor, so no redacted copy was written,
  `--pre-commit-mode` exited 0 and the `--stdin --enable-redaction` gateway passed the token through.
  Measured on v2.5.5 with the issue's nine trigger files and their one-word controls: seven reported
  nothing where the control reported every value, one (`"url"` beside a 40-character password) lost
  its AKIA key ID on every draw and the password on 10 of 31, and one reported only the token that
  #766's URI source finds outside the pre-check; 99 of 143 cells of 13 secret shapes × 11 trigger
  contexts reported nothing; `glpat-`, `xoxb-`, AKIA, JWT and 12–20-character passwords were found 0
  of 40 times after a `"url"` or `"integrity"` member and 40 of 40 after `"name"`. Now the
  provider-literal admits (JWT, every provider prefix, PEM markers) run first, and the three checks
  are replaced by one veto that skips a line only when it is wholly one benign manifest member — a
  version under 20 bytes, a boolean, an SRI digest or a URL with no user info, query or `=` — with no
  keyword stem anywhere on it, and was skipped before. Every trigger now reports what its control
  reports (31 of 31 seeded draws), all 143 cells and every matrix cell (40 of 40) detect the value,
  the lockfile decoy stays silent, both redacted copies hold no value, both pre-commit runs exit 1
  and the gateway emits no token. **New findings only:** on the matrices,
  the reproduction, 39 public npm lockfiles and 3,691 public files that hit one of the old checks, no
  existing finding changes type, text, line or confidence, and main's suppression rules still suppress
  every one of them; on a line whose token in URL user info is also a provider literal, the finding's
  `detection_method` now reads `keyword_pattern` instead of `uri_userinfo`. One shape, absent from all
  of those sets, does change an existing finding: a password in the user info of a `"url"`,
  `"resolved"` or `"homepage"` URL on a registry or forge host whose user name ends in a keyword stem
  (`https://deploy-token:<pw>@registry…`) is now reported, as on every other line, as the keyword
  pass's wider `<pw>@host/path` span, so a rule written against the narrower finding must be
  regenerated. The veto still skips 99.1% of the lockfile lines the old checks skipped; SECRETS CPU on
  those lockfiles is 3–6% above v2.5.5 (deleting the checks outright measured 2.7x).
- **redaction, pkg/scan, pkg/redact (cut-short coverage):** a redaction that could not examine all of
  its input now fails on every sink the way `--file` always has, and a fired validator budget keeps
  what it found instead of discarding it and re-running the file
  ([#770](https://github.com/awslabs/ferret-scan/issues/770)). Measured on v2.5.5: `--stdin
  --enable-redaction` exited 0 under `--fail-on-incomplete` on a cut-short scan (a 1ns budget, a log
  over the 5 MiB `CLOUD_RESOURCES` cap, `SSN=300ms` on 20,000 records), and in pre-commit mode `--stdin`
  printed 0 bytes of disclosure; `Engine.Redact` returned `err == nil` with the input unredacted for a
  pre-cancelled context, for 1, 100 and 200 ms deadlines (0 of 6,000 findings) and for a 5.8 MB
  `CLOUD_RESOURCES` request; `RedactFile` copied an unparseable `.pdf` byte-identical to the output
  path, and a log over the cap with 5,518 of 5,518 ARN lines in clear, at `err == nil`; `ScanText` and
  `ScanFile` ignored their context (30,000 of 30,000 findings under a pre-cancelled one). Now
  `--stdin` exits 3 under the flag on both of its paths and prints a one-line notice in pre-commit
  mode; `Engine.Redact` returns an error wrapping the new `redact.ErrIncomplete` and the cause, with
  the partial `Result` alongside (`Incomplete`, `IncompleteReason`, both also on `AuditRecord`);
  `RedactFile` and the new `RedactFileContext` return an error wrapping the new `scan.ErrIncomplete`
  with `RedactFileResult.Coverage` set (a pointer, so the struct stays comparable) and write no
  passthrough copy; `ScanText` and `ScanFile` return `(nil, ctx.Err())` for a context done at entry
  and the partial result with an error wrapping `ctx.Err()` when it fires mid-scan, and `ScanText`
  fills `NotExamined`; the web UI's `/scan` runs under the request's context. A fired budget is no
  longer retried as a transient fault (each re-ran every check on the file twice more: `SSN,EMAIL`
  with `SSN=1s` on records.txt cost 7.36–7.44 s CPU, now 3.22–3.29 s); the partial findings are kept
  (`SSN=1s`: 0 → 8,704–9,216 of 20,000 SSNs), scored and annotated exactly as a complete run scores
  them (each identical to its unbudgeted twin, metadata included); and a partial that arrives within
  100 ms of a caller's cancellation is collected (`Engine.Redact` on 2,000 records at a 100 ms
  deadline: 0 → 4,768 of 6,000 findings). Behaviour changes to know: library callers get an error
  where they got `(cleartext, nil)`; `examples/lambda-redact` answers `redaction incomplete` for a
  request over 5 MiB with `CLOUD_RESOURCES` enabled; budgeted runs report more findings and
  `--generate-suppressions` writes more rules; the `--stdin` warning's reason reads `coverage cut
  short: …`. Runs whose budget never fires are unchanged (golden corpus 0 files changed, `make score`
  identical).
- **redaction (overlapping findings):** two findings on one line whose values share bytes are now one
  write over their union, in every writer, so no part of either survives and which one is written no
  longer depends on input order ([#773](https://github.com/awslabs/ferret-scan/issues/773)). Each writer
  applied findings one at a time, locating each by its text in content an earlier write had already
  changed, so the second of two crossing values was skipped: `Residence: 77 August Lane, Boise ID 83702`
  (an address and two names) came out as `Residence: 77 August *********** ID 83702` from `.txt`,
  `--stdin`, `pkg/scan` and `pkg/redact`, as `**************, Boise ID 83702` from `.docx`, and as
  `77 ***********, Boise ID 83702` from legacy `.doc`/`.xls`/`.ppt`, which had no overlap pass at all and
  leaked containment too (`Located at 100 ****************** Blvd`) -- each at exit 0, with an audit log
  reporting `failed_redactions: 0`. For the same bytes reported twice (`PASSPORT` and `SSN` on one
  9-digit number) the writer's sort tied and `sort.Slice` broke the tie by algorithm, which changes at 13
  elements: `Passport number: 512010001` kept its last four digits (`*****0001`) or not depending on how
  many unrelated findings the file held. A group now renders by one rule: a contained finding collapses
  into the widest, as before, except that no original letter or digit inside a contained SECRETS finding
  is copied; the same bytes take the highest-confidence finding's label and keep a character only if
  every finding on them would; crossing findings are masked whole under `format_preserving` and take the
  highest-confidence placeholder under `simple`. Measured over the repository's 1,717 tracked files
  (11,451 findings): of 87 same-span pairs whose types disagree on the last four digits, 32 kept them and
  now 0 do; of 22 crossing pairs, 21 left part of a value in cleartext and now 0 do. Findings,
  recall/precision and suppression hashes are unchanged. A group that cannot be located refuses the file
  instead of writing part of it, and the audit log records one entry per group with every member's type
  in `member_types`. The `secrets_uri_userinfo_email_overlap` snapshot now masks the password's first
  character, which the email's mask used to keep.
- **secrets (a capitalised word after `password:` / `session:`):** an unquoted value that is a
  single word in sentence case, `Checklist` or `Required`, is no longer reported as
  `API_KEY_OR_SECRET`. The prose veto in `plausibleUnquotedSecret` rejected a short all-lowercase
  word (`token: creating`) but not the same word with a capital, and prose capitalises the word after
  a colon: `Onboarding session: Checklist review` reported `Checklist` at MEDIUM 85, and at HIGH 100
  in a document whose first lines are a tab-separated table (+20), where `--pre-commit-mode` blocked
  the commit. A value of one upper-case letter followed only by lower-case letters, under 16
  characters, is now rejected like its lower-case spelling. Stated cost, the same as the lower-case
  rule's: a short sentence-case alphabetic password under an unquoted key is not reported, and as a
  URI password it is kept at LOW (at most 55) instead of being scored. Still reported: the same
  word quoted (`password: "Checklist"`), with a digit or a symbol, in CamelCase, in capitals, and
  from 16 characters (`Correcthorsebatterystaple`). Measured on main vs this branch: the issue's
  prose files, 1 MEDIUM (plain), 2 HIGH (under a tab header) and 3 MEDIUM (a policy document) to
  nothing; the issue's control file, the real password still reported at the same confidence and
  the word beside it no longer reported; `postgres://app:Clustering@...`, HIGH 100 to LOW 55
  ([#787](https://github.com/awslabs/ferret-scan/issues/787)).
- **context (Configuration type from layout):** whether a file is typed Configuration, worth +15 on
  every secrets candidate in it, no longer depends on how the file is laid out. `DetectStructure`
  took every structure's share over each element of a newline split, so a trailing newline added an
  empty line to the denominator; comment and blank lines counted against Configuration; and its key
  pattern was anchored at column 0, so an indented key (INI under a `[section]`, a YAML map) never
  counted. The trailing empty element is now dropped from every share, the Configuration share is
  taken over the lines that are neither blank nor comment-only (`#`, `;`, `//`), and a key may be
  indented. The other shares keep their blank and comment lines: their CSV and TSV patterns are
  layout-sensitive in their own way (any two commas, indentation tabs), and taking them over the same
  subset typed tab-indented Go source TSV, +20 on every finding of every validator. Measured on main
  vs this branch: #785's six credential lines, 85 with a trailing newline and 100 without on main,
  100 both ways; `password=<v>` under three comment lines, 97 to 100; the same keys indented under
  `[db]`, 85 to 100. Golden corpus: 0 findings added or lost, 5 band moves, all MEDIUM to HIGH, each
  a fixture with a trailing newline or indented keys (an `alembic.ini`, a Python module's embedded
  `.env` body, and 2 `PASSPORT` values whose file types CSV once the trailing newline is gone, as it
  does on main without it). An indented `name = value` in source code is a key line too, so a module
  of assignments can type Configuration. `make score` unchanged
  ([#788](https://github.com/awslabs/ferret-scan/issues/788)).
- **otp (hyphenated words as recovery codes):** kebab-case CLI flags, path segments and hyphenated
  prose are no longer reported as `RECOVERY_CODES` on a line that only mentions backup, recovery,
  emergency, 2FA or MFA ([#798](https://github.com/awslabs/ferret-scan/issues/798)). A bare topic
  word anywhere on the line gave it recovery context and the block pattern matches any run of
  hyphenated words, so a runbook line with `backup` in a path reported its flags: `data-bucket` and
  `only-show-errors` from an `aws s3 cp` into `$WORK/backup/data-bucket/`. Measured through the CLI
  on a `.md` file, the issue's six lines reported 16 findings at 50–65 (`update-function-code`,
  `high-risk`, `Multi-Factor`, …) and this repository's own docs, changelog and tests reported 23;
  now none of either. A block with a lowercase letter and no digit is now a recovery code only when
  an explicit `recovery codes` or `backup codes` label precedes it and its groups are equal in length
  (`2FA backup codes: … abcd-efgh`); a block with a digit or with no lowercase letter keeps the old
  rule, and the issue's controls report the same codes at the same confidence. Only findings are
  removed: no remaining finding changes type, text, line or confidence. Trade-off: a digit-free
  lowercase or mixed-case code on a line with only a bare topic word (`MFA backup: …`) is no longer
  reported.
- **otp (lowercase word as base32):** a lowercase English word of 16+ letters on a line that names
  MFA is no longer reported as an `OTP_SECRET`
  ([#800](https://github.com/awslabs/ferret-scan/issues/800)). The lowercase base32 pass uppercases
  a candidate and admits it on `isValidBase32`, which every all-letter string of 16–64 characters
  passes because every letter is in the base32 alphabet, while `isLikelyWord` knows only patterns
  and a short word list. Measured on main with `--show-match` on the issue's two lines:
  `responsibilities` 95 HIGH and `operationalizing` 70 MEDIUM; on similar lines
  `intellectualproperty` and the run-together `configurationsvalidators` scored 90 and
  `cryptographically` 85. Now a digit-free lowercase candidate whose letters are shaped like English
  (vowel share, `y` included, from 1/4 to 3/5 and no run of five consonants) is dropped, and all
  five report nothing. A value with a digit is never tested, so a lowercase secret with a digit
  scores as before (a generated 32-character one: 100 and 80 on the issue's lines), and the
  uppercase pass is unchanged. The cost is the rare digit-free random secret shaped like a word:
  about 0.7% of 16-character lowercase secrets and under 0.01% of 32-character ones, against 3.6% if
  a digit were required.
- **bankaccount (all-caps word as SWIFT/BIC):** an all-caps English word whose 5th and 6th letters
  spell a country code (`CUSTOMER`, `BUSINESS`, `MITIGATIONS`) is no longer reported as `SWIFT_BIC`
  on a line that only talks about banking. `scanSWIFT` waived its all-letter word gate whenever any
  positive keyword was on the line (`bank`, `bank account`, `wire`, `deposit`), then added the
  keyword boost on top, so each word scored 100 HIGH. An all-letter candidate now needs a label
  that names the code (`swift`, `bic` or `iban`); a candidate with a digit (`CHASUS33`) keeps the
  old rule. Measured with the 9,283 English words of 8 or 11 letters that pass the SWIFT structure
  check, one per line beside `bank`: 9,283 HIGH on main, 0 on the branch; 115 real all-letter BICs
  labelled `SWIFT:`, `BIC:` or `IBAN` report unchanged. Trade-off: an all-letter BIC whose line
  names only the bank (`Deutsche Bank DEUTDEFF`) is no longer reported
  ([#801](https://github.com/awslabs/ferret-scan/issues/801)).
- **creditcard (bare digit run with no card word):** a Luhn-valid 13-19 digit run with no group
  separators and no keyword on its line scored 95 HIGH on its digits alone, because
  `calculateConfidence` adds +15 for a known vendor prefix, +10 for non-repeating digits and +10
  for entropy to a base of 60 and nothing required card context for HIGH; one random run in ten
  passes Luhn, so request counters and row counts were reported as confirmed cards. Such a run is
  now held to MEDIUM 75 unless a card word names it on its line, inside an identifier on the line
  (`cardNumber`, `card_number`) or in its CSV column header; group-separated PANs and lines with a
  negative keyword score as before. The ceiling is published as `confidence_ceiling`, so the
  document bridge cannot lift it back: an unknown-vendor counter in a CSV row that the validator
  scored 70 was reported at 90 HIGH on main and is 75 MEDIUM now. The value is still reported and
  redacted. Measured main vs branch: the issue's `Row counter reached 4145723220667500` and bare
  13/14/15/19-digit counters 95 HIGH → 75 MEDIUM; `card: 4145723220667500` (100),
  `4145 7232 2066 7500` (95), `{"cardNumber": "4532015112830366"}` (95) and a `card_number` CSV
  column (100) unchanged; golden corpus and `make score` unchanged
  ([#802](https://github.com/awslabs/ferret-scan/issues/802)).
- **vin (digit runs):** a chat permalink segment of `p` and 16 digits
  (`…/archives/C01ABCDEF/p1762292269161789`), a 17-digit timestamp or a 17-digit numeric ID is no
  longer reported as a VIN when its check digit happens to pass
  ([#803](https://github.com/awslabs/ferret-scan/issues/803)). A passing ISO 3779 position-9 check
  digit, which about 1 in 11 of all 17-character tokens has by chance, admitted the candidate with
  no further test, so these scored 90 HIGH (75 MEDIUM beside a negative keyword such as `example`).
  A candidate with 15 or more digits, no letter in positions 2–8 and no known WMI is now rejected
  even when its check digit passes. Measured main vs branch: the issue's line 75 → none; the
  permalink under a workspace host, with a thread query, in a tab-separated row and bare, and a
  17-digit timestamp and ID, 90 → none. A VIN in a URL query or as a URL path segment, the NA and
  EU fixtures (100) and both edges of the 15-digit threshold (90) report unchanged; no golden
  snapshot and no `make score` figure moves.
- **ssn (URL slug tail):** the nine-digit tail of a profile link such as
  `https://www.linkedin.com/in/michael-o-291135150` is no longer reported as a bare SSN
  ([#804](https://github.com/awslabs/ferret-scan/issues/804)). The candidate pattern's `\b` treats
  `-` and `/` as word boundaries, so the tail was admitted, and nothing read where the digits sat:
  alone on a line it scored 50 LOW, on a tab-separated résumé row the two-tab tabular boost (+25,
  uncapped on a table) took it to 95 HIGH in plain text and in a `.docx` alike, a CSV row reached
  100 HIGH, and a `Social:` label alone gave 95 HIGH. Measured on main with `--show-match`, the
  issue's own lines scored 50 and 30 LOW (its `example.com` address costs the row 65 points). Now a
  bare nine-digit run after `-` or `/` in the path of an `http://` or `https://` URL is a URL
  component and is not reported, and every one of those lines reports nothing. A value is still
  reported, at the same confidence, when the line or its column header names the identifier
  (`SSN`, `tax id`, `employee id`), when it is a query value (`?ssn=`), a fragment or a file name
  (`.pdf`), under `s3://`, `file://` or `ftp://`, in the next JSON or CSV field, in the dashed
  form, or when the same digits also stand alone on the line. Golden corpus and `make score`
  unchanged.
- **bankaccount (cloud account id as US account):** a 12-digit cloud account id on a line that
  names it (`AWS account`, `account id`, `payer`, `management account`, `org id`,
  `subscription id`, `project number`, `project id`, `tenant`) is no longer reported as
  `US_BANK_ACCOUNT` above LOW. A bare account number has no checksum, so any banking word on the
  line (`deposit`, or the AWS product words `savings` and `transit`) admitted the run, the `account`
  proximity boost lifted it to 85 MEDIUM, and the document bridge's +20 tabular boost to 100 HIGH
  in a CSV row. Such a run is now capped at 55 and the cap is published as `confidence_ceiling`, so
  the bridge cannot lift it; it is still reported and still redacted. Measured: the issue's line
  85 MEDIUM on main, 55 LOW on the branch; a CSV row of the same shape 100 HIGH on main, 55 LOW on
  the branch; `Account number: 210987654321` beside `routing` or `bank` stays 100 HIGH
  ([#805](https://github.com/awslabs/ferret-scan/issues/805)).
- **medicalid (Unix timestamp read as an NPI):** a 10-digit Unix timestamp whose own label or unit
  names it as a time is no longer reported as an NPI
  ([#806](https://github.com/awslabs/ferret-scan/issues/806)). One epoch in ten passes the CMS
  NPI-Luhn check by chance, and `evaluateNPI` admitted every Luhn-valid 1- or 2-led run at base 80
  plus line context, so `NPI reconciliation ran at 1751328000 epoch seconds.` reported NPI 90 HIGH.
  Now a candidate between 1000000000 and 2000000000 (2001-09-09 to 2033-05-18) is dropped when the
  token right before it names a time (`at`, `ts`, `timestamp`, `epoch`, `date`, `created_at`, the
  JWT `iat`/`nbf`/`exp`, or `created`/`updated`/`modified` and units written as a field name) or the
  word right after it is a time unit (`s`, `ms`, `seconds`, `epoch`, `unix`), and no NPI label is
  attached: `NPI: 1751328000`, `npi=1751328000` and `NPI 1234567893 seconds` keep their score and
  the TM-11 floor. Measured main vs branch: 19 timestamp shapes went from NPI 90–100 to no finding,
  22 real-NPI controls (1- and 2-led, labelled and not, ending in `00`, time words elsewhere on the
  line) report at the same score, and no existing golden snapshot or `make score` count moved.
- **secrets (masked token with its provider prefix):** a mask that keeps the token's provider
  prefix, `gho_` and 36 `*` as several tools print a token in a log, is no longer reported as
  `API_KEY_OR_SECRET`. The already-masked veto in `plausibleUnquotedSecret` (#522) required the
  value to be entirely `*`, so one kept prefix defeated it. A prefix from the provider grammar
  table followed by at least 8 `*` and nothing else is now masked output, in that veto and in the
  URI user-info disposition table; a `gho_` token with a random body and `gho_****abcd****` report
  exactly as before. Measured on main vs this branch: the issue's line, 75 MEDIUM to nothing in
  plain text and 100 HIGH to nothing in a `.docx` with a tab-separated cover block (+20); the same
  mask as a URI password, 75 to nothing; every table prefix under a stem key, 75 to 85 to nothing
  ([#807](https://github.com/awslabs/ferret-scan/issues/807)).
- **secrets (hex password in URI user info):** a hexadecimal password in URI user info, the shape
  `openssl rand -hex 16` prints (`REDIS_URL=redis://default:<32 hex>@cache:6379/0`), is no longer
  held at 55 LOW, so `--pre-commit-mode` blocks on it. `unlabelledHexIdentifierCap` demotes a bare
  32/40/64-hex value when no secret word is on the line. It read the line for a label, and a URI
  password is labelled by its position in the URI grammar (#766), so a keyword-free URL with a hex
  password was capped while the same URL with a mixed-case password reported 100 HIGH. A URI
  user-info candidate is now exempt from that ceiling, as it already was from the M24 cap; the
  user-info dispositions' own LOW ceiling is unchanged. Measured on main vs this branch: the
  issue's line, 55 LOW (exit 0) to 100 HIGH (exit 1); 40- and 64-hex passwords and a 40-hex token
  in a clone URL, 55 to 100; `ImageUniqueID: "<32 hex>"` stays at 55
  ([#808](https://github.com/awslabs/ferret-scan/issues/808)).
- **secrets (line pre-check, `session`):** `session=` with an 8- to 11-byte value on a line under
  20 bytes is scanned again. `session` is a stem the keyword patterns are compiled from, but the
  pre-check in front of them (`containsSecretIndicators`) admitted keyword lines through a hand
  list with no word for it, and its generic fall-through admits a line with `=` or `:` only from
  20 bytes, so `session=Ab3dEf7h` reported nothing while `token=Ab3dEf7h` reported 100. The
  pre-check now admits every stem beside an `=` or `:` at any length, through `lineHasKeywordStem`,
  the matcher derived from the stem lists, so a stem cannot be left without an admit; a new guard
  test checks a minimal assignment for every stem. Measured on main vs this branch: the issue's
  four lines of 16 to 19 bytes, nothing to `API_KEY_OR_SECRET` 100, the same as `token=`; the 20-
  and 21-byte lines unchanged at 100; generated npm lockfiles of 4,000 to 16,000 packages, 0
  findings on both and SECRETS CPU within noise
  ([#815](https://github.com/awslabs/ferret-scan/issues/815)).
- **cli (pre-commit not-examined notice):** the one-line `--pre-commit-mode` notice for files that
  were not fully examined now names the cause instead of reading `(contents unreadable)` for every
  one ([#817](https://github.com/awslabs/ferret-scan/issues/817)). The line was one `Fprintf` with
  that literal, written while the unreadable channel was the only one feeding it, so a file a
  `--validator-budget` cut short and a `.pdf` holding plain text, both read in full, sent the
  developer to permissions and encodings. It now prints the full report's own labels
  (`unscannedCause.String()`), one alone or a count each in the full report's order. Measured on
  main after v2.5.5: the issue's `--validator-budget all=1ns` run, a 1 MB file under `PHONE=1ns`,
  the `.pdf`, a chmod-000 file and a three-cause directory all printed `(contents unreadable)`; they
  now print `(coverage cut short)`, `(coverage cut short)`, `(cannot parse)`, `(cannot read)` and
  `(1 cannot read, 1 cannot parse, 1 coverage cut short)`. On a cut-short in a run that exits 0 the
  line ends with the full report's `Add --fail-on-incomplete to make this a non-zero exit (3).`,
  withheld when the gate is already on (flag, config or profile: exit 3) and when a finding blocks
  the commit (exit 1). Exit codes, the full report and machine formats are unchanged.
- **otp (uppercase word as base32):** an English word of 16+ letters written in capitals on a line
  that names OTP or MFA is no longer reported as an `OTP_SECRET`
  ([#838](https://github.com/awslabs/ferret-scan/issues/838)). #800 applied its word-shape test to
  the lowercase base32 pass only, and the uppercase pass matches `A-Z` directly and emitted without
  it, so `otp_secret = RESPONSIBILITIES` scored 85 MEDIUM and `mfa_totp_secret = RESPONSIBILITIES`
  95 HIGH while the lowercase spelling of the same line reported nothing. Measured on main with
  `--show-match`: those two lines, the five #800 words in capitals on #800's lines (70–95) and an
  all-caps `TOTP SECRET KEY: ADMINISTRATIVELY DISABLED …` (95) gave 8 findings; now none. The test is
  now case-neutral and both passes apply it, so a digit-free value is reported in capitals exactly
  when it is reported in lowercase. A secret with a digit is never tested and scores as before (a
  generated 32-character one: 95 and 100 on the issue's lines, in either case). The cost is #800's,
  now in the uppercase pass too: about 0.7% of random 16-character secrets, 0.2% at 20 and under
  0.01% at 32 are digit-free and shaped like a word.
- **context (document type from the whole document):** whether a document is typed TSV or CSV,
  worth +20 on every finding of every validator in it, now depends on what the whole document holds,
  not on its first screen or its layout. `DetectStructure` typed a document from its first 2000
  characters, counted any line with two tabs as a TSV row (indentation included) and any line with
  two commas as a CSV row. Now every line of a document up to 32 KiB and 2000 lines is read, and 16
  evenly spaced windows of lines beyond that; indentation tabs and commas inside double quotes
  separate no fields; and a CSV table's rows must share one field count and not end a sentence.
  Measured on main vs this branch with `--confidence all`: a ten-row tab-separated title block above
  800 lines of prose took an `API_KEY_OR_SECRET` from 85 MEDIUM to 100 HIGH and an e-mail address
  from 93 to 100, and now leaves both where they score without it; tab-indented Go source typed TSV
  (100 HIGH for an assignment that scores 85 MEDIUM indented with spaces) and no longer does. Over
  this repository's own 1,909 files, the 177 Go files main typed TSV stop typing so, and of 1,039
  prose documents written one paragraph a line main typed 193 CSV and this branch 7. Tables,
  spreadsheet rows and CSV exports keep the boost: 120 findings in six such fixtures are unchanged.
  The secrets validator's dead `YAML` document-type case is removed: nothing produced it, and a YAML
  file's `key: value` lines type it Configuration (+15). Golden corpus: one case retyped from CSV to
  JSON (JSON lines), no band moved; `make score` unchanged
  ([#849](https://github.com/awslabs/ferret-scan/issues/849)).
- **secrets (dashed and bare placeholders):** placeholder values written with dashes, in upper
  case or as a bare token (`api_key=your-api-key`, `api_key=REPLACE_ME`, `token=YOUR-TOKEN`) are
  no longer reported as credentials; before, they scored 75 to 100. The placeholder list is now
  compared with case folded and `-` read as `_`, but the placeholder must still be the whole value,
  so a real secret that only contains one of these words is reported as before. Dashed and
  upper-case spellings of the test-style placeholders (`example-secret-key`, `SAMPLE-PASSWORD`) now
  take the same confidence penalty as the underscore forms, so `secret=example-secret-key` is no
  longer reported either. `changeme` is still reported, as before: it is a real vendor default
  password ([#850](https://github.com/awslabs/ferret-scan/issues/850)).
- **email (TLD snapshot):** the embedded IANA root zone is refreshed from `# Version 2026100600`
  (1437 TLDs) to `# Version 2026110304` (1436 TLDs). One TLD, `helsinki`, was withdrawn from the
  root zone since the last snapshot and is now treated as unrecognised, so an address on it is
  capped into the LOW band by `unrecognisedTLDCeiling`; no TLD was delegated, so no real address
  changes band in the other direction. Regenerated with `scripts/check-tlds.sh update`, which
  reproduces the committed file byte-for-byte against an unchanged root zone; `check` now reports
  the snapshot current ([#854](https://github.com/awslabs/ferret-scan/issues/854)).
- **dob (labelled dates of birth in standard shapes):** a date of birth directly after an explicit
  label is detected in the shapes that were missed: ISO 8601 date-times (`toISOString()` output; the
  finding is the date part, so redaction leaves `T00:00:00.000Z`), `1987/03/14`, `1987.03.14`,
  `1987-3-14`, Oracle's `14-MAR-1987` and `14-Mar-87`, SAS `14MAR1987`, `MARCH 14, 1987`,
  `Mar. 14, 1987`, `Sept`, `14th of March 1987` and `1987 March 14`. Before, the issue's six
  labelled dates gave 1 finding and `--enable-redaction` left five in cleartext; now 6 findings at
  90 and all six are redacted. These shapes are mostly timestamps and file names, so they are
  reported only when a DOB label (`Date of Birth:`, `DOB`, `{"dob": "`, `<DateOfBirth>`) ends at
  most 8 separator bytes before the value; the same value without such a label, or after
  `dob_updated_at`, `dobUpdatedAt` or `"dob": null, "createdAt":`, reports nothing. Labels are
  matched as labels, so camelCase keys (`dateOfBirth`, `DateOfBirth`, `patientDob`, `memberDOB`)
  score 90 instead of 5, and `D.O.B.: 03/14/1987, blood sample collected` is no longer dropped by
  the synthetic-data rule, whose own label list lacked `d.o.b` (a marker before the label still
  suppresses: `Test D.O.B.:`, `Test dateOfBirth:`). Measured on main vs this branch: the issue's
  45-shape matrix under four contexts, 64 to 136 findings (16 of 43 English shapes to 38, plus both
  `Sept` forms, all at 90 after a label; unlabelled values unchanged); 1,726 text files (Go
  toolchain testdata and this repository's Markdown, 1,717 scanned), 163 DOB findings and 1,889 of
  every type, identical; 31 decoys, identical except the labelled DOB on `Name: Jane Doe, DOB:
  14-MAR-1987, Last visit: 2024-03-14T09:00:00Z` (the visit timestamp is still not reported). Every
  value the old patterns matched keeps its text, line and context, so its suppression hash is
  unchanged. A camelCase-keyed finding moves from LOW to HIGH, so a pre-commit gate at `high` can
  newly fail on one, and a legacy v1 rule (which hashes the confidence) written at 5.00 must be
  regenerated. On a `birthdate` line the SARIF `positiveKeywords` now also lists `birth date`
  ([#857](https://github.com/awslabs/ferret-scan/issues/857)).
- **medicalid (DEA registrant letters, lowercase MBIs):** a checksum-valid DEA number with any of
  the 18 registrant letters, or the `9` business-address form, and a lowercase or mixed-case
  Medicare MBI are now reported and redacted
  ([#858](https://github.com/awslabs/ferret-scan/issues/858)). The DEA pattern and checksum accepted
  only `A/B/C/D/F/G/M` plus a letter, so `DEA registration number: XR1234563` (11 of the 18 letters,
  `X` included) and `B97654329` reported nothing; the MBI pattern was uppercase-only although CMS
  converts a lowercase MBI to uppercase, so `Medicare MBI: 1ac2de3fg45` reported nothing. Both
  stayed in cleartext under `--enable-redaction` at exit 0. The new forms are gated: a newer letter
  or a `9` needs DEA context (on the line, a label line above, or the column header), and a
  lowercase MBI a Medicare-specific label (`medicare`, `mbi`, `hicn` or a compound key); measured
  ungated, 79 of 800 patent numbers and 16 of 3,000 passport numbers became DEA findings. The
  provider, DEA and Medicare context now also reads camelCase keys and the column header, so
  `{"deaNumber": ...}` scores 85 (was 55), `{"providerNpi": ...}` 80 (was 40), and a DEA number in
  a `dea_number` CSV column 100 on every row (was 75 after the first). The member-ID veto now asks
  the specific subtype's decision, so `Member ID: XR1234563` stays an INSURANCE_MEMBER_ID. One
  narrow retype: a lowercase MBI or newer-letter DEA number on a line that carries both a member-ID
  label and Medicare or DEA context moves from INSURANCE_MEMBER_ID to the specific type, as its
  uppercase or legacy sibling already did; `Type` is part of the suppression hash, so a rule
  written for the old finding stops matching. Measured with `--checks MEDICAL_ID` on 25,495 real
  files (Go toolchain sources and module cache): 1 finding added (a ferret v2.5.3 test fixture
  asserting the bug), 0 lost, 0 retyped, 0 rescored; no existing golden snapshot moved.
- **vin (optional check digit):** a VIN from a region where the ISO 3779 position-9 check digit is
  optional is reported when the document labels it as a VIN, even when its check digit fails and
  its manufacturer prefix (WMI) is not one of the 26 non-North-American prefixes the validator
  knows ([#860](https://github.com/awslabs/ferret-scan/issues/860)). The check-digit gate dropped
  such a VIN before context was scored, so `VIN: WVGZZZ5NZRA000502` (VW SUV) or
  `VIN: VF1RJA00ZRA000506` (Renault) reported nothing at exit 0, also under `--pre-commit-mode`,
  and `--enable-redaction` left them in cleartext. A failed check digit is now a hard reject only
  where it is compulsory: North America (`1`–`5` and `7`, which the old test missed) and China (`H`,
  `L`, also missed). Elsewhere the VIN is kept when a VIN label from a fixed list sits beside it
  with only separators between (`VIN: x`, `vin=x`, `"vin": "x"`, `(VIN x)`, `Chassis no. x`,
  `Fahrgestellnummer: x`), heads its CSV column, or stands alone on the line above it, and the
  value looks like a VIN (no leading `0`, a digit, not all hex, not mixed case); the bare word `vin`
  counts only as `VIN` or as a key, since it is French for wine. Measured main vs this branch with
  one synthetic VIN per WMI in the public list (Wikipedia revision 1378888660), position 9 `Z` or a
  wrong digit, `VIN: <v>`: exempt regions 26 → 871 of 878 (the seven New Zealand `7A` WMIs stay
  unreported, a documented limit); China and `7F`–`7Z` 0 of 146 before and after; unlabelled 26 of
  878 before and after. A 12-row EU fleet CSV: 4 → 12 of 12 VINs reported, and 8 → 0 left in
  cleartext by `--enable-redaction`. **New findings only:** all 2,152 findings main emits on the
  sweep keep their type, text, line and confidence, so no suppression rule moves; four 3,300-line
  decoy corpora (unlabelled tokens, `make … model <token>`, a second token after a VIN,
  `Commande de vin <token>`) report exactly what main reports, and on `VIN: <token>` lines the
  rise (80 → 290) is all random uppercase tokens the label calls a VIN. `--pre-commit-mode` now
  exits 1 on a file holding such a VIN (was 0).
- **driverslicense (British and `driving` labels):** a licence label spelled the British way or with
  `driving` is found and scored like its US twin. The three hand-written label lists had drifted
  apart; one generated vocabulary of the 24 {driver, drivers, driver's, driving} x {license,
  licence} x {"", number, no} spellings now feeds all three. On a 50-file case matrix (one label
  per file, `D1234567` as the value), 10 keys that gave no finding on main (`drivingLicence:`,
  `DrivingLicenceNo:`, `driversLicence:`, `driverLicence:`, a JSON and a YAML key, ...) report at 95,
  and `Driving licence:`, `Driving license:`, `Driving licence #:`, `driving_licence:` and
  `Driving Licence No.` (75 on main) and `Licence No.` (65) score 95, like `Driver's licence:` and
  `License No.`; US spellings keep their scores and their supporting-keyword lists. A line that
  moves from 75 or 65 to 95 (also `Driving licence issued: 20190714`, like `Driver's licence
  issued:`) stops matching a legacy v1 suppression rule, which hashes the confidence; v2 rules are
  unaffected, and a file with no finding before may report one now. The per-line keyword gate now
  lowercases each line once instead of once per keyword: `--checks DRIVERS_LICENSE` on 15.4 MB of
  public text costs 0.85x main's CPU (median of 7 interleaved runs)
  ([#861](https://github.com/awslabs/ferret-scan/issues/861)).
- **bankaccount (IBAN):** IBANs printed in groups of four are now found before a short word, with
  hyphens or two spaces between groups, and for all 89 SWIFT IBAN Registry countries
  ([#862](https://github.com/awslabs/ferret-scan/issues/862)). A spaced IBAN followed by a word of
  1-4 characters (`IBAN: <IBAN> BIC: <BIC>`, ` EUR`, ` for payroll`, ` 2026`) was dropped for the 29
  countries whose IBAN length is a multiple of 4, so redaction masked the BIC and left the IBAN in
  cleartext at exit 0; hyphen-, en-dash- and double-space-grouped IBANs were never found, and the 15
  registry countries missing from the hand-written list (EG, RU, OM, SO and eleven more) were never
  reported in any form. On the issue's sweep (one IBAN per registry country per form), every form
  now reports 89 of 89, where main reported 74, 45 or 0; the issue's 14-IBAN repro reports 14 instead
  of 4, and stdin redaction leaves none of them in cleartext instead of 10. A value joined by `_` is
  reported when its identifier names it (`iban_DE89…`) and not otherwise (`statement_DE89….pdf`). The
  country table is now generated from the registry, with a drift check.
- **bankaccount (IBAN):** an IBAN candidate must also match its country's registered BBAN structure
  (which positions are digits, letters or either), so values that pass mod-97 but cannot be an IBAN of
  their country are no longer reported: 195 of 20,000 seeded letter-bearing `DE` tokens and 13 rows of
  a seeded 4 MiB `xxd` dump were reported at 85 on main, and none is now; on 300,000 seeded grouped
  licence keys the count goes from 209 to 48. A suppression rule written against one of those values
  now matches nothing; no other IBAN finding changes its text, span or confidence.
- **redaction (audio, video, legacy Office):** `--redaction-strategy simple` now writes a
  same-length `*` mask of every value in `.mp3 .wav .flac .m4a .mp4 .m4v .mov .3gp .3g2 .doc .xls
  .ppt`, as its documentation promises ("nothing from the original value is preserved"). It used to
  write the `format_preserving` rendering, byte-identical to it: on all twelve extensions, 36 of 36
  values kept a card's last four digits, an email's first character and domain, or a phone's last
  four, at exit 0. `format_preserving` output is unchanged. **`synthetic` is now refused** on all
  twelve with findings, and on a legacy Office file embedded in a `.docx`/`.xlsx`/`.pptx` (with its
  container): no output is written, the run names the file under `redaction incomplete` with the
  strategies it takes and why (values are overwritten in place at their own byte length), it counts
  in `files_not_redacted`, and `--fail-on-incomplete` exits 3. It used to be written as a
  same-length `*` mask at exit 0 while the audit log and `RedactFileResult.Strategy` said
  `synthetic`. The image redactor now declares all three strategies, which it always handled
  identically. ([#863](https://github.com/awslabs/ferret-scan/issues/863))
- **redaction (email, social media):** every one of the 24 types the email validator reports
  (`EMAIL`, the provider types such as `OUTLOOK` or `GITHUB`, the sector types such as `GOVERNMENT`)
  is now redacted as an email in every strategy: `simple` writes `[EMAIL-REDACTED]` instead of a
  provider- or sector-named placeholder (`[SALESFORCE-REDACTED]`), `format_preserving` keeps the
  first character and the domain (`z****@outlook.com`) instead of an all-`*` mask, and `synthetic`
  writes a random address at `example.com` instead of a random string with no `@`. Measured on a
  24-line fixture with one address per type, the email rendering reached 3 of 24 lines in each
  strategy; it now reaches 24 of 24, so `format_preserving` now shows the domain of 21 more types,
  and re-scanning `synthetic` output finds 24 `example.com` addresses instead of 3. Social media
  platform types (`LINKEDIN`, `GITHUB`, …) now get `synthetic`'s fake profile URL instead of a
  random string, and `simple` writes `[SOCIAL-MEDIA-REDACTED]` instead of naming the platform; an
  address at `github.com` stays an email. Secrets keep their typed `simple` markers, which the
  README now shows. ([#864](https://github.com/awslabs/ferret-scan/issues/864))
- **redaction (audit log):** `--redaction-audit-log` now records what the run did, and its JSON
  changes for any parser of it. `ferret_version` (both levels) is the build's version instead of the
  literal `v1.0.0`. `redaction_summary.strategy` and each entry's `strategy` are names
  (`"format_preserving"`) instead of integers, and the summary's is set: it was `0` (which reads as
  `simple`) in every document. `processing_time`, always `0`, is replaced by `processing_time_ms`.
  An entry's `confidence` is the finding's detection confidence / 100 for every redactor: text files
  (and SVG and RTF) logged their placement score instead, `0.0095` for findings the report scored 15,
  61 and 100; that score is now `placement.score`, beside `placement.method`. Entries carry the
  finding's `line`. Image metadata removals are listed in `metadata_redactions`, one per EXIF field,
  instead of as `IMAGE_METADATA` content redactions at `0.01`, and an embedded part's redactions name
  it (`target_type: embedded_media`, `target_path: word/media/image1.jpeg`). The never-written
  `redaction_config` field is gone. Findings and redacted files are unchanged.
  ([#865](https://github.com/awslabs/ferret-scan/issues/865))
- **redaction (audit log):** audio, video and legacy Office entries in `--redaction-audit-log` now
  record what was written. Two findings sharing bytes in one tag (an email inside the comment it was
  reported in) are written as one `*` mask, and both entries now record that mask: they recorded
  each value's own rendering, `j*******@example.com` and `c***************@example.com`, 0 of 2 in
  the file. Where a `*` mask was written instead of a `format_preserving` rendering that keeps part
  of the value, the entry's `strategy` is the new audit-only `mask` and a new `requested_strategy`
  field names the strategy asked for; it said `format_preserving`. A value stored only as UTF-16 in
  a legacy Office file is recorded at the width written. These entries now carry the finding's
  `line`, as every other redactor's do. Redacted files are unchanged.
  ([#865](https://github.com/awslabs/ferret-scan/issues/865))
- **cli (suppressions):** `--stdin` now prints the `WARNING: N finding(s) are reported because their
  suppression rule has EXPIRED` line the file path has printed since #699, under `--quiet` and in
  pre-commit mode too; it is withheld only when stderr carries the findings document
  (`--enable-redaction` with no `--output`). Measured with two expired rules: `--stdin` printed no
  warning, and `--stdin --pre-commit-mode` blocked the commit with 0 bytes on stderr; both now print
  the same line as `--file` ([#866](https://github.com/awslabs/ferret-scan/issues/866)). The
  warning's remedy no longer names `ferret-scan-suppress --action cleanup`, a binary no release
  builds, nor "regenerate the rules", which re-running `--generate-suppressions` on the file does not
  do (an existing rule keeps its `expires_at`): it now says to edit or remove `expires_at`, use the
  web UI's bulk expiration control, or delete the expired rules and regenerate them.
- **suppressions (loader):** the loader ignored every key it did not know, so an expiry spelled
  `expries_at`, `expiresAt`, `expires`, `expiry`, `expire_at`, `expires_on` or `expiration`, or
  nested under `metadata:`, turned a lapsed rule into a permanent one: on two findings, 2 reported
  and pre-commit exit 1 with `expires_at` became 0 reported, exit 0 and no expiry warning with each of
  the other eight. A rule carrying a key this version does not recognise, or a `metadata` key named
  like a rule key, is now kept but not applied, and a file whose `version` is not `"1.0"` applies no
  rules; all eight now report 2 findings at exit 1 and name the rule, the key and its line on stderr,
  under `--quiet` and pre-commit mode too. Shapes that cannot widen a suppressor are named and load as
  before: an unknown top-level key (`rule:` or `suppressions:` instead of `rules:` now says "0 rules
  loaded … rules belong under "rules:""), a missing, non-hex or upper-case `hash`, an `id` two rules
  share. The committed 245-rule baseline, generated files and the examples in
  `docs/suppression-system.md` and `docs/PRE_COMMIT_INTEGRATION.md` name nothing
  ([#866](https://github.com/awslabs/ferret-scan/issues/866)).
- **suppressions (save):** every save marshalled the in-memory struct, deleting all comments and
  unknown keys: one `--generate-suppressions` run removed this repository's 33-line baseline header,
  and regenerating a file with a misspelled expiry deleted the misspelling, making the rule permanent.
  Saves now patch the file they loaded, rewriting only changed fields: regenerating the baseline
  changes only `last_seen_at` lines and appends new rules, and its header survives byte for byte
  ([#866](https://github.com/awslabs/ferret-scan/issues/866)).
- **suppressions (expiry warning):** the lapsed-rule count was per match call, so under
  `--enable-redaction` (which matches each finding twice) two findings were reported as
  "4 finding(s)", and a manager whose index was built lazily never counted. Each finding now counts
  once, and not at all when a live rule still suppresses it: the redaction run reads "2 finding(s)"
  ([#866](https://github.com/awslabs/ferret-scan/issues/866)).
- **web (suppressions):** the web UI's rule actions lost or misplaced data. An edit made the rule
  permanent whatever it sent, including an edit that changed only the reason and the undo of an
  edit; it now keeps an omitted expiry, clears it on `null`, sets an RFC 3339 time, and answers
  anything else with a 400 that leaves the file unchanged. Create ignored its `expires_at` (and the
  add dialog still sent a one-week default that #696 had removed elsewhere); it now stores it, and
  the dialog sends none. The undo of a delete posted the rules to a field the endpoint never read, so
  it restored 0 rules and reported success; it now puts back the whole rule at its position (delete
  then undo leaves the file byte-identical), and `bulk-create` returns `{created, failed}` with
  `success: false` when nothing of a non-empty request was created. An edit, enable, disable or
  removal of an `id` two rules share acted on the first of them; every id-keyed action now answers
  409 and changes nothing. The scan hashed the display copy of the upload name, which drops
  `& < > " '`, so a CLI rule for `q&a.txt` suppressed 0 of 2 findings in the web UI and a rule made
  there suppressed 0 of 2 on the CLI; both are now 2 of 2. The help text no longer says rules expire
  automatically or in a week ([#866](https://github.com/awslabs/ferret-scan/issues/866)).
- **secrets (CSV, TSV and FixedWidth documents):** the context analyzer's document adjustment is
  applied to a secrets finding once, by the document bridge, as it is for every other validator,
  instead of twice ([#879](https://github.com/awslabs/ferret-scan/issues/879)). The validator added
  `tabular_boost` (+20) and `test_data_penalty` (−30) to its own score and the bridge added them
  again, so a secrets finding in a tabular document got +40 while its metadata recorded +20:
  `token = getToken()` scored 75 in a key=value file and 100 as a TSV cell. It now scores 80 (75,
  less the Configuration +15 a TSV does not get, plus one +20), and `original_confidence` plus
  `confidence_adjustment` is the reported score. The validator still judges its reporting threshold
  on the score the bridge reports, so no finding appears or disappears; deleting the validator's
  adjustment alone would have dropped every keyword match it scores exactly 60, such as
  `password = summer2024` in a TSV cell, and left it unredacted. A secrets finding in a tabular
  document drops by up to 20 (not one at 100 or held at 55 by the M24 cap, which still reports at
  75), and one in a document whose prose names five of the analyzer's eight test-data phrases rises
  by up to 30. Measured on main vs this branch with `--checks SECRETS`: the Go standard library
  (11,328 files), the Go module cache (14,328) and this repository (2,131) report the same 14,487
  findings, three of them at a lower score, all in Go test files typed CSV (75 → 70, 85 → 65 twice);
  the 39 values main reports in planted TSV and CSV cells are all reported and redacted, 11 of them
  (10 weak passwords and `getToken()`) at 80 instead of 100. Legacy v1 suppression rules hash
  confidence and stop matching a finding
  whose score moved; rules written by `--generate-suppressions` today do not. Golden corpus and
  `make score` unchanged.
- **suppressions (saving):** a suppression file that exists but does not parse, or cannot be read, is
  no longer overwritten by the next save. It loads as empty, and `--generate-suppressions` or any web
  UI edit used to write that empty state back: measured on the issue's two-rule file with one bad
  line, one regeneration left 2 rules with `enabled: true` 0 and `enabled: false` 2, the bad line
  gone, and exit 0, and a web UI create replaced the file with a single rule. Every save now refuses
  and leaves the file byte-identical, with `suppression file <path> could not be parsed (<yaml
  error>); fix it or move it aside before regenerating; nothing was written` on stderr and a 409
  Conflict carrying the same text from the web UI's 11 write requests; a file that does not exist is
  still created ([#880](https://github.com/awslabs/ferret-scan/issues/880)).
- **secrets (quoted values with a hyphen, `ASIA` key IDs, joined key names):** three gaps in the
  secrets validator are closed ([#881](https://github.com/awslabs/ferret-scan/issues/881)). The
  entropy path's character class was built with `regexp.QuoteMeta` alone, whose `\-_` became the
  range `\`..`_`, so `]` and `^` were admitted and `-` was not: no quoted value with a hyphen
  (base64url, a JWK member, `sk-ant-...`, `{"client_secret": "..."}`) was ever scored. `-` is now
  admitted; a value that is wholly an exact-length `sha1/256/384/512-` integrity digest (lockfile
  `"integrity"`, nix `"narHash"`, `<script integrity>`, CSP `'sha256-...'`) and a hyphenated object
  key are skipped, and an uncorroborated hyphenated value publishes its 55 cap so a CSV/TSV
  document cannot lift it to MEDIUM. `ASIA` temporary (STS) access key IDs are now reported as
  `AWS_ACCESS_KEY` with `aws_key_kind: temporary`: HIGH beside a secret access key or session token
  value on the same or an adjacent line, at most 55 otherwise, 15 for `ASIAIOSFODNN7EXAMPLE`; the
  row, `isAWSAccessKey` and the pairing regex share one definition. A joined key name (`apikey`,
  `privkey`, `accesstoken`, ... in any case) now corroborates its value as `api_key` does, except
  a rooted file path holding a `.` (certbot's `privkey = /etc/letsencrypt/.../privkey.pem`).
  Measured, main vs this branch: the 13 joined spellings with `:` and `=`, nothing to 100 (78 of 78
  cells); `apikey = "<v>"`, 55 to 100; the 22-shape x 8-context token matrix, 96 to 111 findings;
  a 50-row CloudTrail export, the 40 `ASIA` rows from nothing to LOW; under `--enable-redaction`
  (`simple` and `format_preserving`), 177 to 67 of 334 raw fixture values left in the clear; the Go
  module cache and the Go distribution, +55 and +8 findings, 0 lost, 0 changed; golden corpus and
  `make score` unchanged. **Upgraders:** a labelled `ASIA` value that main reported as
  `API_KEY_OR_SECRET` (`SERVICE_API_KEY=ASIA...` at 100) is now `AWS_ACCESS_KEY` at 55, so its
  suppression hash moves and a rule for it must be regenerated; a joined-stem assignment that
  reported nothing can now fail a pre-commit run.
- **phone (confidence from phone evidence):** a digit run's PHONE score came from line punctuation
  and keyword substrings rather than from anything saying it is a phone number: a tab, two commas,
  two semicolons or two pipes added +15, keywords were substring-matched on text including the match
  (`string` counted as `ring`, `network` as `work`, `hotel` as `tel`, `800` inside the digits) with
  full weight only in the line's own case, every ten-digit US/CA match passed the country check, and
  a quoted run failed the structural gate. Go's FNV offset basis after a tab scored 100 HIGH,
  `Ricardo 297-201-0001` 50 and `{"phone": "2972010001"}` 5. Confidence now comes from whole-word
  phone words and phrases (`phone`, `tel`, `fax`, `call`, `phone number`, `direct line`,
  `phoneNumber`, ...) outside the match in any case, a phone label on the value, a phone column
  header and a formatted toll-free area code; a match nothing corroborates is held to 85 and a
  reserved fictional number to 15, both published as `confidence_ceiling` so the document bridge's
  +20 for a CSV cannot lift them; a quoted value counts when something names it a phone; and a
  ten-digit number the North American plan cannot assign keeps its finding but loses the +5, the
  passed `valid_country` check and the `US/CA` label. Which findings are reported is unchanged, so
  no value is left unredacted, format-preserving output is byte-identical and v2 suppression rules
  keep matching; legacy v1 rules hash confidence, so their findings resurface. Where a PHONE finding
  shares its bytes with another type's, the `simple` label and the `synthetic` value now follow the
  higher-confidence type (`Checking account number 2972030405 at the bank` reads
  `[US_BANK_ACCOUNT-REDACTED]`, was `[PHONE-REDACTED]`). Measured main vs branch: Go 1.27.3 stdlib
  (203 files, 4,638 findings both) HIGH 1,545 → 0, and the pre-commit hook exits 0, was 1, on
  `hash/fnv/fnv.go`, `math/const.go` and `compress/flate/deflatefast.go`; a 4,800-value non-phone
  sweep HIGH 2,000 → 0; a 620-label recall set at MEDIUM or above 558 → 616; `415-555-0123` in a
  `name,phone,city` CSV 35 → 15 ([#882](https://github.com/awslabs/ferret-scan/issues/882)).
- **creditcard (published test numbers):** the card numbers payment processors publish for their
  sandboxes are reported at LOW 15 with `not_test: false` instead of scoring like real cards. An
  exact-value list, `internal/validators/creditcard/published_test_pans.go`, holds the 492
  Luhn-valid values the testing pages of Adyen, Authorize.net, Braintree, Checkout.com, Square and
  Stripe print, each block citing its page and the date it was read; a listed value is capped,
  never dropped, and publishes `confidence_ceiling: 15` so no document adjustment lifts it. Measured
  over the 492 values: on `Card number:` lines 386 scored 100 HIGH and none do now, in JSON fixtures
  453 HIGH became 0 and in CSV rows 457 became 0, while a same-BIN random control for each value
  keeps its score. Findings are still reported and redacted (redacted output byte-identical) with
  unchanged current-format suppression hashes; a legacy rule that hashed the old confidence stops
  matching, and its finding reappears at LOW. `--profile precommit` now passes a fixture that holds
  only published numbers and still blocks one that also holds a real-shaped card. The same
  published ceiling now holds test-pattern literals and repeating shapes, which a CSV export lifted
  from 15 to 35 ([#883](https://github.com/awslabs/ferret-scan/issues/883)).
- **suppressions (identity):** converting a file between LF and CRLF, re-indenting it or adding a
  trailing space no longer un-suppresses its findings. The identity hash digested the context windows
  raw, so near a line edge a `\r`, the indentation or a trailing space changed it: on 39 of this
  repository's files (581 findings), rules generated on the LF copy suppressed 86 findings of the CRLF
  copy, 113 of a re-indented copy and 86 of a copy with trailing spaces, and rules generated on the
  CRLF copy 86 of the LF copy. New rules use formula v5, which leaves the whitespace at the outer edges
  of the windows and of the value out (581 of 581 in every case), and existing v2 and v1 rules are also
  matched with the other line ending (581 of 581 both ways, 0 findings matched by another finding's
  rule). Existing rules stay indent-sensitive until `--generate-suppressions` migrates them: it now
  rewrites the hash of a rule it matched through an older formula, and changes nothing else in it
  ([#885](https://github.com/awslabs/ferret-scan/issues/885)).
- **redaction (synthetic):** `--redaction-strategy synthetic` now gives a value ONE fake for the whole
  run, in every file and format, and never gives two values the same one. Every occurrence used to be
  drawn on its own: an SSN written four times in a `.txt` became four different SSNs (also on
  `--stdin`, `.svg` and `.rtf`), and the documented CSV-directory recipe gave one customer's SSN three
  fakes across two files, so an SSN or email join returned 0 of 3 rows; it now returns 3. Spellings of
  one value share its fake in their own shape (`234-56-0001` and `234 56 0001`; `(312) 555-0142` and
  `+1 312 555 0142`; an email in any case; `Torres, Michael`, `MICHAEL TORRES` and `Michael Torres`,
  which keep their order, comma and case). A second run draws new fakes; `--stdin`, a `pkg/scan` call
  and each `pkg/redact` request are a run of their own. A `.docx` audit log now records the
  replacement written (8 of 8 `redacted_text` values occur in the file, was 3 of 8). A race in loading
  the name database wrote `[PERSON-NAME-REDACTED]` for 6 to 7 of 24 copies of one name at exit 0; it
  is gone, and a database that cannot load is an error instead of that placeholder. A synthetic IP
  address can now be anywhere in RFC 1918 (`10.`, `172.16-31.`) when `192.168.0.0/16` is used up, and
  a local part shorter than four characters gets four. When a type has no unused fake left the file is
  refused (`files_not_redacted`, exit 3 with `--fail-on-incomplete`) instead of reusing one.
  `simple` and `format_preserving` output is byte-identical.
  ([#886](https://github.com/awslabs/ferret-scan/issues/886))
- **cli (`--stdin`):** `--disable-ip-types`, `--suppression-expires` (and `suppressions.expires_in`),
  `--list-profiles` and `--debug` now do on `--stdin` and `--file -` what they do on `--file`; the
  stdin path kept its own copy of the code that runs before the scan and skipped them, with no
  message ([#887](https://github.com/awslabs/ferret-scan/issues/887)). Measured on a four-line IP
  sample: each of the 5 sub-types removed 1 finding on `--file` and 0 on `--stdin`, and now 1 on both;
  generated rules carry `expires_at` on stdin (0 before); `--stdin --list-profiles` lists the
  profiles instead of scanning; `--stdin --debug` prints the validators' 6 `[DEBUG]`/`[INFO]` lines
  (0 before). The stdin path also prints the `Note: config disabled …` line, the warning for a
  `disabled_types` name that matches nothing, and the notice that `--redaction-output-dir` is not
  used, none of which it printed; the two disclosures are withheld when stderr carries the findings
  document (`--enable-redaction` with no `--output`).
- **passport (scoring):** a passport number containing a letter now gets the same passport-keyword
  boost as a 9-digit one ([#888](https://github.com/awslabs/ferret-scan/issues/888)). The proximity
  boost searched for the original-case value in the lower-cased line, so `GK123456` or `C12345678`
  never earned it, and the same-line keyword boost searched for `passport` in the original-case line,
  so `Passport` and `PASSPORT` earned less than `passport`; a keyword in another letter case now
  earns it as a whole word (so `MRZ` inside a base64 run still does not). On 15 sentence pairs that
  differ only in the number, the letter-bearing value's `context_impact` was 10 to 20 points below
  its 9-digit twin's in 10 and the value was not reported at all in 4 (`She showed passport GK123456
  at the border.` among them), so it stayed in cleartext under `--enable-redaction`; now all 15 match
  their twin and all are reported. Upgrade notes: confidence only rises, never falls, and the
  reported text, line and type are unchanged, so current (v2) suppression rules keep matching;
  legacy v1 rules, which hash the confidence, stop matching a finding whose confidence moved. IDs
  already reported beside a passport label rise as well, some into HIGH: measured, `passport kiosk
  K12345678 offline` 87.5 to 100, `passport office ticket INC482071 closed` 87.5 to 97.5, `Customer
  Passport 100000001 on booking` 85 to 92.5. The negative-keyword check stays case-sensitive on
  purpose.
- **phone (international display forms, `tel:` and vCard values, truncated spans, the `00` form):**
  an international number is reported whole in the forms it is displayed in and the contexts it is
  written in, and the `+`/`00` forms are checked against the ITU-T E.164 code list. Of the issue's
  58 shapes main reported nothing for 40 (`+33 1 99 00 47 18`, `+44 (0)20 7946 0372`,
  `(+44) 20 7946 0948`, `+7 (495) 101-10-24`, `+49 30/23125417`, `Tel:+44 ...`, `phone=+44...`,
  `<a href="tel:+44...">`, `TEL;TYPE=work,voice:+44 ...`, `Tel:(297) 201-0011`, `(020) 7946 0372`)
  and the wrong span for 14 (`297 201 0052` for `+1 297 201 0052`, `888-201-0055` for
  `1-888-201-0055`, `297-201-0056` for `297-201-0056 ext 27`, `0033 1 99 00` for
  `0033 1 99 00 47 18`); each of the 58 is now one finding covering the whole number, bare, after
  `Phone: ` and in a sentence. On the issue's redaction set (ten labelled lines, a vCard 3.0/4.0
  file, an HTML page) `simple` left 50 of 78 digit groups and 10 whole values in cleartext, now
  none; `format_preserving` left 91 of 150 digits beyond each value's last four, now none. A
  generated table of the 215 assigned calling codes and their national lengths (`e164_codes.go`,
  from libphonenumber v9.0.43) gates the forms: a number whose code is not assigned or that has
  more than 15 digits, and one whose national length the plan does not allow when nothing on its
  line names a phone, is reported at LOW 15 instead of up to 100, never dropped, so it is still
  redacted. That bounds the `00` form: of 440 `00`-led order numbers of 5 to 26 digits, 340 were
  reported and the 120 carrying more than the 15 digits E.164 allows scored 70; all 120 now score
  15, as do `row,00421337,active`, `000104.66`, `+553 274 123 784` and `+16 338 705 681`. On a
  1,140-line decoy set (monotonic clock readings, coordinates, signed amounts, diff rows, hex
  dumps) MEDIUM/HIGH lines fall from 257 to 94. The country of a number read this way comes from
  the code table (`IT` for `+39 310 ...`, not `US/CA`). Over this repository, the Go standard
  library and the Go module cache (30,573 files): 0 findings lost, 20 new (all phone numbers, in
  documentation, comments and `tel:` fixtures), 149 widened to the whole number, 1,132 lowered to
  LOW 15 or below, each a `00`/`+` value that fails the gate with no phone word on its line
  (zero-padded and hex machine numbers, Unicode code points, ISO 6709 coordinates, test values).
  The golden corpus's `call +1 449-87-4100` keeps its 100: nine digits after `+1` is a length NANP
  does not have, and a phone word on the line outweighs the length table for a value already
  reported ([#889](https://github.com/awslabs/ferret-scan/issues/889)).
- **config (validator values):** a value under `validators:` that its validator cannot use is now named
  on stderr instead of being dropped in silence
  ([#903](https://github.com/awslabs/ferret-scan/issues/903)): a regex RE2 rejects, with the PCRE
  construct named (`"(?<=" is a PCRE lookbehind`; RE2 reports it as `invalid named capture`), an entry
  of the wrong type, a scalar where a list belongs, an unknown or wrong-case `enabled_providers` name,
  a non-bool provider (`aws: no` is the string "no" in YAML 1.2), an unknown
  `intellectual_property_patterns` name. One line per value,
  `Warning: config value <path>: <problem> — <effect>`, for `cloud_resources`,
  `intellectual_property` and `social_media`; the pattern text is not echoed. Measured on main over the
  issue's 19 bad configs: every one lost its detection, disable or allowlist, 17 printed nothing in any
  `--file` mode and the other 2 a generic line naming no pattern; now all 19 print the warning in
  default, `--verbose`, `--debug`, `--quiet` and `--pre-commit-mode` (it is not gated), with findings
  and exit codes unchanged, and valid configs print nothing. `core.ScanResult`, `core.RedactResult` and
  `pkg/scan`'s `Result` carry the lines as `ConfigWarnings`; `--web` prints them once at startup. The
  three validators' `Configure` no longer writes to os.Stderr: `pkg/scan` with a `LogWriter` wrote
  2016 B past it over 14 calls on main and writes 0 B, and `--stdin --enable-redaction --format json`
  with a bad IP pattern override writes a findings document that parses (2422 B, unparseable, on
  main). The "Internal URL detection disabled: all configured internal URL patterns are invalid",
  "invalid intellectual_property_patterns.<name> regex" and "Social media detection disabled: all
  configured social media patterns are invalid" lines are replaced by the per-value warnings, and the
  configure-time `[DEBUG]`/`[INFO]` lines these validators printed under `--debug` now go to the debug
  observer only. `--stdin` does not print the warnings yet.
- **cli (`--stdin`):** the stdin findings report is no longer just `{"results": [...]}`. json and
  yaml now carry the `stats` block `--file` writes, for one virtual file (`total_files: 1`), with
  `stats.disabled_detection_types` for a `--config` that switches a sub-type off and
  `stats.files_not_examined: 1` for a cut-short scan, which junit, sarif and gitlab-sast now also
  disclose ([#904](https://github.com/awslabs/ferret-scan/issues/904)). `--stdin --pre-commit-mode
  --output r.json` on clean input wrote 0 bytes where `--file` writes the document; it now writes
  it, as `docs/PRE_COMMIT_INTEGRATION.md` already said. Text output on stdin is unchanged.
- **cli (project config note):** the note for a config found in the working directory names the
  checks it limited the run to, `…; it limits checks to EMAIL (18 of 19 not run).`, instead of
  saying only that it "can disable detection types"; the old wording stays when the config narrowed
  no check, or `--checks` or the built-in pre-commit profile chose them
  ([#904](https://github.com/awslabs/ferret-scan/issues/904)).
- **container (publish):** `make container-run`, `make container-test` and `docker-compose.yml`
  publish the web UI port on `127.0.0.1` only (`-p 127.0.0.1:8080:8080`, `-p 127.0.0.1:8081:8080`,
  `"127.0.0.1:8080:8080"`). A bare host port publishes on every interface of the host: `docker
  compose config` showed no `host_ip` for the old mapping and shows `host_ip: 127.0.0.1` now, and
  during `make container-test` `docker port ferret-test` reads `8080/tcp -> 127.0.0.1:8081` and
  nothing else, `/health` answers 200 on `127.0.0.1:8081` and the host's own non-loopback address
  refuses the connection. Loopback is the posture TM-01 in `THREAT_MODEL.md` makes the default. The
  bind inside the container is unchanged (`FERRET_CONTAINER_MODE=true` still binds `0.0.0.0`
  there, so the publish is the boundary). To reach the UI from another machine, use an SSH local
  port forward rather than a wider publish
  ([#907](https://github.com/awslabs/ferret-scan/issues/907)).
- **container (make targets):** `make container-run` and `make container-test` now start the image
  with `--web --port 8080`. Without it the image ran the CLI with no input and exited 1 at once
  (`Error: Input file or directory is required`), so neither target ever served the port it
  published, and `make container-test` still printed `✓ Container test passed` and exited 0: its
  health check was `curl … || (… && exit 1)`, and the `exit 1` left only that subshell. The check
  now fails the target (measured with a failing `curl`: exit 2, container removed)
  ([#907](https://github.com/awslabs/ferret-scan/issues/907)).
- **cli:** a repeated `--exclude` now adds to the list instead of replacing it, so
  `--exclude '.git/**' --exclude 'build/**'` excludes both, exactly as `--exclude '.git/**,build/**'`
  does ([#943](https://github.com/awslabs/ferret-scan/issues/943)). The flag kept only the last
  occurrence and said nothing, so that command scanned `.git/` and reported what is in it (commit
  authors in `.git/logs/HEAD`, for example). `--checks`, `--confidence`, `--disable-ip-types` and
  `--validator-budget` take a comma-separated list too and now append on a repeat the same way:
  `--checks SSN --checks EMAIL` runs both checks where it used to run EMAIL only. A command that
  relied on the last occurrence winning now gets the union: `--confidence all --confidence high`
  shows every level, not high only. `--checks all --checks SSN` now exits 1 with "'all' cannot be
  combined with other check names", as `--checks all,SSN` always did, where it used to run SSN only;
  drop one of the two. An empty repeat no longer resets the list: `--checks SSN --checks ''` now
  runs SSN only, where the empty last value used to mean every check. A repeated
  `--validator-budget` entry for the same check is refused as a duplicate, as it already was within
  one value. `--help` says which flags are repeatable.

### 📚 Documentation

- **help (`--help <check>`):** the Contextual Analysis section no longer prints "up to +25% or -50%
  adjustment", "+5% each" and "-10% each" for every check. No check scores that way: VIN adds 25 and
  takes 15 per keyword within +/-50, and PHONE adds 15 and takes 35 within -80/+40. The section now
  lists the keywords and leaves the weights to each check's own description
  ([#860](https://github.com/awslabs/ferret-scan/issues/860),
  [#882](https://github.com/awslabs/ferret-scan/issues/882)).
- **help (`DRIVERS_LICENSE`, `BANK_ACCOUNT`, `MEDICAL_ID`):** `--help DRIVERS_LICENSE` no longer says
  it detects US numbers "from the top 10 states" and lists the 11 shapes it reports under the `format`
  value a finding carries: New Jersey and Wisconsin were implemented and missing, and GB DVLA, Ontario
  and Quebec were added by [#861](https://github.com/awslabs/ferret-scan/issues/861). It also says
  that `format` names the shape, not the issuing state. `--help BANK_ACCOUNT` says 89 SWIFT IBAN
  Registry countries checked for registry length, BBAN structure and mod-97
  ([#862](https://github.com/awslabs/ferret-scan/issues/862)) instead of "70+ country formats", and
  `--help MEDICAL_ID` lists seven types, UK NHS and Scottish CHI numbers included
  ([#859](https://github.com/awslabs/ferret-scan/issues/859)).
- **sarif, gitlab-sast (rule copy):** an `ITIN` finding's SARIF rule and GitLab vulnerability now
  read "Individual Taxpayer Identification Number Detected" and describe the IRS number, instead of
  the "Social Security Number Detected" copy it inherited from `SSN`
  ([#884](https://github.com/awslabs/ferret-scan/issues/884)). The `MEDICAL_ID` copy, which all seven
  medical sub-types use, names UK NHS and Scottish CHI numbers beside the US identifiers and the UK
  GDPR beside HIPAA ([#859](https://github.com/awslabs/ferret-scan/issues/859)). The
  `DRIVERS_LICENSE` help says that a finding's `format` names the shape it matched, not the
  jurisdiction that issued it: `NY_GA_9D` is New York or Georgia, and a contiguous Ontario or Quebec
  number reports as `NJ_1L14D` or `FL_MI_1L12D`
  ([#861](https://github.com/awslabs/ferret-scan/issues/861)). `docs/checks.md` is regenerated from
  the same copy. Rule text only: no finding, type, confidence or suppression hash changes.
- **docs (Docker):** the `docker run` examples that start the web UI now publish it on the host's
  loopback, `-p 127.0.0.1:8080:8080`, instead of `-p 8080:8080`, which put the unauthenticated UI on
  every interface of the host ([#907](https://github.com/awslabs/ferret-scan/issues/907)). Inside the
  container the server still binds `0.0.0.0` (`FERRET_CONTAINER_MODE=true`), so the publish is the
  boundary; the docs now say to reach the UI from another machine through an SSH port-forward, and
  the README says so instead of suggesting `--bind 0.0.0.0`. The examples in
  `docs/user-guides/README-Docker.md` also gain the `--web --port 8080` they lacked (with no
  arguments the image exits 1, `Input file or directory is required`), and its custom-port example
  keeps one port on both sides (`-p 127.0.0.1:3000:3000 … --port 3000`): the UI refuses a POST whose
  `Origin` names a port it does not listen on, so behind `-p 3000:8080` a scan from
  `http://localhost:3000` was refused with `403 cross-origin request rejected`.

### ✅ Tests

- **surfaces (web UI, container):** the web UI and the container are held to the CLI's contract.
  `go test ./internal/web/` now posts all 97 golden-corpus inputs to `/scan` and compares the
  findings with the corpus's own scan (94 identical, 3 differing only in the Incomplete flag of a
  1 ns validator budget the web does not take), compares `/export` with the CLI formatter for every
  format and both switches (identical except three recorded losses: `/export` drops the explanation
  in json, yaml, sarif and gitlab-sast, the context keywords in verbose sarif, and the text
  formatter's verbose validation block), holds the export menu to `formatters.List()`, and fails
  when any of the 41 flags read from the built binary has no recorded web decision (15 with a web
  equivalent, 18 CLI-only, 8 undecided). `make surface-parity` runs the same inputs through the
  host CLI, the host web UI on 127.0.0.1, the container CLI and the container web UI published on
  127.0.0.1 only: on `main` all four report the same 391 findings, the container's redacted copies
  keep no reported value, and the run takes 59 s. `scripts/pr-checklist.sh` prints a surfaces line
  that is never N/A for a production change, and `docker-multiarch.yml` runs the container half on
  the smoke image ([#907](https://github.com/awslabs/ferret-scan/issues/907)).

### 🔨 Internal

- **changelog (fragments):** a release note is now a file of its own under `changelog.d/`, rendered
  into this file when the release tag is pushed, instead of an edit under `## [Unreleased]`, where
  every two open pull requests conflicted ([#821](https://github.com/awslabs/ferret-scan/issues/821));
  the entries already there moved into fragments byte for byte. Name one `NNNN-slug.md` and follow
  `changelog.d/README.md`; the `CHANGELOG` check requires and validates it.
- **self-scan:** the repository's scan of its own tree is one script, `scripts/self-scan.sh`
  (`make self-scan`), that blocks on HIGH, and the CI workflow now runs it in block mode on every pull
  request and push. It reads a committed profile, `.ferret-scan/selfscan.yaml`, whose excludes each
  carry a measured reason, and gates shippable files with every check and `*_test.go` with `SECRETS`
  only, counting from `stats` and printing `stats.suppressed` beside the count; excluded paths get a
  report-only MEDIUM+ pass, `--base <ref>` prints the HIGH findings that are new, lost and changed
  against a ref with the text hashed, and exit 2 means the scan could not vouch for its result. On
  `main` the tree held 6,222 HIGH findings outside `.git/`; the excludes leave 672, and the committed
  ledger `.ferret-scan-suppressions.yaml` now holds 666 reviewed rules for them, every rule enabled
  with no expiry and a reason of one of three kinds (`fixture:`, `detector FP: #NNN` for the eleven
  detector false-positive classes #930–#940, `public:`), replacing the 245-rule baseline whose rules
  had all expired. The three real values the first run found were removed in #942.
  `docs/testing/SELF_SCAN.md` lists the reserved example values the validators demote, measured
  ([#927](https://github.com/awslabs/ferret-scan/issues/927)).

## [v2.5.5] - 2026-10-22

### 🐛 Bug Fixes

- **secrets (file-wide environment verdict):** one marker word anywhere in a file no longer moves every
  credential in it, and marker words are matched as whole tokens
  ([#785](https://github.com/awslabs/ferret-scan/issues/785)). The secrets validator classifies a whole
  file as test, development or production from 29 marker words and applied the verdict to every
  candidate in the file: test −25, development −15, production +10. The markers were matched as
  substrings, so `latest` counted as `test`, `device` as `dev`, `locale` as `local`, `delivery` as
  `live` and `metadata.Producer` as `.prod`; measured with the shipped lists on the golden corpus, 140
  of 455 fixtures classified test and 100 development, 67 of them only through a substring inside a
  longer word. The penalty landed on provider literals and keyword-labelled values alike. Two
  consequences, both reproduced from v2.5.4: a comment saying `pinned to the latest image` took a
  GitHub token two lines below it from HIGH 93 to MEDIUM 68 and the same `password=` value from 97 to
  72, and `--pre-commit-mode` with the shipped default (exit on HIGH) exited 0 on both files and 1 on
  the same files with a neutral comment — the gate failed **open** on a word in a comment; and a
  six-line credentials file whose hostnames contained `example` scored every candidate at exactly 60,
  which the strict reporting threshold drops, so the file reported **zero** findings, exited 0 and
  wrote no redacted copy, while each of its lines alone reported one. Two changes. (1) A candidate
  that carries its own evidence — a typed provider literal, or a secret keyword on its line — no
  longer takes the file-wide test/dev penalty; the penalty keeps its full, unbounded reach on
  entropy-only candidates, which is the population it was written for, and the production boost is
  unchanged. (2) Markers are matched as whole tokens under the same rule the rest of the tree uses
  (`_` is a boundary, so `TEST_VALUE` and `unit_test` still count; `prod-`, `prod_` and `.prod` are
  bounded on their word side only, so `db.prod.internal` still counts and `metadata.producer` does
  not). Inflected forms no longer count — `testing`, `examples`, `templates`, `deployment`, `released`
  — only the bare word does, which also narrows the +10 production boost by the same rule. Measured:
  the six-line file reports 6; the `latest` and `example.com` files report in the same band as their
  controls (97 and 93) and `--pre-commit-mode` exits 1 on them; the golden corpus moves **15 findings,
  all MEDIUM→HIGH, 0 added, 0 lost, 0 demoted** — 13 synthetic credentials in one fixture that a
  decoy value `[PLACEHOLDER]` elsewhere in the file had been holding at 75, and the two new marker
  cases — plus two AWS documentation access-key placeholders whose `environment_type` metadata reads
  `unknown` where it read `test` (the substring was `7EXAMPLE`) and four capped placeholder findings
  that no longer list a `test_environment_penalty` check, their confidence unchanged; `make score`
  recall and precision unchanged. **Suppression rules are unaffected**: a finding's identity has not
  included its confidence since #247 and no matched text, type or line changes here; only a rule file
  written before #247, whose finding's confidence now moves, stops matching. Not in this change, each
  filed under #785: the Configuration ratio that counts a trailing newline as a line (item 3,
  analyzer-wide, so the six-line file still scores 85 with the newline and 100 without — all six
  report either way), the strict `>` at the threshold (item 4, closed: `>=` would admit a code
  expression at exactly 60), and excluding hostnames from the `example` marker (the second half of
  item 2; a credential beside one is protected by the waiver instead).
- **ci (self-scan gate):** the high-confidence gate in `.github/workflows/ferret-scan.yml` never fired
  ([#767](https://github.com/awslabs/ferret-scan/issues/767)). It counted findings by comparing
  `confidence` with `"HIGH"`, but `confidence` is the numeric score (the band is `confidence_level`), so
  every run counted 0 HIGH and 0 MEDIUM, skipped the gate and commented "No sensitive data detected" —
  since the initial commit, and in every copy `docs/TEAM_SETUP_GUIDE.md` and `make setup-team` told
  teams to make. From 2026-09-14 to 2026-10-13 ferret's own `stats.high` was above 0 in 40 of 56 PR runs
  that scanned files and in all 51 push runs. Counts now come from each report's `stats`, which `--limit`
  does not cap, read with `jq -e '… | numbers'` under `bash -e`, so a missing or non-numeric count fails
  the step instead of reading as 0; every `| wc -l || echo "0"` and `2>/dev/null` on a count is gone; both
  scans pass `--fail-on-incomplete` and keep ferret's stderr in the log and the artifact; and the gate
  runs whenever a scan ran and fails on a missing count, a non-zero ferret exit or a file not fully
  examined. A new `GATE_MODE` (`block` | `report`) decides whether HIGH findings fail the check: `block`
  for every copy, `report` for this repository's PR and push scans, whose corpora carry deliberate HIGH
  findings and whose suppression baseline has expired. The PR comment names the mode, prints
  `confidence_level`, says "No sensitive data detected" only when the scan exited 0, every file was
  examined, at least one was scanned and both counts are 0, and flags a findings list cut short by
  `--limit`. Workflow, docs and tests only: no finding's text, line or type changes, so no suppression
  hash changes, and the CLI is unchanged. **Adopters:** a copy made before this fix stays dead until it
  is re-copied, and a re-copied `block` workflow can turn your CI red on HIGH findings your repository
  already carries; start in `report` mode if you are not sure.
- **secrets (provider token lengths):** Stripe, GitLab and Slack tokens longer than the old fixed
  window are now matched, reported and **redacted whole** ([#769](https://github.com/awslabs/ferret-scan/issues/769)).
  The validator matched these families as fixed-length windows with no boundary (`sk_live_[0-9a-zA-Z]{24}`,
  `glpat-[a-zA-Z0-9_-]{20}`, Slack tails of exactly 24 or 32) and typed them with predicates locked to
  the same lengths, yet no vendor publishes those lengths: Stripe documents prefixes only, a GitLab
  personal access token is a routable token whose payload is 27 to 300 characters followed by `.vv.`
  and 9 more, and Slack says the final `-` section is the secret, whatever its length. A longer token
  was reported as its first N bytes and redacted as its first N bytes, with the rest written back as
  text: measured on `v2.5.4`, a 107-byte Stripe secret key kept **75 bytes in the clear** in 9 of 11
  realistic shapes (prose, a log line, a `Bearer` header, a CSV cell, `STRIPE_SK=`, `stripe_sk:`, a
  test-mode `export`) under every strategy, through `--file` and `--stdin`, exit 0; a 51-byte GitLab
  routable token kept 25; a Slack user token with a 34-byte tail kept 2. On a keyword line a second,
  generic finding over the whole value hid the leak. Separately, `task_live_RefreshInterval`
  and four identifiers like it were `STRIPE_API_KEY` at 70-100. Everything the validator knows about
  a provider literal now comes from one table (`providerRules`, `internal/validators/secrets/provider_rules.go`):
  the regexes, the type predicates, the base confidence, the line pre-check and the `--help` text,
  with a guard test that fails on a literal written anywhere else. Rows with a vendor-fixed length
  (AWS `AKIA`, GitHub `gh?_`, Google `AIza`, Docker `dckr_pat_`) are unchanged: the window is the key.
  Rows without one (Stripe, GitLab, Slack) take the whole run of body bytes, at the same minimums as
  before, so short placeholders (`sk_test_1234567890abcdef`) stay unreported; GitLab also takes the
  routable suffix. Two tokens glued together are split where the second one's prefix begins
  (`sk_live_<99>pk_live_<99>` reports two whole keys), and provider spans never partly overlap. A
  Stripe prefix glued to a word byte on its left with no digit in the body is an identifier and is
  dropped; the same shape with a digit (`task_live_RefreshMs500`) is still reported,
  because a real key glued to a word cannot be told from it and a key wins the tie -- a stated,
  pinned residual (a random 24-byte body has no digit with probability about 1.5%). Escape tails are
  not glue: a key after a JSON `\n`, `\t` or `\u0022`, or a URL `%22`, is whole. Measured: all 13
  shapes of the issue's reproduction report one whole-run provider finding with 0 bytes left in the
  clear; a keyword line goes from two findings to one `STRIPE_API_KEY`; the five identifier decoys
  report nothing; the golden corpus moves **no existing finding** (0 added, 0 lost, 0 confidence
  changes; only the metadata key census gains the two new types), and `make score` is unchanged. Two
  new corpus cases lock the shapes and their redaction; a new complexity target drives distinct
  glued over-long tokens of all three families through the run scan (4.05x at 4x input). One
  predicate tightened as a consequence of derivation: `AWS_ACCESS_KEY` now requires its 16 body
  bytes to be `[0-9A-Z]`, as the regex always did, so a 20-byte entropy candidate with a lowercase
  letter after `AKIA` is typed generic rather than AWS; no corpus finding moved. **Finding
  identities change for over-long tokens**: the matched text is part of the hash, so a suppression
  rule written against the old 32-byte `sk_live_` window, 26-byte `glpat-` window or fixed Slack
  tail stops matching and the finding resurfaces, now whole -- regenerate those rules. Exact-length
  tokens keep text, type, confidence and hash. `synthetic` redaction output for these tokens is now
  the length of the whole token.
- **cli, config (redaction strategy and pre-commit exit level):** an unrecognised `--redaction-strategy`
  or `FERRET_PRECOMMIT_EXIT_ON` value is now refused with exit 1 before anything is scanned or written,
  instead of silently becoming the default ([#772](https://github.com/awslabs/ferret-scan/issues/772)).
  Any value other than exactly `simple`, `format_preserving` or `synthetic` -- `SIMPLE`, `simpel`,
  `" simple"`, `format-preserving`, `none`, `bogus` -- given on the flag, through `--stdin`, in an
  explicit config's `redaction.strategy`, in a profile, or in an auto-discovered `.ferret-scan.yaml`,
  redacted with `format_preserving` at exit 0 with an empty stderr: `SSN: ***-**-8901` and
  `**** **** **** 9015` where `simple` writes `[SSN-REDACTED]` and `[CREDIT-CARD-REDACTED]`, the last
  four digits and the email's first character and domain left in the clear by a strategy nobody asked
  for. A typo on the flag also threw away a valid `strategy: simple` from the config, and the explicit
  config's schema let `" simple "`, `"simple,"`, `"simple,synthetic"` and `"  "` through to a parser
  that matched none of them. Separately, `FERRET_PRECOMMIT_EXIT_ON` ignored every value outside
  `high, medium, low, none`, so with one MEDIUM finding `medium` blocked the commit (exit 1) while
  `MEDIUM`, `Medium` or `LOW` let it through (exit 0): a gate failing open on a typo. Now: exact match
  only, no case folding, no trimming, no lists -- folding `None` to `none` would let a commit that is
  blocked today pass after an upgrade, and `SIMPLE` runs would switch from masked to placeholder output,
  both without a word; refusing keeps every run that exits 0 today byte-identical. The strategy is
  parsed once, after precedence, by one helper shared by the `--file` and `--stdin` paths, and the
  message names the value, the three names, a `did you mean` hint for a case or whitespace variant, and
  the source: `--redaction-strategy`, `profile "x" redaction.strategy in <path>`, or
  `redaction.strategy in <path> (auto-discovered)`. Validation is unconditional, so a run that does not
  redact but carries an invalid strategy now exits 1 (the stated cost). The strategy travels typed from
  there through the job configuration; no site re-parses a name, and the worker refuses a value outside
  the definition. The config schema applies the parser's exact rule to `redaction.strategy` (the one
  enum whose leniency reached the output); `--format` keeps its lenient schema rule because it already
  exits 1 downstream. In pre-commit mode (`--pre-commit-mode` or a detected hook) an unknown
  `FERRET_PRECOMMIT_EXIT_ON` exits 1 on both paths, naming the variable, before scanning and without
  "commit blocked" text; outside pre-commit mode the variable is not read and an invalid value has no
  effect; unset, `""` and the four names keep their exit codes. Suppression hashes and output schemas are
  unchanged (no finding's text, line or type changes); exit 1 is the existing usage-error code, so hooks
  fail closed. The audit log's strategy integers are unchanged. Docs state the exact-spelling rule.
- **validators (cut-short on a metadata-capable file without METADATA):** a coverage cut-short on an
  office, PDF, image, audio or video file scanned without `METADATA` now keeps the file's findings and
  is disclosed, instead of discarding every finding at exit 0
  ([#771](https://github.com/awslabs/ferret-scan/issues/771)). Those 33 extensions route a metadata item
  even when `METADATA` is not selected, and the metadata path treated "no validator" as a failure, so
  any cut-short on the document path (a `--validator-budget`, `CLOUD_RESOURCES`'s 5 MB size cap, a match
  cap, a recovered panic) made both paths fail; the both-failed branch returned no matches with the
  cut-short formatted out of its error, and the legacy fallback re-ran the file, dropped the partials
  again and returned success. A 10-address `.docx` under `--checks EMAIL,PHONE --validator-budget
  PHONE=1ns --fail-on-incomplete` reported 0 findings at exit 0 with an empty stderr, no SARIF
  notification and no redacted copy, where the `.txt` twin reported 10 at exit 3; a `.docx` with a
  6.1 MB body went from 5,200 findings to 0 when `CLOUD_RESOURCES` joined `--checks EMAIL`, a regression
  from #424. Both shipped `precommit` check lists omit `METADATA`, and `pkg/scan.ScanFile` returned the
  same 0 findings with `Incomplete=false`. Now an unselected `METADATA` is a no-op and its path is
  skipped; when both paths fail, every match either kept is returned and both errors stay visible to
  `errors.Is`; the metadata path reports its own cut-shorts (a `METADATA` panic was logged and dropped,
  even with `METADATA` selected); the legacy fallback keeps cut-short partials and returns the error.
  `--validator-budget METADATA=<d>`, and `all=<d>` for `METADATA`, were accepted and did nothing: they are
  honoured now, checked between metadata items and once more after the last, so an item already running
  finishes first and an item that overran the budget is reported rather than ignored, and `--help`
  says so. Compatibility: no finding's text, line or type changes, so suppression hashes are unchanged;
  affected files go from exit 0 to exit 3 under `--fail-on-incomplete` and count in `files_not_examined`;
  runs with no cut-short are byte-identical; `METADATA=` and `all=` can now cut `METADATA` short, which is
  disclosed. `--debug` stops printing `metadata_path_error`, `dual_path_fallback` and `legacy_*` for an
  unselected `METADATA`; no record type is removed or renamed. The legacy re-run's CPU (about 0.3 s on
  the 6.1 MB `.docx`) is gone.
- **metadata (confidence on arm64):** the field-type boost (`author`, `company`, ...) was added to a
  metadata finding's confidence as `confidence + boost*100`, which the arm64 compiler fuses into one
  multiply-add with a single rounding, so an arm64 build (the `linux/arm64` image, Apple silicon)
  reported `55.00000000000001` where amd64 reports `55.000000000000014`. The product is now rounded
  before the add, as amd64 already did, so the two agree to the last digit and golden snapshots
  regenerated on one platform hold on the other. No band or finding changes; amd64 output is unchanged.
- **config, cli (built-in precommit profile):** the built-in `precommit` profile no longer overrides what
  a config wrote ([#768](https://github.com/awslabs/ferret-scan/issues/768)). Under `--pre-commit-mode`,
  `PRE_COMMIT`, `_PRE_COMMIT_RUNNING`, `PRE_COMMIT_HOOK`, `GIT_HOOK_TYPE` or the published hook's
  `--profile precommit`, the profile's `checks`, `confidence_levels`, `redaction.strategy` and
  `redaction.output_dir` replaced the config's, on both input paths and for all five config sources
  (`--config`, `./config.yaml`, `./ferret.yaml`, `./.ferret-scan.yaml`, the user config dir). A config
  naming `PASSPORT` got the profile's six types, so a HIGH passport passed the hook at exit 0 with no
  output, and `--stdin` with `strategy: simple` returned it in cleartext beside `***-**-0001`; only a
  config's own `profiles.precommit` escaped, and a null `profiles:` wiped the built-in profile while
  `profiles: {}` kept it. Separately, `fail_on_incomplete` was missing from the profile bool registry, so
  every profile turned a config's `fail_on_incomplete: true` off (an unreadable file exited 0, not 3), and
  a profile switched off `suppressions.show_suppressed` and `suppressions.generate_on_scan`. Now the
  built-in profile is added after the file is decoded, only when the file does not define
  `profiles.precommit` (missing, null and `{}` agree), and yields: no strategy or output directory of its
  own; `high,medium` only when the file lacks `defaults.confidence_levels`; checks are the six plus every
  type `defaults.checks` names, so a config can widen a hook but a planted one (#293) cannot narrow it;
  `defaults.checks: all` keeps the six and prints one stderr line naming the profile, its checks, the
  config and `profiles.precommit.checks` (withheld when `--stdin` stderr is the findings document);
  `format` stays `text`. Every profile bool, `fail_on_incomplete` included, inherits the config, and the
  suppression bools inherit `defaults.X` or the `suppressions:` key. `--list-profiles` reads the loaded
  config, auto-discovered ones included, and marks `precommit (built-in)`; `--debug` names the active
  profile, why it was selected and what it supplied, on both input paths. `Config.GetPrecommitProfile`,
  an uncalled copy of the profile, is removed; `config.BuiltinPrecommitChecks` holds the six.
  **Behaviour change:** hooks now run the types a config names, honour its strategy, output directory and
  confidence filter, and exit 3 under `fail_on_incomplete`, so they may block commits they let through
  before; configs with `confidence_levels: all` (the shipped `config.yaml`) list LOW findings in hooks,
  while the exit gate is unchanged. Runs with no config file or with the config's own
  `profiles.precommit` are byte-identical outside `--debug`. Suppression hashes are unchanged (no
  finding's text, line or type changes).
- **secrets (credentials in URI user info):** a password or token in URI user info --
  `scheme://user:PASSWORD@host`, `https://TOKEN@host` -- is now detected, and therefore redacted
  ([#766](https://github.com/awslabs/ferret-scan/issues/766)). That is how `DATABASE_URL`, broker,
  proxy and registry URLs and JDBC DSNs carry a credential, and no capture path could see one: each
  needed a provider prefix, a key stem right before `=` or `:` (a URI password follows `user:`) or a
  quoted run without `:`, `@` or `.`, and the M24 cap then held an uncorroborated candidate at 55,
  under the threshold of the paths that could. Through the CLI 0 of 185 cases (25 schemes × 7
  placements, plus a length sweep) reported anything from any validator while `DB_PASSWORD=<pw>`
  reported the same password at 100, and since only findings reach the redactor a `DATABASE_URL`-only
  `.env` got no redacted copy, a YAML file with an extra `api_token:` got a "redacted" copy still
  holding the password, the `--stdin --enable-redaction` gateway passed it through and
  `--pre-commit-mode` exited 0. A new, separate candidate source parses the RFC 3986 authority by
  hand (`net/url` reads `jdbc:` URIs as opaque, rejects MongoDB's comma host list and quotes the raw
  URI, password included, in its errors): any scheme, JDBC included; the authority split at its last
  `@`, so an `@` in a path or query never matches; user-info and host grammar, so `${X}`, double-brace
  templates, `<password>` and `%s` fail by grammar. It reports the password exactly as written,
  percent-encoding included, as `detection_method: uri_userinfo`, typed as before from the value (a
  GitHub token stays `GITHUB_TOKEN`); a user name with no password is a candidate only when shaped like
  a token (20+ letters and digits, both present, 3.5+ bits per byte). It runs outside the line
  pre-check, which is unchanged, is never gated by the source-code lexer, has a threshold of 50 and is
  exempt from the M24 cap and from nothing else. What it does with a value reads only the value: a
  whole `$NAME` or `$(…)`, or only `*`, is no candidate; default credentials (`postgres:postgres`,
  `root:changeme`, the user name repeated) and values `plausibleUnquotedSecret` or `shoutySentinel`
  reject (`REDACTED`, `xxxxxxxx`) are kept at LOW 55 with a published `confidence_ceiling`, never
  dropped. Measured: one finding per case of the issue's script at 85-100 with the exact span, the
  `r01.env` and `r02.yaml` copies hold 0 cleartext passwords, the gateway leaks 0 and
  `--pre-commit-mode` exits 1 on a `DATABASE_URL`-only `.env` (0 before); 185 of 185 matrix cases report
  the exact password (85-100), and their redacted copies hold no 4-byte run of it under any strategy;
  the 24 structural decoys report nothing and the 6 default-credential decoys report LOW or nothing.
  **Additive, so suppression rules are unaffected**: the source runs after every other path has
  reported, and a password whose span equals or lies inside a span already reported keeps that finding
  (`DB_PASSWORD=<uri>` still reports the whole URI), so no existing finding's type, text, line, context
  or confidence changes and every existing rule still matches; the golden corpus moves no existing
  finding, `make score` is unchanged, and 63 public files with an `@` in an authority (Go 1.27.2
  sources, the Go module cache, Python 3.9 and `/usr/share/doc`) keep all 1,371 findings and gain 14,
  all published examples. New findings change exit status and add redacted copies. Recall cost: an
  unencoded `/`, `?` or `#` in a password ends the authority there, as it does for every URI parser.

### 🚀 Features

- **pkg/scan (`ParseStrategyStrict`):** `scan.ParseStrategyStrict(name) (RedactStrategy, error)` parses a
  strategy name exactly and returns an error for anything else, including `""`. `scan.ParseStrategy` is
  **deprecated** and unchanged (it still falls back to `format_preserving`), for the callers written
  against it. `scan.RedactText` and `scan.RedactFile` now return an error for a `RedactStrategy` outside
  the three constants (`RedactStrategy(7)`) before anything is written, as `pkg/redact.NewEngine` already
  did; only callers passing an undefined constant are affected. A pinned `ConfigPath` that **exists** but
  fails the strict load -- unparseable, or rejected by the schema -- now makes `ScanText`, `ScanFile` and
  `RedactFile` return that error instead of silently scanning with built-in defaults (measured: a pinned
  config holding a custom pattern plus `strategy: " simple "` went from 1 finding to 0 with `err=nil` the
  moment the schema was tightened, because the whole file was replaced by defaults). A **missing** path
  still falls back to defaults, per #317 ([#772](https://github.com/awslabs/ferret-scan/issues/772)).

## [v2.5.4] - 2026-10-16

### 🐛 Bug Fixes

- **config (internal_urls):** the shipped `config.yaml` enabled 17 `intellectual_property.internal_urls`
  patterns that name one organisation's own hosts rather than a naming convention. `make install-config`
  and `docs/INSTALLATION.md` copy that file into every new user's config, and every profile that does not
  override `internal_urls` (10 of the shipped profiles) inherits the list, so every other organisation's
  users got irrelevant `INTELLECTUAL_PROPERTY` detections for hostnames they will never see, and the
  default published hostnames that are nobody else's business. The 17 are removed; the generic naming
  conventions (`.*\.internal\..*`, `.*\.corp\..*`, `-internal`, `internal-`) and the public S3 endpoints
  stay, and an organisation that wants its own hosts detected adds them to its own config, as the
  surrounding comments already say. A guard test now classifies every shipped `internal_urls` pattern by
  shape — a naming convention, a private-use top-level label, a documented placeholder domain, or a
  public cloud provider's endpoint — and fails on any other literal registrable domain, so the shipped
  default cannot name a specific organisation again. No finding's Text, line or type changes for anyone
  who did not have those hosts in their files; a user who did, and relies on the default, should move
  the patterns into their own `internal_urls`.
- **secrets (list tails, collections):** the list-tail splitter added in #749 was **quadratic** and **reported every element of a minified line as a credential**, and the collection scan beside it was **quadratic on a bracket that never closes** ([#754](https://github.com/awslabs/ferret-scan/issues/754)). Every unquoted head followed by `,` or `;` re-split the whole rest of its line, so one line of K `;`-joined `token=<value>` assignments cost 0.81s / 2.53s / 9.96s at K = 2,000 / 4,000 / 8,000 through the CLI; it now costs 0.23s / 0.39s / 0.82s (median of three interleaved samples; `,`-joined lines and lines whose members themselves contain heads scale the same way). Every collection ran to its first closing bracket, so on one line of K `token=[<value>` openers that never close each one's region was the rest of the line: 1.51s / 6.02s / 25.04s, now 0.23s / 0.41s / 0.81s. Those regions also cost recall, by chance rather than by shape. Joined by spaces, each opener's one element was the rest of the line, which scores 25 below the value itself for its length and its spaces, so whether v2.5.3 reported it turned on what the random values happened to spell: on 7 of 12 draws of 16-character values at K = 4,000 a stray `dev` made the file "development" and no `aba`- or `bank`-style substring made it "Financial", and v2.5.3 reported only the last four openers' rest of the line — 4 findings, and none of the other 3,996 values on its own — while on the other 5 draws it reported all 4,000 rest-of-line texts, up to 95,992 bytes each. Every value is now reported on its own, 3,997 to 4,000 of the 4,000 across those draws, the rest rejected by the value filters and scoring every finding goes through. Joined by `, `, every later `token=[<v>` was reported, key and bracket included, beside its value. A collection now ends at its first closing bracket or where the next collection's key begins, whichever comes first, and the list-tail walk is lazy — one element at a time, stopping at the first that is not a member — and never walks a separator twice, so the work on a line is O(line length) for both. A tail element now belongs to the list only while it fits the **head's own value grammar**: whitespace on either side of a separator is skipped — every Unicode space v2.5.3's per-element `strings.TrimSpace` removed, so a no-break space, `\v`, `\f` or U+3000 next to a separator leaves a member's text, and its identity hash, exactly as v2.5.3 reported it; an empty element (`,,`, `, ,`, `;;`) is passed over; an element is the run of bytes the unquoted capture class admits, cut at the first byte outside it, and that byte ends the list unless a separator follows; a closed quoted member (`API_KEY=<a>,"<b>"`, or `ARGS=(--token=<a>,"<b>")` and `x = 'token=<a>,"<b>"'`, whose closing quote is followed by what closes the bracket, tag or string the list sits in) is a member, reported without its quotes as the quoted patterns report `API_KEY="<b>"`; a `${NAME}` reference is passed over unreported; any other element the head could not start (`$VAR`, `<placeholder>`, `[`, `(`, `{`, or a quote that does not close as a member, such as `"key":`) ends the list; and so does a new `key=value`, `key: value`, `key:value` or `--flag=value` pair, which is the next assignment rather than a member (`token=<a>;token=<b>` reported `token=<b>` beside `<b>`, and `ARGS=--token=<a>,--password=<b>` reported `--password=<b>`) — but a URL member (`DB_PASSWORD=<a>,postgres://app:<b>@db,<c>`, `TOKEN=<a>, https://hooks.example.net/services/<b>`) is not a pair, because the `//` after its scheme's one `:` is what no `key:value` has, so it stays a member, reported whole as the head reports `PASSWORD=postgres://app:<b>@db`, and the members after it stay in the list. A padded base64 member stays in the list wherever its padding ends the value — before prose, a tab, `//`, `)`, `</value>`, `">`, `&page=2`, or sentence and markup punctuation and then one of those (`<P>.`, `**<P>**`, `_<P>_`, `<P>?`, `<P>: rotate`, `<P>.";`) — because the padding is recognised by its own shape, one or two `=` written straight after a mixed-case base64 or base64url body a multiple of four bytes long and followed, after any run of `. ! ? : * _ ~ - + % @ ^ /`, by nothing that continues a value, rather than by whether the key's random bytes happen to include a `+` or `/` — read as a `key=value` pair instead, the member would be dropped, and left unredacted, for about a fifth of `openssl rand -base64 32` keys and most padded base64url ones. Measured with the producing tool against v2.5.3 on content-deduplicated public corpora: **29,130 JS/TS files 139,279 → 3,078 SECRETS findings** (136,218 removed from 184 lines, 98,557 of them HIGH, up to 20,066 on one line; 17 added, all minified aws-cdk-lib and handlebars code, 14 of them a shorter text of a finding v2.5.3 already reported on the same line — `CfnAccessKey(this,"Resource",…)` now reports `Resource`, not `"Resource"`); **1,455 Python files** 171 → 167, the four removed all function-signature fragments such as `chunk_size: int = …`; the **repository tree** 500 → 501 and **14,485 config, doc and JSON files** 6,255 → 6,248, every change there being the golden SARIF and GitLab outputs scanned as input (the stray quote below, a JSON-escaped `\n` followed by the next pair or the next collection's key, JSON-escaped markdown now cut at the first space), ten AWS IAM resource-type names that were the JSON keys of later objects inside an earlier collection's region, and four code samples in aws-cdk-lib READMEs, each a construct id or secret name passed to a `(this, …)` call — two that v2.5.3 reported with their quotes (`"CognitoClientSecret"`, and `'myDBLoginInfo')` with the closing paren) and two it did not; **4,016 `.yaml`/`.yml`/`.env`/`.ini`/`.properties`/Dockerfile/`.sh` files unchanged at 137** — but none of them has a head followed by a separator, so that is a statement of reach, not of precision, and probes were run instead: on 21 config shapes every real list keeps every member (`API_KEY=<a>,<b>`, `password: <a>, <b>`, `;`-lists, three members, padded base64, Dockerfile `ENV`, `export`, `.properties`), while `MODE=production` and `REGION=eu-west-1` stop being reported as secrets and `<b> # rotate quarterly` reports as `<b>`. After the fix a list reports at most 3 members on JS/TS and 2 on config and docs, so no element cap is added. Stated costs, each pinned by a test: a `user:password`-shaped member after a head (`PASSWORD=admin:<a>,root:<b>`) reads as the next pair and ends the list, because nothing in the bytes tells it from minified `expiresIn:n.expiresIn` — treating `key:value` as a member kept 1,413 more JS/TS findings (1,309 HIGH); an annotated member ends the list (`TOKEN=<a>, <b> (old), <c>` no longer reports or redacts `<c>`), because the space before `(` is the same rule that cuts minified fragments; a bare `$NAME` ends the list, because `$` begins ordinary identifiers in minified JavaScript; a quoted member whose content an unquoted member could not hold — a space, `#` or `;` in it, or a leading `(` — ends the list, though the quoted patterns report the same quoted text as a head (`PASSWORD="(<b>"`); a padded member glued to a byte that begins a value, or to punctuation and then one — `<P>>`, `<P>/path`, `<P>@host`, `<P>+x`, `<P>.x` — reads as the next pair and ends the list, because those are the bytes of `onClick=>f`, `isValid=!0` and `scaleBy=.5`; and a mixed-case key a multiple of four long with its `=`, written after a head and a separator as `contentType= json`, `contentType="/json"` or `allowOrigin=*`, reads as padding, so is reported as a member, cut where the value class ends (`contentType=`, at HIGH, where v2.5.3 reported `contentType= json` at MEDIUM); and so does an empty string assigned there (`baseUrl=""`, reported as `baseUrl=`), because it cannot be told from padding closed by an RST inline literal's backticks or a CSV or SQL escaped quote, where reading it as an assignment dropped 22–85% of real padded members by their own bytes. None of the padding or URL shapes occurs in the corpora above — instrumented, no element there reaches any of those three rules, so their precision rests on the pinned controls (`isValid=!0`, `scaleBy=.5`, `onClick=> run(`, `itemArr=[]`, `endpoint:https://…`, `mount:/var/lib/…` all still end the list) — and a quoted member closed by a bracket, tag or outer quote is reached 13 times, two of which clear the reporting filters: the two aws-cdk-lib secret names above. **Finding identities change.** A finding's matched text is part of its identity hash, so every list-tail or collection finding whose text changes gets a new hash — the stray closing quote is gone from `S = "secret: <v1>,<v2>"`, which reported `<v2>"`; a trailing comment, annotation or prose is gone from `<v2> # rotate`, `<v2> (old)` and `<P> rotate quarterly`, and the end of a tag from `<P>">`; a quoted member loses its quotes, and whatever closes after them (`"<v2>"` → `<v2>`, `"<v2>")` → `<v2>`); a collection element no longer runs on into the next collection (`<v1> token=[<v2>` → `<v1>`); minified fragments are cut at whitespace — and every removed finding has none. Suppression rules written against those findings stop matching; regenerate them — measured by generating rules with the v2.5.3 binary on a 25-line probe of these shapes and applying them with this one: 42 of 58 still match, the 10 whose text changed report again, and 6 match nothing because their finding is gone (five a key glued to a value that is still reported on its own, such as `token=<b>` and `--password=<b>`, and the annotated member's `<c>`). Redaction follows the same spans: on that probe 52 of 53 values are masked under all three strategies, the 53rd being that `<c>`, and `format_preserving` no longer masks a string's closing quote, a second `token=` key or a `# rotate` comment; on a second, 11-line probe of the padded, quoted, URL and empty-string shapes above, all 23 values are masked under all three strategies (and, as the stated cost, so is the `baseUrl=` key), where v2.5.3 left one (`<P>. # rotated`). A new guard, `internal/validators/secrets/list_and_sequence_complexity_test.go`, times both functions at 4x input on the shapes `TestValidatorComplexityIsSubQuadratic` never reaches — its secrets input separates heads with spaces and closes every bracket: 3.63x–4.41x on the fix, 12.77x–21.96x with the eager splitter or the v2.5.3 regions back or without the shared walked set, and exact candidate counts that each of those regressions also fails. Its ratio is asserted without `-race`, in its own `go-test.yml` step, as the goldencorpus guard's is, because the race detector compressed a regressed walk to 10.37x against the 8.0 bound; the main suite still runs it under `-race` for the counts. Closes [#754](https://github.com/awslabs/ferret-scan/issues/754).
- **secrets (unquoted assignments in source code):** an unquoted right-hand side in **code**
  position of a Python, JavaScript/TypeScript, Go or Terraform/HCL file is no longer reported
  as a credential. The unquoted-assignment family (#395, plus the #746/#749 plural, collection,
  list-tail and sequence paths) captured whatever followed `keyword[=:]` in every file. In
  `.env`, shell, Dockerfile, ini and YAML that is the literal value. In an expression language it
  is an identifier, member access, call or type, so `secret = config.secret_key`,
  `password: this.form.value.password,` and `token: AuthToken` all reached HIGH 100. A value-shape
  veto cannot close this: `token: AuthToken` is byte-identical in a `.ts` file, where it is a type,
  and in a `.yaml` file, where it may be a value. So a **lexical gate** now reads the file's
  grammar. One linear pass over the whole content marks strings (delimiters included), comments,
  docstrings, regex literals and heredoc bodies; Python f-string and t-string replacement fields
  are lexed as code, so a PEP 701 field holding the f-string's own quote (`f"{d["k"]}"`) does not
  end it early, and a JS `/` is read as regex or division from the last significant byte across
  newlines and comments: a `)` closing an `if`/`for`/`while`/`with` header ends no operand (the
  body's `/` is a regex), and in TypeScript a `!` straight after an operand is the non-null
  assertion, which does (`done! / total` divides). An unquoted-family candidate is dropped only if
  its **value start** is outside all of them, no byte of the captured value is the text of a
  backtick string (a JS template or Go raw string, so `atob(`…`)` and `` `${PREFIX}…` `` keep
  reporting), and it is not a hex literal. A template's opening backtick counts as code only when
  `${` follows it directly.
  Anchoring on the value rather than the keyword keeps a quoted collection element, or a quoted
  `getenv` fallback after an unquoted env-var name (`os.getenv(NAME, "…")`), after a code-position
  head. The gate only drops candidates, never touches the quoted patterns, provider literals, the
  entropy path, PEM blocks or the AWS secret-key path, and does not gate a candidate one of those
  claims on exactly the same span, so every surviving finding keeps `main`'s type and confidence.
  It **fails open**, leaving the file exactly as before, when the lexer ends outside code, a
  single-line string is unterminated, nesting is unbalanced or deeper than 256, a `.js`/`.mjs`/
  `.cjs` file contains JSX (or any of the six JS/TS extensions holds a closing tag, as a Qt
  Linguist `.ts` file does), a typographic quote stands in code (any Unicode quotation mark but
  `"` and `'`, such as `“ ” ‘ ’ „ « » ‹ › ＂ 「 」`, or a Windows-1252 smart quote, raw or decoded) or
  any other non-ASCII punctuation or symbol does (primes, ornaments, dashes, emoji — but not the
  connector punctuation and identifier extras Python and JS accept in names),
  so does the replacement character `U+FFFD` (what `Redact` makes of an undecodable byte), or the
  content exceeds 100 MB. The file type comes from the name on every channel, so
  `--stdin-name app.ts` and a `ScanText`/`Redact` label `app.ts` are gated, and `<stdin>`,
  `<text>`, `clipboard`, `.jsx`, `.tsx` and every other extension are not. Measured with the CLI, `main` (3df48ac, the v2.5.3
  code) against this build, on 58,055 content-deduplicated public source files: **Python
  3,403 → 1,796** findings (HIGH 631 → 131), **JS/TS 134,755 → 16,735** (HIGH 94,766 → 10,812),
  **Go 5,693 → 5,628**, **HCL 197 → 94**. Nothing was added, and every surviving finding is
  identical to `main`'s, confidence and detection method included. Every one of the 119,795
  removed values starts in code: checked with the language's own tokenizer (Python `tokenize`,
  esprima, `go/scanner`), and by hand for the 103 HCL values and the 14 Python values in files
  `tokenize` rejects. All 36,983 non-source files gave identical findings. The gate failed open on
  0 Python, 20 JS/TS (all JSX in `.js`), 0 Go and 1 HCL file. The #753 probe of 24 everyday code
  lines goes from 17 reported to 0, while connection strings, `?token=` URLs, comments,
  docstrings, `.env` bodies in triple-quoted strings, Go raw strings, backtick literals, hex and
  JSX text in `.js` keep their exact confidence. **Accepted loss:** a bare credential pasted
  unquoted in code (`API_KEY = Xk9…` in a `.py`) is not reported. It is not a string in these
  languages and the program would not run; the loss is pinned by a test. **Residual loss:** a
  collection or list-tail element that starts in code and runs into a quoted string,
  `token = first_token_value, decode("…")`, drops with its head; counting quoted text as well
  would have kept 35,974 more JS/TS findings, all on minified lines. **Residual:** a keyword inside a docstring still reports, e.g. the Sphinx field
  `:type token: RequestToken` (36 in this corpus). The golden case
  `secrets_code_expression_known_fp` is inverted: the same lines in `src/models.ts` and
  `src/models.py` give zero findings beside in-file literal controls, a YAML control still
  reports, a React component in `src/Help.js` reports its JSX-text credentials, and the
  extension-less case stays as the pin that untyped input is not gated. See "Unquoted assignments
  in source code" in `internal/validators/secrets/README.md`
  ([#753](https://github.com/awslabs/ferret-scan/issues/753)). Closes
  [#753](https://github.com/awslabs/ferret-scan/issues/753).
- **redaction (container, unusable home):** every `--enable-redaction` run in the shipped container
  image panicked with a stack trace at exit 2 before reading its input, whatever the file type
  (`panic: config problem: mkdir /home/ferret/.config: permission denied`), and so did any host run
  whose home could not be created; on every other host each redaction run left pdfcpu's
  configuration tree, 187,758 bytes measured, in `~/.config/pdfcpu/`
  ([#776](https://github.com/awslabs/ferret-scan/issues/776)). The PDF redactor, registered for
  every redaction although PDF redaction is not implemented, built its pdfcpu configuration in a
  mode that creates that directory and panics when it cannot. It now uses pdfcpu's stateless
  configuration, which reads and writes nothing on disk; the redactor still declines PDFs exactly as
  `docs/redaction-support.md` documents. Separately, the image's `/tmp` and `/home/ferret` were
  `root:root 0755`, because a `COPY` of a directory does not carry the directory's own mode or
  owner, so the image's user could write neither; they are now `1777` and `1000:1000`. The docker
  workflow now runs a redaction inside the image on every pull request, before anything is pushed
  (`scripts/container-redaction-smoke.sh`); it ran only `--version` and `--help` before, only after
  a push, and never failed. No finding, suppression hash or redacted byte changes.
- **config discovery (untraversable home):** a run without `--config` died with a nil-pointer panic
  at exit 2, scan or redaction, when a discovery candidate could not be stat'ed for a reason other
  than its absence, such as a home the process cannot traverse (`HOME` left pointing at another
  account's home, permission denied) or a path running through a regular file. Such a candidate is
  now skipped like an absent one (#776).
- **secrets:** an unquoted value whose key is itself a query-string parameter (preceded by `?` or
  `&`) now ends at the `&` that starts the next parameter, and every later parameter is matched on
  its own; elsewhere a value is taken whole, as before, so a credential containing `&x=` is
  unchanged. In particular, `;`-delimited connection strings (JDBC, ADO.NET, ODBC) and
  commented-out assignments (`#password=…`, `;password=…`) keep their whole value and therefore
  their hashes. This changes the matched text, and therefore the finding hash, for affected
  findings: suppression rules written against the old, longer value stop matching and need to be
  re-created ([#758](https://github.com/awslabs/ferret-scan/issues/758)).

### 🔨 Internal

- **ci (changelog):** a pull request that changes what a release ships now fails unless it adds an
  entry under `[Unreleased]`, or carries the `no-changelog` label as a recorded decision. v2.5.3
  shipped four such PRs with no entry at all — nothing asked for one: there was no PR template,
  `CONTRIBUTING.md` did not mention the file, and no check read it — so the release-time promotion
  found `[Unreleased]` empty and, correctly, did nothing. "Ships" is derived from the import graph
  for Go (`go list -deps ./cmd/... ./pkg/...`, unioned across linux, darwin and windows, embedded
  files included, plus every buildable file under `cmd/` and `pkg/` so deleting a public package
  counts), rather than from a path list, so a newly imported package is covered the day it is
  imported and test support such as `internal/perfguard` never is. `go.mod`, `.go-version`, the
  pre-commit hook definitions, the PyPI wrapper and a title marked breaking (`type!:`) also require
  one; dependabot is exempt. **The entry must land under `[Unreleased]` on GitHub's merge result**,
  not merely somewhere in the file, and a subsection heading on its own is not an entry — and that
  half was measured to matter more than the first. Replayed over the 129 PRs merged 2026-08-28 to
  2026-10-06, the check fails exactly 15 — the four v2.5.3 PRs, and **11 whose entries were filed
  under releases from February and May** (`[v1.5.0]` to `[v1.7.0]`), where they still were — and
  warns on one more, whose second entry sat under v1.7.0: so a September SARIF fix sat under
  v1.7.0's *Performance*. All 12 were already misplaced on the PR's own head commit, so no merge
  moved them: each bullet was placed beside a subsection heading that repeats in every release, and
  in 6 of the 11 `[Unreleased]` had no such heading (`### ⚡ Performance`, or `### 🚀 Features`
  where it uses `### ✨ New Features`), so the only match was in an old release. Nothing read which
  section an entry landed in; placement is now checked on every PR that touches the file, required
  or not. The 12 are moved, byte-for-byte (the file's multiset of non-blank lines is unchanged),
  into `[v2.5.2]`, the section v1.7.0 to v2.5.2 were folded into; the four v2.5.3 PRs are
  backfilled from their descriptions. **A PR-time result goes stale when a release lands while the
  PR is open** — the check read the old layout and nothing re-runs it, and a clean three-way merge
  then files its entry under the release just promoted — so an `after-merge` job re-checks on the
  push to `main`, comparing where the PR's own branch put the entry with where the merge put it; a
  deliberate backfill is filed under the release on its own branch too, and passes. A release-time
  backstop warns when a tag's promotion is a no-op although its range contains `fix`, `feat` or
  `perf` commits — it would have fired on v2.5.3. A pull-request template, a `CONTRIBUTING.md`
  section and a `make pr-checklist` line state the rule where a contributor meets it.
- **tooling (commit format):** `scripts/check-commit-format.sh`, which
  `docs/CONVENTIONAL_COMMITS.md` tells contributors to run before they push, could not fail. A
  subject that broke the format printed ❌ and the script still exited 0; the oldest commit of
  every range was never read, so the default range (`HEAD~1..HEAD`, one commit) checked nothing;
  and a range git could not read passed. `make check-commits` and `make check-commits-range`
  reported any failure as "Commit format checker not found". The script now checks every commit,
  exits 1 when one fails and 2 when git cannot read the range, and skips merge commits as
  `scripts/version-helper.sh` does; the make targets pass its exit status through.
- **ci (go pins, container scan):** two gaps that let the Go 1.27.1 advisories sit on `main` for a
  week after the fix for them had landed. **Nothing ran `make check-go-version`**, so dependabot's
  builder bump (#755) left `.go-version` — the pin the release, PyPI and test workflows install —
  one patch release behind the image; `go-version-check.yml` now runs it on every pull request that
  touches a pinned file, online, so the Dockerfile digest is compared with the registry too, and a
  builder bump stays red until `.go-version` follows it. The `go-version-check` pre-commit hook that
  `docs/GO_VERSION_MANAGEMENT.md` has described all along is now defined. **The Grype job scanned
  `:latest` on every push to `main`**, and `:latest` only moves on a release tag — so each push
  re-scanned the previous release and filed its findings against the main commit just built, which
  no fix on `main` could clear (the Trivy step beside it has always scanned the built tag and
  reported zero). It now scans the tag the run pushed, passed from the build job as an output.
  Reviewing those findings also showed Grype reporting 9 of the 12 stdlib advisories that
  `govulncheck -mode=binary` finds in the same binary.
- **ci (runners):** every Linux job now runs on `ubuntu-24.04` instead of the `ubuntu-latest`
  label, which GitHub moves to Ubuntu 26.04 a few jobs at a time between 19 October and 19 November
  2026 (actions/runner-images#14748). Under the label a single push could have landed on either
  image for a month, with Docker 28→29, jq 1.7→1.8 and make 4.3→4.4 changing underneath the
  workflows and the growth-ratio guards unable to tell runner noise from a regression. The pin is
  bumped deliberately once a trial run on `ubuntu-26.04` is green. macOS and Windows are unchanged:
  `macos-latest` and `windows-latest` already resolve to macOS 26 and Windows Server 2025.

### 🔒 Security

- **build (go 1.27.2):** move every Go pin to **1.27.2**, which carries the fixes for the twelve Go
  1.27.1 standard-library advisories published 2026-10-08 — GO-2026-6599, -6600, -6603, -6605,
  -6607 through -6613 and -6617, in `net/http` and its HTTP/2 implementation, `net/textproto`,
  `crypto/tls` and `html/template`. The Dockerfile builder was already on 1.27.2 — dependabot moved
  it in #755 — but **`.go-version` was not**, and `.go-version` is what `release.yml`,
  `pypi-publish.yml` and `go-test.yml` install. So the next tag would have published a clean
  container beside GitHub release binaries, a Homebrew formula and a PyPI wheel still built with
  1.27.1, while the test matrix kept exercising a toolchain the image no longer used.
  `make check-go-version` exists to report exactly that split, and does — it exits 1 on `main` —
  but no workflow runs it. **`make sync-go-version` could not repair it either.** `resolve_digest`
  piped `docker buildx imagetools inspect` into an `awk` that exits at the first `Digest:` line, so
  docker died on the closed pipe, `pipefail` marked the branch failed after it had already printed,
  and the HTTP fallback printed the digest a second time: two lines, which `check` reported as
  digest drift against a registry serving the pinned digest, and which `update` fed into `sed` as
  an unterminated expression before `set -e` stopped the script with the Dockerfile untouched and
  `.gitlab-ci.yml` never reached. The branch now captures the output and parses it, and
  `tests/integration/go_version_digest_test.go` drives the real script against fake `docker`,
  `crane`, `curl` and `jq` that reproduce the write-after-exit: both cases fail on the old script
  with that two-line verdict and pass on this one. The resolved digest, `sha256:f92b6ef8…`, was
  cross-checked by hand against `public.ecr.aws`: `GOLANG_VERSION=1.27.2`, linux/amd64 and
  linux/arm64 both present. **The nine open code-scanning alerts (#3833–#3841) do not close on
  merge.** They are Grype readings of `ghcr.io/awslabs/ferret-scan:latest`, which is still the
  v2.5.3 image — `go version -m` on its binary says go1.27.1 — so they close when the next release
  is cut from this pin; `govulncheck -mode=binary` on the `:main` image built after #755 already
  reports only the accepted GO-2026-5932. Docs that named 1.27.1 as the current version are
  refreshed, and `THREAT_MODEL.md`'s TM-10 row names the tag shape instead of a version.

## [v2.5.3] - 2026-10-07

### 🐛 Bug Fixes

- **secrets (type annotations):** a typed field whose name carries a secret stem was reported as a
  credential — `session: Optional[Session]` and `api_key: Optional[SecretStr]` at **HIGH 93%**,
  `password: Optional[str]` at MEDIUM 68% — in every release since v2.3.3, when the
  unquoted-assignment matcher shipped ([#395](https://github.com/awslabs/ferret-scan/issues/395)),
  so a blocking gate on ordinary typed Python went red. The matcher captured the whole annotation as
  the value. A captured value shaped as a bare parameterized type, `Ident[...]` (optionally dotted,
  as in `typing.Optional[str]`), is now rejected; the veto is value-intrinsic, since a real
  credential is not shaped like a type, and quoted assignments are unaffected
  ([#745](https://github.com/awslabs/ferret-scan/issues/745)). This **narrows**
  [#742](https://github.com/awslabs/ferret-scan/issues/742) rather than closing it in full: a bare
  type (`token: AuthToken`, HIGH 100%), a TypeScript generic (`let token: Promise<AuthToken>`,
  MEDIUM 85%) and a bare call (`session = get_session()`, MEDIUM 75% — the last line of #742's own
  reproduction) still report on v2.5.3, and
  [#747](https://github.com/awslabs/ferret-scan/issues/747) records them in the golden corpus as
  known false positives; they are tracked in
  [#753](https://github.com/awslabs/ferret-scan/issues/753).
- **secrets (lists, collections, plural keys):** four credential shapes were invisible to the
  assignment matcher — a plural key (`tokens: …`, `"api_keys": "…"`), a bracket between the
  delimiter and the value (`"api_keys": ["…"]`, an ordinary JSON config shape), a list tail
  (`secret: <first>,<second>`), and a cross-line sequence item under a secret key. A value in them
  was reported only if it happened to be a quoted, high-entropy base64-like string, which the
  separate entropy pass catches whatever its key; an unquoted value, or a password-like one such as
  `Sup3rS3cretDbPass!`, reported **nothing at any confidence**. The new
  matchers run **alongside** the existing ones, which are byte-for-byte unchanged, because a
  finding's identity hash folds in its matched text: widening an existing capture would have
  silently stopped every suppression rule written against it from matching. No pre-existing
  golden case changed. A plural keyword now also counts as context for scoring (`tokens =` scored
  55, under the threshold of 60, against 97 for `token =`), with the plural required to end at a
  boundary so `tokensize` does not count
  ([#749](https://github.com/awslabs/ferret-scan/issues/749)). Closes
  [#746](https://github.com/awslabs/ferret-scan/issues/746).
- **email (TLD snapshot):** the embedded IANA root zone is refreshed (1437 TLDs). The month-old
  snapshot still recognised `juniper`, since withdrawn, so an address on it escaped the low-band
  ceiling for unrecognised TLDs. `scripts/check-tlds.sh update` now prints the regenerated Go file
  its usage text always promised, rather than a bare list to hand-format, so a refresh is one
  command ([#750](https://github.com/awslabs/ferret-scan/issues/750)). Closes
  [#741](https://github.com/awslabs/ferret-scan/issues/741).

### 🔨 Internal

- **deps (pdfcpu v0.16.0):** the bump in [#743](https://github.com/awslabs/ferret-scan/issues/743)
  merged with every check red — `api.ValidateFile` gained a `context.Context` and a progress-options
  parameter — leaving `main` unbuildable. The one call site is updated, with no change to detection
  or redaction behaviour ([#748](https://github.com/awslabs/ferret-scan/issues/748)).

## [v2.5.2] - 2026-09-24

### 📚 Documentation

- **quotas:** correct the performance and error tables in `docs/reference/quotas-and-limits.md`, where **every row of the "Processing and Performance Limits" table was false** and had been since the project's first commit. It advertised Maximum Workers 32 ("regardless of CPU count"), a 2-worker floor "always maintained", a 1GB memory-pressure threshold, 250MB/10MB file-size worker scaling, and a 10MB chunk size with 1KB overlap — all marked **Configurable: Yes**. The real pool is `min(NumCPU, 8)`, derived *from* the CPU count, with no flag, config key or environment variable input; there is no memory-pressure detection, no file-size worker scaling and no chunking. Rows 1-3 were verbatim copies of `DefaultResourceLimits()` in `internal/parallel/resource_monitor.go` and rows 6-7 of `ChunkSizeMB: 10` in `internal/preprocessors/streaming_processor.go`, both deleted as never-wired dead code (`8cf13a6`, `00547f7`); the 250MB row never matched even the dead code, whose thresholds were 100MB/10MB and adjusted *batch* size. Two documented errors the tool cannot emit are removed — `File too large: chunk offset exceeds int32 maximum` ("File exceeds ~214GB"), whose string has only ever existed in this document, and `System under memory pressure`, whose advice to "reduce worker count" is impossible — along with the `Theoretical Maximum ~214GB` row resting on the same non-existent bound. The refusal table now lists all four real messages with the component that emits each, having previously misattributed the plain-text preprocessor's to the web UI and omitted the web UI's own. `parallel.MaxFileWorkers` and `parallel.FileWorkers()` are named so the number has one source, and four tests read the document itself so it cannot drift again. Also: `docs/user-guides/README-Preprocess-Only.md` no longer shows a `max_file_size` key under `text_extraction` (verified to print `Warning: unknown config key "max_file_size" — ignored`), and `docs/development/content-routing-troubleshooting.md` gains a warning banner — 29 of the 31 config keys and all 17 flags it documents do not exist ([#503](https://github.com/awslabs/ferret-scan/issues/503)). Closes [#411](https://github.com/awslabs/ferret-scan/issues/411).
- **content routing:** delete `docs/development/content-routing-troubleshooting.md` (764 lines) and correct the two documents it was cross-referenced with, replacing the banner #411 left as a stopgap. Every "Diagnostic Steps" and "Solutions" block told the reader to run a flag that does not exist or set a key that is silently ignored, so the guide could not be followed at any point. Re-measured against the binary rather than taken from the issue: **17 of the 21 flags** it shows are unregistered (`rc=2`, `flag provided but not defined`) and **39 of the 40 yaml keys** are rejected at top level — the one real section being `preprocessors`. Two corrections to the issue's own audit, both by execution: `window` is **not** a real key (it appears only inside the guide's `monitoring.yaml` alerting example, a file the tool never reads, and the schema has `windows` — a Windows-settings section — not `window`), and the count is 40 keys rather than 31. **Deleted rather than corrected, and not because the architecture is fiction — it is real.** `internal/router.ContentRouter`, the dual document/metadata paths in `EnhancedValidatorBridge`, `ClassifySection` and the declared-sections design all exist and were confirmed at HEAD. The file went because everything true in it is **already documented better elsewhere**: `docs/development/enhanced-processing-sequence.md` §3.3 quotes `ClassifySection`, states the forged-marker hazard with its consequence ("findings were deleted, not relabelled") and names the fail-closed property. What the guide added on top was a *fictional* diagnostic surface — 17 flags, a `logging:` section with a configurable `level`, an `alerts:` block, and a catalogue of log messages in a `LEVEL component: text (k=v)` format the tool has never emitted. **The companion fix was mandatory, not optional:** `docs/development/content-router-architecture.md` described the routing design **inverted** — steps 3-5 of "Content Separation Logic" said the router "looks for metadata section markers (e.g. `--- image_metadata ---`)" and "extracts content between section markers". That is the design that was *removed*, and removed as a security defect: the source calls re-parsing those markers in-band signalling, "the same class of defect as SQL injection", because a document author who types `--- office_metadata ---` chose the routing. Deleting the guide while leaving that in place would have left the tree asserting the vulnerable design, so it is rewritten to the declared-sections model with the hazard stated. Its four absent flags and its four invented log lines are replaced with the real single-line JSON records, captured verbatim. **What survives is one genuinely followable procedure, and it now lives in `docs/development/debug_logging.md`:** `--debug` emits structured records keyed `component`/`operation`/`success`, and `declared_sections`, `routing_success` and `fallback_used` are the fields that answer the questions the deleted guide was asking. Two measured caveats are documented there for the first time — `FERRET_DEBUG` is enabled by **any non-empty value, so `FERRET_DEBUG=0` turns debug on** (`os.Getenv(...) != ""`; verified 0 records unset, 2 records at `FERRET_DEBUG=0`), and it is read *after* the router and bridge are constructed, so it does **not** produce their records: `--debug` shows 5 components, `FERRET_DEBUG=1` shows 2, and the 3 it omits are exactly the routing subsystem. `FERRET_VERBOSE`, advertised in 4 documents, is removed everywhere: it is read nowhere in the tree and output is byte-identical with and without it, against 11→26 lines for `--verbose`. Three inbound links are fixed (`docs/README.md` index entry dropped; two See-also links retargeted to the sequence document), leaving **zero** dangling references. **A guard now covers the class**: `cmd/documented_flags_test.go` asserts every flag advertised on a `ferret-scan` command line in `docs/` is one the binary registers, reading the registrations rather than `--help` — which is itself prose, and drifts (40 registered, 37 in help). Its own control test caught two real bugs in it before it was trusted: `^` missed indented commands inside fenced blocks, and `ferret-scan\b` matched inside `ferret-scan-profile.exe` because RE2 treats `-` as a non-word character, so another program's `--memprofile` was being attributed here. Four files that still violate are listed explicitly with the issue tracking them, and a second test fails if a listed file becomes clean, so the list cannot quietly outlive the problem. Filed from this audit: [#555](https://github.com/awslabs/ferret-scan/issues/555) (10 absent flags in an orphaned 525-line near-duplicate runbook, plus 13 `FERRET_*` variables that are never read) and [#556](https://github.com/awslabs/ferret-scan/issues/556) (`ferret-scan scan <path>` is documented 88 times across the Windows guides; there is no subcommand, so `scan` is taken as the path — it scans nothing and **exits 0**). Closes [#503](https://github.com/awslabs/ferret-scan/issues/503).
- **docs (flags, env vars):** delete an orphaned 525-line runbook and stop advertising **14** `FERRET_*` environment variables the binary never reads. `docs/troubleshooting/enhanced-architecture-runbook.md` is removed: it is unreachable (no doc, index, README or nav links it), **10 of its 13 flags do not exist** (`rc=2`, `flag provided but not defined`, each executed), all 10 of its log-grep tokens have zero non-test Go hits, and the premise under every diagnostic step — `/var/log/ferret-scan/ferret-scan.log` — exists nowhere, because the binary has no file logger. Its one apparently rescuable item was checked before discarding: `fallback_activation` is **unreachable code** (the error path it needs is returned earlier) and the `fallback_used` field it emits is hardcoded `false`, so documenting it would describe an event no operator can observe. Its one true note was already covered better in `docs/architecture-diagram.md`, and its closing sentence — "tracked as v2 Phase 3" — was false: `V2_ARCHITECTURE.md` marks that work **merged**. **The env-var count is 14, not the 13 filed.** `FERRET_CHECKS` is advertised inside pre-commit `env:` blocks, which a repo-wide `os.Getenv` grep structurally cannot see; the reliable oracle is binary-scoped — `strings <binary> | grep -o 'FERRET_[A-Z_]*'` yields only **7** real names. **Not every mention is an advertisement**, and getting that wrong would have deleted true statements: `docs/PRE_COMMIT_INTEGRATION.md` lists dead variables under a literal `# OLD (remove this)` heading and `docs/development/debug_logging.md` states "There is no `FERRET_VERBOSE`". Both are correct prose that names a dead variable, so the new guard exempts a block carrying a negation marker, and its marker list is deliberately unambiguous — `"reads it"`, `"no longer"` and `"deprecated"` were dropped as candidates because each also appears in prose that still tells the reader to SET the variable. Actions differ per variable rather than being a blanket delete: `FERRET_FAIL_ON` is **replaced** by the real `FERRET_PRECOMMIT_EXIT_ON` (the capability exists under another name, and the documented "advisory mode, never block commits" did not stop blocking); `FERRET_TEST_MODE` keeps its Makefile role and loses only its fictional "AWS mock" promise; `FERRET_QUIET_MODE` is removed from the **Dockerfile** as well as the docs, since deleting only the prose would leave the image advertising a dead knob; and `FERRET_TEMP_DIR` is replaced by `platform.<os>.temp_dir` with its real, narrower scope stated. That replacement carried a trap worth recording: the configured value is used **verbatim** — `tempDirOverrideValue()` returns it unchanged and nothing calls `os.ExpandEnv` — so the first draft's `"%TEMP%\ferret-scan"` would have created a directory literally named `%TEMP%\ferret-scan`. Also fixed: `docs/development/file-router-metadata-capabilities.md` had **two** broken commands, not one — the absent `--dry-run` and a `--profile` with no value (`flag needs an argument`), of which only the first was visible to the flag guard; `docs/development/debug_logging.md` contradicted itself, asserting `FERRET_DEBUG` was the only debug variable while three more were advertised further down the same file; and six documented invocations of `ferret-scan-precommit`, a wrapper the installer deliberately stopped creating, now call `ferret-scan --pre-commit-mode` instead (the `UNINSTALL.md` references are kept and scoped as cleanup for an older install). A new guard, `cmd/documented_env_vars_test.go`, covers the class, and the two now-obsolete `knownGaps` entries are dropped from `cmd/documented_flags_test.go`. The residual `Makefile` wrapper target is tracked separately in [#563](https://github.com/awslabs/ferret-scan/issues/563). Closes [#555](https://github.com/awslabs/ferret-scan/issues/555).
- **docs (argument arrays):** the non-existent `scan` and `web` subcommands survived in **eight** places that express the invocation as an ARGUMENT LIST rather than a shell command line, where the #559 guard could not see them — a `launch.json` `"args"` array, four PowerShell `@(...)` / `-ArgumentList` forms, a tab-completion candidate list, and a pre-commit YAML `args:`. The issue reported 4; there were 8, and one of them is a different route to the same failure. `docs/INSTALLATION.md` documented `args: ['--file', '--confidence', 'high,medium', '--format', 'text', '--quiet']` — `--file` takes a value, so with none it consumes `--confidence`, and from there every remaining flag becomes a positional path. Measured on that line verbatim: four `Error processing ...` lines and **exit 0**, with `--confidence`, `--format` and `--quiet` all silently ignored, so a team following the install guide got a pre-commit hook that ran with default settings and reported success. The tab-completion list was handing `scan` and `web` to anyone pressing Tab. **The guard is widened, which is the half that stops this recurring** — a one-off edit was what left these behind after #556. `cmd/documented_arg_arrays_test.go` reads argument lists in all four syntaxes and fails on the two shapes that lose flags: a leading token that is not a flag **with a flag after it**, and a value-taking flag with no value. Both halves of the first rule are load-bearing — `args: ["/data"]` in the Docker guide is a bare positional with nothing following, so it loses nothing and must not be flagged. The value-taking flag set is read from the binary's own `flag.String`/`Int`/… registrations rather than restated, so it cannot drift. It is deliberately anchored on the argument-list SYNTAX and not on the word `scan`, because the gitlab-sast report schema has a top-level `"scan": {` key documented in two files: matching the verb would fire on correct documentation, and a guard that does that gets switched off. A completion list is checked separately, since its flags legitimately carry no value — there the rule is that every candidate must be a registered flag. Fifteen control cases pin the boundary, and reverting each of the five distinct shapes fails the guard. Closes [#564](https://github.com/awslabs/ferret-scan/issues/564).
- **docs (gitlab ci):** replace the job-by-job inventory in `docs/deployment/GITLAB_CI_SETUP.md` with a page that points at `.gitlab-ci.yml` instead of restating it. **Eighteen of its nineteen `####` sections named a job that does not exist** — `docker:build`, `test:unit`, `test:integration`, `test:race`, a `test:go-1.24`/`1.25`/`1.26` matrix, `security:sast`, `security:secret-detection`, `security:dependency-scanning`, `license_scanning`, `code_quality`, `coverage`, `benchmark`, `pages`, `release` and four troubleshooting sections — while the eight real jobs (`build`, `prepare-python`, `gosec-sast`, `ferret-sast`, `gemnasium-python-dependency_scanning`, `goreleaser-release`, `auto-version-tag`, `manual-release-tag`) went unmentioned. `build` was the only true heading. The surrounding prose was fiction of the same kind: it promised GitLab Pages hosting at a specific URL, container-registry publishing, merge-request coverage and code-quality widgets, JUnit test reports, licence-compliance gating and benchmark regression tracking, **none of which is configured**, plus a caching block whose YAML did not match the file (three cache paths keyed `${CI_JOB_NAME}-…` against one path keyed `go-cache-v2-…`). **Genericised rather than corrected, because the inventory is what rots.** A correct job list needs re-verifying on every pipeline edit, and this one had never been verified at all; the page now names `.gitlab-ci.yml` as the source of truth, tells the reader that `stages:` gives the order and each top-level key below it is a job, and documents only what the file cannot say for itself. 285 lines become 85. What survives was checked by execution, not carried over: the four `make` targets and `scripts/run-tests.sh` it tells you to run all exist, and the `FERRET_TEST_MODE` correction is kept (the targets set it themselves, no production code reads it, and it mocks nothing). **The absences are now documented as absences**, in a table, because a reader hunting for a coverage widget the old page promised had no way to learn it was never wired up; the commented-out Kaniko component is explained with its real reason — the placeholder path makes the whole file fail to parse, which would stop the security jobs running — and the resulting empty `docker` stage is stated. Security scanning is described as enabled without enumerating it, since which jobs GitLab's SAST, Secret-Detection and Dependency-Scanning templates expand to depends on the instance tier. **A guard covers the class:** `cmd/documented_ci_jobs_test.go` treats a `#### `name`` heading in `docs/deployment/` as a claim that `name` is a job and checks it against the file's top-level keys, with template-provided jobs allowed only alongside the template that supplies them. Restoring the old page makes it fail with all **13** distinct fictional job names listed, and because the rewritten tree contains no such headings the extractor is unit-tested against synthetic markdown in both directions — the inventory shape is caught, while a backticked filename in prose, a heading with prose around the token, a table row and an unbackticked heading are not — so a regex that stopped matching cannot pass as a clean tree. Also, two Go versions #576 does not reach stop being tracked by hand: the README's install table cited **Go 1.26.6** as a from-source requirement when `.go-version` said 1.26.7 and now cites `.go-version` itself, and `docs/webui-version-info.md` labels its `go1.26.2` sample as illustrative alongside the placeholder `commit` and `version` beside it, stating that the field reports the build toolchain and is not a supported-version claim. Two always-broken links are also retargeted: `README-Enhanced-Metadata.md` and `README-Preprocess-Only.md` both offered a "Testing Guide" at `docs/testing/TESTING.md`, a path that has never existed in the repository's history, and now point at `docs/testing/TEST_PLAN.md`; `docs/` is left with **zero** unresolvable relative links. Closes [#575](https://github.com/awslabs/ferret-scan/issues/575).

### 🔒 Security

- **release:** releases were gated on **nothing**: `go-test.yml` never runs on a tag push and checks
  out without tags, while `release.yml` had the tags and ran no tests — so a tag cut at a red commit
  released anyway, and both v2.5.0 and v2.5.1 shipped outside the version range the ASH plugin pins
  with no gate firing (ASH installs unconditionally, so an out-of-range release strands its users on
  the last in-range version; v2.5.1 additionally shipped a breaking-flagged commit as a patch,
  [#732](https://github.com/awslabs/ferret-scan/issues/732)). `release.yml` now runs the ASH
  version-window test **before goreleaser publishes anything**
  ([#730](https://github.com/awslabs/ferret-scan/issues/730)). Stated plainly: this **blocks every
  release until ASH raises its range** — that is the gate working, since the coordination is supposed
  to happen before the tag. The deliberate escape hatch is the repository variable
  `SKIP_ASH_WINDOW_GATE=true`, which records the bypass in the run log instead of leaving the gate
  unwired.

- **build:** adopt the republished `golang:1.27.1-alpine` builder digest, which moved from Alpine
  **3.24.1 to 3.24.2**. `make check-go-version` caught the drift and refused to proceed — which is the
  digest pin doing its job (TM-10): a mutable upstream tag was republished under the same name.
  Verified before adopting, against the registry rather than by assumption, because the Go version
  moving would be a different and larger decision:
  - the served digest is `sha256:4cb7ac97…`, computed from the manifest bytes rather than taken from
    the check's own output
  - `GOLANG_VERSION=1.27.1` and `GOTOOLCHAIN=local` are unchanged on **both** `linux/amd64` and
    `linux/arm64/v8`, the two platforms `docker-multiarch.yml` builds
  - of the image's ten build steps, **exactly one differs**: `ADD alpine-minirootfs-3.24.1-… /` became
    `3.24.2-…`. The Go install step (`COPY /target/ /`) is byte-identical, so the toolchain layer was
    not rebuilt — only the OS beneath it
  - the previously pinned digest is **still pullable**, so nothing was broken; this was drift, not an
    outage, and the v2.5.0 images built on the old base
  Note the final stage is `FROM scratch`, so the builder base affects build provenance rather than the
  runtime surface of the published image.

- **driverslicense:** a real licence number is no longer **dropped** — and returned in cleartext — because a suppression keyword sits anywhere on the same line. `markerBeforeLabel` located the licence label by searching a separate 11-entry `dlLabelForms` list, while the vocabulary that *admits* a line as a DL line (`positiveKeywords`) is much larger — it includes bare `license`, `licence`, `dmv`, `driving`, `permit`, `operator`, `state id` and the camelCase/snake_case spellings added for [#438](https://github.com/awslabs/ferret-scan/issues/438). **The two lists had drifted, and every spelling in the gap fell through to a fallback where any marker anywhere on the line suppressed.** Because that returns −20 against a base of 20 and the emit gate is `confidence <= 0`, the finding was **dropped, not demoted**: nothing reaches the redactor, and a file with no findings gets no redacted output, so the value survives in cleartext. The label position is now derived from `positiveKeywords` itself through a new `kwmatch.IndexLabelLower`, which shares the separator-flexible semantics admission uses — so a spelling added for admission cannot silently reintroduce this. **The issue's own framing was refuted on three points, and the defect is worse than filed.** It is *not* limited to test fixtures: ordinary DMV/HR prose was silently dropped — `license I1234567, road test scheduled`, `DMV I1234567, road test scheduled`, `driving license I1234567 vision test passed`, `operator license I1234567 breath sample collected` all reported **0 findings**, which are the exact phrasings the code comment claimed were fixed. It is *not* about RFC 2606: `demo.com` and `status.mock.acme.io` are not reserved names and suppressed identically, so the second half of the fix keys on **token shape** — a marker word joined to a following `.` or `@` is a hostname component, not an apposition — rather than on a list of reserved domains. And it is *not* document-wide: the scope is the **line** (value and marker on separate lines always reported), so the title's "anywhere in the input" overstates it. **A conflation was untangled to fix it without losing precision:** `strongSuppressKeywords` mixed provenance markers (`test`, `example`, `sample`, `placeholder`, `fake`, `mock`, `demo` — the data is not real, so *position matters*) with identifier-type markers (`uuid`, `guid` — the value is a different kind of identifier, so position is *irrelevant*). Its own comment already described both. Widening the label vocabulary made a trailing `uuid` stop suppressing and looked like a regression; splitting the classes fixed that without narrowing the leak fix, and a test now pins the split so they cannot be merged again. Mutation-verified 4 of 4: narrowing the label search back, removing the hostname-component guard, merging the marker classes, and dropping `IndexLabelLower`'s camelCase semantics are each caught. Closes [#614](https://github.com/awslabs/ferret-scan/issues/614).

- **execguard, vin, bankaccount:** **any validator could be silently switched off for a whole file by content the scanned document controls**, and the tool then reported a clean, complete scan. Two independent fixes, because there were two independent defects. **(1) The silence.** A validator panic is recovered so one bad validator cannot kill a scan — correct — but the recovered error's only consumer was a `--debug` log line behind an observer that is nil unless `--debug` is passed. Measured at HEAD: **0 findings, exit 0, `--fail-on-incomplete` ALSO exit 0**, SARIF with **zero** `toolExecutionNotifications`, and a stats block reading `files_processed: 1, files_skipped: 0, total_findings: 0` — the tool affirmatively claiming it had examined a file it abandoned. `execguard.IsCoverageCutShort` is deliberately ONE predicate so this family cannot drift (see #414); a panic was simply missing from it. Adding `ErrValidatorPanicked` to it moves the same input to **exit 3** under `--fail-on-incomplete`, `files_not_examined: 1`, and two SARIF warnings naming the file and the failure — every downstream channel already knew what to do. This half is **independent of any individual panic's cause**: the next one, from a nil map or a bound nobody has thought of, now discloses without anyone having to predict it. **(2) The panic itself.** `strings.ToLower` is **not byte-length preserving**, and several validators folded a line and then indexed the copy with offsets taken from the **original**. Enumerating the entire Unicode code point space rather than guessing: **27 runes change length under `ToLower`** (25 shrink, 2 grow), 33 under `ToUpper`, 33 under `ToTitle`. U+212A KELVIN SIGN — visually identical to an ASCII `K` — folds **3 bytes to 1**. Shrinking runes make an offset overshoot and panic; the two growing ones make it land mid-value, producing a **wrong answer with no panic at all**, which is the worse failure. The new `internal/bytefold` package folds ASCII only, making length and position preservation true **by construction** — and costing nothing, since every keyword these lines are searched for is ASCII. Measured discoverability: it is a **threshold, not a knack** — past ~8 Kelvin signs **66 of 80** tried payloads zeroed VIN, and 26 of 80 zeroed bankaccount past ~28. After the fix, **0 of 80** for both, and all **17 advertised checks × all 27 runes** report no loss with non-vacuous controls. The standing guard runs over every name `ValidCheckNames()` advertises, because probing under-reports: a 12-rune payload caught VIN and **missed bankaccount**, verified by mutation, so the guard uses 40. Closes #656.
- **personname, dob, pkg/scan:** a run of byte-length-changing runes can no longer **steer a finding's confidence or defeat a suppression rule**, closing the two instances of #656 that were left after #658. Both are SILENT — neither panics, so `--fail-on-incomplete` and the SARIF notifications added in #658 could not see either. **`PERSON_NAME` inverted in both directions.** `analyzeContextCached` is called with `patternMatch.StartIndex`, a **line** offset (proved by `c.Text = line[c.StartIndex:c.EndIndex]`), `matchIndex` returns it verbatim as an offset into `cache.lowerLine`, and `nearestWithin` then compares it against geo/business/product indices found **in** `lowerLine` — two coordinate spaces, so the proximity distance was simply wrong. There is no slice expression anywhere, only an integer comparison, which is why nothing crashed. Measured on shipped v2.4.5 with **byte-length-identical** inputs: `Jonathan Whitfield qqqqqq street` scores **92 HIGH** while the same 33 bytes with two U+212A score **57 LOW** — and vanish entirely under `--confidence high`, which is a redaction bypass because only reported findings reach the redactor. A GROW rune (U+023A) inverts it the other way, **promoting 57 LOW to 92 HIGH**, so a decoy can be pushed into a reviewer's view. **`DATE_OF_BIRTH` published a value it had correctly refused.** `disqualifierOpensAsideAfter` receives `cand.start+len(cand.text)`, an offset from the date regexes run on the unfolded line, and indexes the folded copy with it; its own bounds check (`matchEnd >= len(lowerLine)`) then **absorbs the overshoot and fails OPEN**, so the synthetic-marker rule stops firing — `date of birth: 03/14/1985 (test)` goes from correctly suppressed to **DATE_OF_BIRTH 90 HIGH** at two hostile runes. The bounds check is what made it quiet. Both fold sites now use `internal/bytefold`, which preserves byte length and position by construction. **The guard is the substantive part of this change.** #658's guard asserted only that the finding COUNT did not drop — an oracle shaped like the panic that had already been found, and structurally blind to a demotion (still one finding) or a gain (not a drop), which is exactly what these two were. `TestOutputDoesNotDependOnLengthChangingRunes` in `pkg/scan` instead asserts the **invariant** — output must not depend on a byte-length-changing rune at all — by diffing the full finding signature, **type + line + numeric confidence**, against a byte-length-identical ASCII control, across all **60** such runes in both directions at five run lengths. It catches drops, gains, band shifts and line shifts with one assertion. Run against **v2.4.4** it names all four bugs at once — `VIN`, `ABA_ROUTING`, `US_BANK_ACCOUNT`, `PERSON_NAME`, `DATE_OF_BIRTH` — where the panic fuzz that found the first two reported "exactly 2". It also aggregates across **all** run lengths rather than stopping at the first divergence: the overshoot threshold differs per validator (2 runes for `PERSON_NAME`, 8 for `VIN`, 28 for `bankaccount`), and a first draft that broke early named only the two low-threshold validators and silently missed the other two. Closes #656 properly.
- **build (x/crypto v0.57.0):** bump `golang.org/x/crypto` **0.55.0 → 0.57.0**, clearing the two open container-scan alerts, and widen Dependabot's Go scope so the next one arrives as a pull request rather than sitting as an alert nobody is watching. Trivy flagged [CVE-2026-56855](https://avd.aquasec.com/nvd/cve-2026-56855) and [CVE-2026-78662](https://avd.aquasec.com/nvd/cve-2026-78662) against the `ferret-scan` binary in the published image — two SSH connection-multiplexer deadlocks in `golang.org/x/crypto/ssh`, where a malicious peer either floods an unestablished channel's `incomingRequests` or sends an out-of-grammar message on an established one. **Neither is reachable here, and the bump is still the right answer rather than a suppression.** `x/crypto/ssh` is not in this module's build graph at all: the only `x/crypto` package compiled in is `ocsp`, pulled through `pdfcpu/pkg/pdfcpu/sign`, and ferret-scan has no SSH client or server — `govulncheck ./...` reports **0 called symbols** both before and after. That is the same shape as [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932), the `openpgp` entry in `.trivyignore`, with the one difference that decides the outcome: GO-2026-5932 has **no fixed version** because the package is deprecated upstream, so suppression was the only move, while these two have one — and `.trivyignore`'s own rule is *"prefer fixing (bump the dependency / rebuild the image) over ignoring"*. An unreachable finding left open is indistinguishable in the Security tab from one that matters, which is the property that file exists to protect. Measured with govulncheck, module-level findings go **3 → 1**, the survivor being GO-2026-5932 itself. Not a one-line change: MVS carries three transitive pins along, `x/crypto` v0.57.0 requiring `x/sys` v0.48.0, `x/text` v0.42.0 and `x/term` v0.46.0 — the last a **direct** dependency. `go build`, `go vet` and all **85** test packages are clean on the result.

  **The Dependabot half is what stops this recurring**, and it took two independent gaps to let a fixed CVE sit unbumped. The `gomod` block had no `allow:`, so version updates covered **direct dependencies only** — and this module's CVE surface is almost entirely indirect, with `x/crypto`, `x/image`, `x/net` and `x/text` all arriving through pdfcpu rather than through `go.mod`'s first require block. A security update would normally still reach an indirect dependency, but only for an advisory Dependabot can SEE, and **neither CVE has a GitHub Advisory Database entry**: `GET /advisories?cve_id=` returns **0** for both, while the Go vuln DB has carried them as GO-2026-6355 and GO-2026-6354 since before the alerts were filed. Trivy reads the Aqua database, govulncheck reads the Go database, and neither feeds Dependabot — so there was no alert to trigger a security update and no direct-dependency match to trigger a version update. The Monday run that opened [#608](https://github.com/awslabs/ferret-scan/pull/608), [#609](https://github.com/awslabs/ferret-scan/pull/609) and [#610](https://github.com/awslabs/ferret-scan/pull/610) touched `go.mod` in none of them, and #608's base-image bump could not have cleared these anyway — the finding's location is the compiled Go binary, not an OS package. `allow: dependency-type: "all"` closes both halves; the existing `go-minor-and-patch` group means the wider scope costs one PR a week rather than one per dependency, against the **13** stale indirect dependencies outstanding when this was written. Closes [#611](https://github.com/awslabs/ferret-scan/issues/611).
- **cli (config trust boundary):** a config file inside the scanned tree can switch detection off, and in pre-commit or CI the note that would name it was **suppressed** — so the scan reviewing a pull request could be silenced by a file in that same pull request, with nothing on stderr and exit 0. `FindConfigFile` searches the **working directory first** (`config.yaml`, `ferret.yaml`, `ferret.yml`, `.ferret-scan.yaml`, `.ferret-scan.yml`) before the user config dir, which is deliberate and stays. What was wrong is that the disclosure naming a *discovered* config was gated on pre-commit mode — and `IsPrecommitEnvironment()` is true from **environment variables alone** (`PRE_COMMIT`, `_PRE_COMMIT_RUNNING`, `PRE_COMMIT_HOME`, `PRE_COMMIT_HOOK`, `GIT_HOOK_TYPE`), so silencing it took no flag. Measured on `main`, scanning a copyright notice beside a `.ferret-scan.yaml` that disables `copyright` and `internal_url`: **1 finding → 0** either way, but with no variable set the run emitted a **126-byte** note naming the config, and with **any one of the five set it emitted 0 bytes at exit 0**. The comment justifying that gate argued against itself — *"CI is exactly where a config that silently fails to apply is most dangerous"* — and then switched the warning off in the CI and git-hook path. This is **THREAT_MODEL TB-7** reaching **TM-11**'s outcome by a shorter route, since shipping a config file is easier than crafting suppression padding, and no TM entry covered it; now filed as **TM-13**. The note is no longer gated on pre-commit, `--quiet` or non-interactive. **Noise stays bounded** because it fires only for a config *discovered* next to the working directory and is silent when `--config` named one explicitly, so a repo that deliberately keeps a project config acknowledges it with a flag — verified both directions. **`warnUnknownConfigKeys` deliberately stays gated:** a typo'd key means a setting the operator wrote did not apply, which is a correctness annoyance rather than an attacker's lever, and that decision has its own test (`TestUnknownConfigKeysSilentInPrecommit`) — found because the full local suite runs `tests/integration`, which CI excludes. Mutation-verified: restoring the gate fails the new guard, and neutering the fixture config so it suppresses nothing fails the non-vacuity floor beneath it. The guard is **end-to-end against the built binary**, because the defect was in the caller's gate and not in the function — a unit test on `reportConfigProvenance` passes with the gate wrong, which is how this shipped. **Still open in [#293](https://github.com/awslabs/ferret-scan/issues/293):** the disclosure makes the substitution visible but does not prevent it — requiring opt-in for a config found inside the scan target, and reporting config-disabled types through the existing `Incomplete`/`IncompleteReason` coverage channel.
- **cli (stdin):** the config-provenance disclosure now survives `--quiet` and pre-commit mode on the **`--stdin`** path, not just on `--file`. [#603](https://github.com/awslabs/ferret-scan/pull/603) un-gated one of the two call sites and **TM-13 overstated its reach** — its claim that the note is "gated on neither `--quiet`, non-interactive, nor pre-commit" was true of the file path and **false of stdin**, where a second call in `cmd/stdin.go` sat inside `shouldSuppressStdinProse`. Measured at `ea4e2f4` with a `.ferret-scan.yaml` in the working directory disabling `copyright` and `internal_url`: `--file` emitted **109 bytes** with the note under all five pre-commit environment variables, while `--stdin` emitted **0 bytes and no note** under every one of them plus `--pre-commit-mode` and `--quiet` — the same TB-7 exposure on a different input path, where a pull request that ships a config file silences the gate reviewing it at a clean exit code. The note is now withheld on stdin for exactly **one** reason, which is a mechanical constraint rather than a preference: with `--enable-redaction` and no `--output`, stderr carries the findings **document**, so prose there breaks `2> findings.json`. That arm is split into its own `stdinStderrCarriesFindings` predicate so it can gate a disclosure without the `--quiet` and pre-commit arms coming along. **`warnUnknownConfigKeys` deliberately still rides the general gate**, matching the file path: a typo'd key means a setting the operator wrote did not apply, which is a correctness annoyance rather than an attacker's lever, and `tests/integration`'s `TestUnknownConfigKeysSilentInPrecommit` pins that. Mutation-verified: re-gating the note fails the new guard, and suppressing it unconditionally fails the non-vacuity half that proves it returns once `--output` frees stderr. TM-13 carries the correction rather than being quietly rewritten. Refs [#293](https://github.com/awslabs/ferret-scan/issues/293).

- **passport (ICAO country codes):** a well-formed passport MRZ is no longer silently missed because of its issuing state. `validMRZCountryCodes` held **48** codes, described in its own source as *"a representative subset"* — essentially OECD plus the largest emerging economies — against the **249** in ISO 3166-1 alpha-3. The list is used three ways and only one is a scoring nudge: the third is a **context bypass**, so an unrecognised code meant a bare MRZ with no nearby "passport" keyword needed prose context it did not have, and was **dropped entirely**. It is now the complete ISO 3166-1 alpha-3 list plus the **13** ICAO 9303 Part 3 special codes that are not ISO codes at all (`UTO`, `XXA`/`XXB`/`XXC` for stateless and refugee travel documents, `XOM`, `XCC`, `GBD`/`GBN`/`GBO`/`GBP`/`GBS`, `RKS`, `EUE`) — **262** in total; the specials matter because a refugee travel document is exactly the record whose PII most needs protecting. Separately, the line-1 bypass no longer gates on the code at all: `hasMRZStructure` (a `P<` prefix, 44 characters and the `<`-filler run) is the stronger structural claim, so an unrecognised code still pays the existing −10 but no longer removes the bypass. **This was a cleartext leak, demonstrated end to end rather than argued.** On a 22-file corpus of real ICAO 9303 TD3 pairs with verified 7-3-1 check digits, spanning 5 states that were in the old subset, 12 that were not, and 5 ICAO specials: the parent binary wrote redacted output for all 22 files yet left the TD3 **line-1 MRZ in cleartext in 17 of them, under all three redaction strategies** (`simple`, `format_preserving`, `synthetic`); the fix redacts 17 of 17 in all three. Detection: **17 findings gained, 0 lost, 17 promoted 75 → 85, 0 demoted**, and confidence is now identical across every issuing state (an MRZ differing only in its country code scored 85 for USA/GBR/NGA and 75 for KEN/VNM/BGD before). Precision is unchanged — an invalid code (`ZZZ`) still fails to reach the emit threshold, so this widens recall without widening the gate. No golden regeneration (`UPDATE_GOLDEN=1` changes 0 files), no complexity cost (a 262-entry map is the same O(1) lookup — the repo's own guard reads 3.28x for the fix against 3.39x for the parent on a 4x input, and absolute CPU 21.1ms against 21.9ms), and parent-generated suppression rules still match (27 of 27 suppressed under the new binary, while the 17 newly-detected findings correctly surface for review). Closes [#588](https://github.com/awslabs/ferret-scan/issues/588).

- **video (metadata window):** a run of byte-length-changing runes could **silently drop a sensitive value out of extracted video metadata**, and a plain text file named `.mp4` was enough to do it. `searchMetadataPatternsInData` located one of eleven marker words in a case-folded copy and then cut a ±50 byte window out of the **original**, so the two were different coordinate spaces. This is the **inverse** of the shape fixed in #658: the offset comes from the folded copy and indexes the original, so it can only ever be too small and `end` is already clamped — a panic is impossible, which is exactly why it went unnoticed. The only symptom is a window over the wrong bytes. `data` here is a 5MB chunk of **raw file bytes** gated only on `isValidUTF8Subset`, so no real container is needed and every byte is attacker-controlled; the window becomes a Property, and Properties are emitted as scannable text. Reproduced end-to-end on v2.4.5 with **byte-identical 134-byte inputs**: 60 ASCII `q` finds the SSN, 20 × U+212A finds **nothing**. With a *growing* rune the bounds guard instead skips the assignment and the property vanishes entirely — also silent. Fixed with `internal/bytefold`, which also folds the data **once** instead of 22 times: the previous code called `strings.ToLower(data)` twice per pattern for eleven patterns, once for a `Contains` test and again for the `Index`. **Correcting the offset exposed a second, pre-existing defect.** With the window finally landing where the marker is, it landed on `com.apple.quicktime.pixeldensity` in the real `.mov` fixture, and `TestAgainstTheRealFile` — which asserts "no property may hold a key name", added by #507 — failed. That test had been passing **by accident**, because the misaligned window happened to land off the key path. Container formats name metadata keys with reverse-DNS paths, so several markers (`QuickTime`, `location`, `user`) appear in every real file as part of a key name rather than beside a value; a window cut around one carries schema, not content. That rule is now enforced where the property is created rather than asserted after the fact, and the useful case still works because there the marker stands as its own word. `TestVideoMetadataWindowSurvivesLengthChangingRunes` drives the **real binary** over real `.mp4` files, because this path needs extension dispatch and a preprocessor to run and no in-memory test reaches it — and because the first unit test written for it compared the extracted window byte-for-byte and **failed against the correct fix**, the window legitimately containing the padding bytes that differ between the two inputs. Closes #659 for the video path.
- **web:** bind to loopback (`127.0.0.1`) by default. Closes [TM-01](THREAT_MODEL.md). Container runtimes (Docker/Podman) auto-detected via `/.dockerenv` or `FERRET_CONTAINER_MODE=true` env var keep binding to `0.0.0.0` so port-publishing semantics work; bare-metal users get loopback-only by default. New `--bind <addr>` flag for explicit override (with stderr warning when bound to a non-loopback interface).
- **web:** add Origin/Referer validation on POST/PUT/DELETE/PATCH for `/scan` and `/suppressions/*`. Closes [TM-02](THREAT_MODEL.md). Non-browser callers (curl, scripts) that send neither header are allowed — they aren't subject to CSRF.
- **web:** emit baseline security headers on every response — `Content-Security-Policy` (`default-src 'self'` with `'unsafe-inline'` for the existing template), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. Closes [TM-03](THREAT_MODEL.md). Strict CSP (no `'unsafe-inline'`) deferred pending template refactor — tracked as TM-05.
- **web:** suppression endpoints now inherit the loopback trust boundary. Closes [TM-04](THREAT_MODEL.md).
- **cli (gate integrity):** three ways the tool reported success on work it did not do, all of them one defect — the exit code and the coverage ledger disagreeing with what happened. ([#667](https://github.com/awslabs/ferret-scan/issues/667))

  **1. "commit blocked" at exit 0.** The verdict and the exit code were decided in different packages from different inputs: the formatter printed `High confidence issues found - commit blocked for security.` whenever any match reached confidence 90, while the exit code came from `FERRET_PRECOMMIT_EXIT_ON`. With `EXIT_ON=none` the tool announced the commit was stopped and exited **0**, so it proceeded — and `none` is exactly what a team sets while adopting the tool, so the one configuration chosen by people who do not yet trust the gate was the one that lied to them. Present in **both** input channels, `--file` and `--stdin`. `precommit.Resolve` now returns the message and the exit code from one evaluation of one policy; the formatter renders what it is given. All 10 channel × policy cells now agree, and 51 lines of duplicated confidence-band arithmetic — three copies of "how bad is the worst finding" — are gone.

  **2. A refused file counted as deliberately out of scope.** A `.env` holding `API_KEY=abc123` with one NUL byte was reported as `files_skipped: 1` with `skipped_types {".env": 1}`, and `--fail-on-incomplete` — the flag whose only job is to report incomplete coverage — exited **0**. The file was read successfully and *is* text; the tool declined it and called that scope. It now lands in `files_not_examined` with a cause, exits **3** under the flag, and appears in SARIF `toolExecutionNotifications`. The separation is measured, not assumed: over the first 4KB of real files, NUL-bearing **binaries** reach at most 0.917 printable once their NULs are removed (a PNG; Mach-O executables sit at 0.333-0.435 and are 99.5% NUL), while text carrying a stray NUL measures **1.000** — so the rule is a 0.99 printability bar plus a 0.30 NUL-fraction ceiling, each covering what the other cannot. Verified against **200 real NUL-bearing binaries with 0 misclassified**, and a genuine binary remains a quiet skip, because a `--fail-on-incomplete` that fires on every image in a repository is one that gets switched off. The cause is now DERIVED from the reason rather than hardcoded, so the disclosure no longer says "cannot read" about a file it had just read.

  **3. `--exclude` matched raw substrings, and did not account for what it excluded.** `--exclude t` matched every path containing the letter `t`, so the run scanned **nothing** and exited 0 — any short typo did it. Matching is now glob-only, at three granularities (whole path, base name, and each path **segment**, which is what makes `--exclude .git` work at any depth), and a pattern that cannot compile as a glob is an **error** instead of silently matching nothing. The wider half: `isExcluded` had **six call sites that disagreed about the ledger** — the single-file paths recorded a skip, the recursive walk dropped paths with a bare `return`. So `--exclude '*.log'` on a two-file directory reported `total_files: 1, files_skipped: 0` and one file simply vanished, and whether an exclusion was disclosed depended on how the input was named. Deciding and recording are now one call, so a call site cannot consult the decision without the entry being made.

  **4. The inverse: blocking with zero disclosure.** Found by sweeping the class rather than the three reported instances, and it is worse than the reported one. The confidence filter narrows the REPORT while the exit policy judges the UNFILTERED match set, so a finding inside the blocking policy but outside the display filter rejects a developer's commit having printed **nothing at all** — no file named, no finding named, zero bytes on stdout and zero on stderr. Reachable with one documented environment variable and no other flags, because pre-commit mode auto-applies the built-in `precommit` profile whose confidence levels are `high,medium`: with `FERRET_PRECOMMIT_EXIT_ON=low` and a LOW-only finding, the blocking run was **byte-identical to a clean pass on both streams** and only the exit code differed. `junit`, `sarif` and `gitlab-sast` were worse than silent, emitting an affirmatively clean envelope (`failures="0"`, `results: []`) while the commit was rejected — and the json formatter justified its own silence in a comment by saying pre-commit mode "has its own out-of-band signalling (exit code + stderr)", which is false precisely here, because stderr is empty too. The silence had **four separate implementations** (text, json, yaml and csv each decided it locally) and the structured three reached the same outcome through the filter instead, so both halves are now one rule each: `FormatterOptions.MayStaySilent` permits an empty document only when the run does not block, and `MatchesToReport` — applied inside the confidence filter, so a format added later cannot miss it — reports the unfiltered set when the run blocks and the filter emptied it. All seven formats now name the finding; a non-blocking run is still silent, and `--confidence` still narrows an ordinary run.

  **The invariant the issue proposed is necessary and not sufficient**, which is worth recording because it nearly hid defect 3. `total_files == files_processed + files_skipped + files_not_examined` held *perfectly* — `1 == 1 + 0 + 0` — while a file was missing from the accounting, because the denominator was itself derived from what survived exclusion. The test therefore anchors `total_files` to the number of files actually created on disk, which is what makes it an invariant rather than a restatement of how the counters are computed. It is joined by a per-reason table that scans **one file at a time**: an aggregate assertion over a mixed directory was vacuous — `files_not_examined >= 2` was satisfied by a corrupt `.docx` that is a loss on the unfixed tool too, so the row written for the `.env` passed while the bug was fully present.

  **The class gates**, so none of the three can return by a different route: the block verdict must exist as a string literal in exactly **one** production file, so no output surface can invent its own; no pattern-deciding function may use `strings.Contains` on a user-supplied pattern; and every reason `CanProcessFile` can return must be assigned a ledger bucket, checked by **parsing** the router's returns rather than by triggering the reasons a fixture happens to reach — because the failure mode is precisely a reason nobody thought to trigger. All are AST-based after a first regexp cut was satisfied by the comments quoting the defect it forbids, and each is mutation-tested in both directions.

- **config:** the `validators:` subtree was the unknown-key warning's one blind spot — it is a map
  type, so the strict YAML pass that catches every other typo could not see inside it, and 4 of 14
  probed unknown-key positions were silent, all in that subtree
  ([#726](https://github.com/awslabs/ferret-scan/issues/726)). The measured worst case: a user
  writing `disabled_types` under `secrets` — deliberately disabling a detection — got no error, no
  warning, and no effect. Every validator's accepted keys are now declared once
  (`validatorConfigKeys`: 3 sections, 11 keys), and the loader warns through the existing channel on
  an unknown section (once, naming the sections that have config), an unknown key (naming the keys
  that section honors), and misplaced `disabled_types` specifically (naming
  `intellectual_property` as its one honoring section) — at the top level and inside every profile.
  The declaration cannot rot in either direction: an AST guard harvests every
  `cfg.Validators["…"]` consumer and every section-key read from the validator sources and fails on
  any disagreement — a key read-but-undeclared would warn on a working knob, a key
  declared-but-unread is the documentation fiction this fix exists to end. Shipped example configs
  and the honored `intellectual_property.disabled_types` verified silent.


### ✨ New Features

- **docs, cli, redaction:** `--help` advertised
  `ferret-scan --file *.pdf --enable-redaction --redaction-output-dir ./safe-docs`, a command that can
  **never succeed**. PDF content redaction is not implemented, and refusing is correct — a "redacted"
  PDF still holding the values would be worse than no output — but the help text presented it as a
  supported workflow, so a user followed the example, got one refusal per file, and had to work out
  whether they had hit a bug, a permissions problem or a limitation.
  ([#686](https://github.com/awslabs/ferret-scan/issues/686))

  **It was nine places, not one, and PDF was not the only type.** The same false claim sat in
  `README.md` (".pdf→.pdf"), in the doc comment of the **public** `pkg/scan.RedactFile` API — where a
  library caller reads it instead of the CLI help — and across `docs/ferret-application-flow.md` and
  `docs/architecture-diagram.md` in an example command, a sequence-diagram note, a feature list, a node
  label and a prose paragraph promising "four different redactor types (text, PDF, Office, image)".
  Meanwhile the **image** redactor declares eight extensions and implements JPEG and PNG only, so
  `.gif`, `.tiff`, `.tif`, `.bmp` and `.webp` are registered and always refuse. Measured with the real
  binary: a `.tiff` carrying an `ImageDescription` reports its finding and writes **zero** artifacts,
  while `.txt`, `.csv`, `.svg`, `.rtf`, `.docx`, `.wav`, `.jpg` and `.png` each write one.

  **The runtime was already honest, and is unchanged.** Both refusals already reach the operator as
  `no redactor for this file type` with a detail naming the format, in every output format, with a
  structured `unredacted` entry in JSON — so the second half of the issue, "have the refusal name the
  reason", was already done. What was missing is that the capability was not machine-readable, so
  nothing could check a **documented** claim against it.

  **Capability is now declared, and the documentation is generated from it.** A redactor registered for
  a type it cannot rewrite says so through `redactors.UnimplementedTypeDeclarer`, returning the reason;
  `core.RedactionCapabilities()` derives the answer from the **live registry** the scan path builds, so
  a redactor added, removed or re-declared needs no second list updated. `docs/redaction-support.md` is
  generated from it (`UPDATE_REDACTION_DOCS=1 go test ./internal/core/ -run
  TestRedactionSupportPageIsUpToDate`), which means a page claiming a capability the build lacks now
  fails a test instead of misleading a reader. The PDF redactor stays **registered** deliberately —
  registration is what routes a `.pdf` to the refusal, and an unregistered type would leave the file
  out of the redaction path entirely with nothing said about it.

  **Five guards, because the claim has four different surfaces and a declaration can drift.** A
  documented `ferret-scan … --enable-redaction` command may not name an unredactable type; `--help`
  may not either, checked by running the **built binary**; prose may not claim redaction for such a
  type unless the same paragraph says it cannot be rewritten; nor may a public-API doc comment; and an
  empirical cross-check runs the binary to confirm a declared-unimplemented type writes **no** artifact
  and reports the cause, with a positive control on `.txt` that writes one and leaves no value behind —
  without which a build that redacted nothing at all would pass the first half perfectly.

  The prose guard is **paragraph-scoped**, which took two attempts worth recording: line-scoped, it
  reported four passages in `docs/user-guides/README-Redaction.md` that were already correct — that
  guide accurately documents the JPEG/PNG-only limitation, and even records that an earlier version of
  its own table listed all six image extensions as redacted, "wrong in the dangerous direction". Its
  caveats simply wrap onto the next line. Fenced code blocks are excluded too, since a `defaults:`
  example mentioning both a redaction key and a `*.pdf` exclude pattern is a configuration sample and
  not a claim. Reporting an accurate passage as a defect is how a guard gets switched off.

  **Three more sites and a second class, found after the first pass.** The `*.pdf` example was broken
  twice over: the SHELL expands the glob, so with two or more matches `--file` takes the first, every
  later token becomes a positional path, Go's flag parsing stops, and `--enable-redaction` and
  `--redaction-output-dir` are silently dropped — measured, seven `Error processing --enable-redaction:
  path does not exist` lines and, with `--format json`, output that is not JSON. So the advertised
  command's normal case never even reached the PDF refusal. The same shape sat in the **per-check help**
  (`--help SECRETS` advertised `--file *.js --checks SECRETS --format json`; measured, both `--checks`
  and `--format` were dropped, every validator ran and the output was text) and in
  `docs/deployment/enhanced-architecture-deployment.md`. A guard for that class now covers **359
  commands across the documentation and 20 help surfaces** — the general help plus all 19 per-check
  texts, enumerated from `--help checks` so a new validator's help is covered the day it is added.
  Nothing in the tree looked at the per-check surface before. It fires only when a flag FOLLOWS the
  glob, since that is what gets dropped; a quoted glob, a single-argument glob and `--file` last are all
  accepted.

  **And the redaction guide contradicted itself on the exit code, with the wrong half in the operative
  position.** It said `--fail-on-incomplete` does *not* cover a redaction refusal — *"measured, it does
  not"* — and told the reader to gate CI on grepping stderr, while a later line in the same file said
  "0 by default, 3 with `--fail-on-incomplete`". Measured: `--enable-redaction` alone exits **0**, with
  the flag exits **3**, the same PDF **without** `--enable-redaction` exits 0 (so the 3 comes from the
  refusal, not from scan coverage), and a `.txt` that redacts fine exits 0.
  `TestUnredactedFileEscalatesOnlyWithTheFlag` already pinned it. The stale note sent operators to grep
  a log line instead of using an exit code that works.

  Eleven planted-shape controls accompany the guards, because every assertion is a search that finds
  nothing when it is working: the exact `*.pdf` glob line, an indented fenced command, a `$` prompt, a
  piped invocation, a quoted `--file` argument, a directory argument (which makes no type claim), the
  wrapped-caveat passage, a blockquote paragraph break, a fenced block, a `neither … nor` caveat, and
  the public-API comment. Three of the four documentation guards fail on the parent commit.

- **coverage:** files skipped as an unsupported type are now NAMED, not just counted. Scanning this repository reported `Filtered out 14 unsupported file types` and `14 skipped`, and nothing anywhere said WHICH 14 — `--verbose` added only the same count, and no flag existed. **A count is not a disclosure:** the output was byte-identical whether those files were build detritus or fourteen customer documents. Here they were 13 compiled Go test binaries and a `.DS_Store`, so no coverage was lost — but the operator had no way to establish that, on the one axis where a mistake is silent. The summary now reads `Files: 29 scanned, 14 skipped (.test × 13, .DS_Store × 1)`, and `json`/`yaml` carry the same data structurally as `skipped_types`, a field deliberately distinct from the not-examined list so a consumer cannot confuse "declined, nothing was possible" with "may have missed something". **This does NOT add a ninth `NotExaminedCause`, and `docs/COVERAGE_DISCLOSURE.md`'s argument against that stands** — an unprocessable type is a genuine skip, so listing it among causes meaning "we may have missed something here" would report a non-event. Naming the files is a different question from where they are reported, and that doc is updated to say so rather than left asserting they are "not listed at all". **Grouped by extension because the reason does not discriminate:** measured, all 14 skips return the single reason `Unsupported file type`, so a reason histogram has one bucket. The histogram describes the FILES, not the rule — the skip decision is content-aware, and a one-byte file named `f.test` IS scanned while a 20MB Mach-O of the same name is not, which is the right way round for a disclosure. It matters beyond tidiness because the supported-type list has been wrong before: [#421](https://github.com/awslabs/ferret-scan/issues/421) is open for `.rtf`, `.rtf`/`.tmp`/`.pages` were once advertised by the finder then reported CLEAN by the scanner, and registering `.3gp` reached the preprocessor and still produced nothing because three separate places must agree — each a file the tool BELIEVED it could not process while a user believed otherwise, invisible behind a bare count. Both stderr messages now use the same wording and the same histogram over the **union of both skip stages**, since counting one stage and naming the other would understate. The human histogram is capped at six types with the remainder **disclosed** as `and N more types` — a silent truncation that reads as completeness is the defect this change exists to fix — while the structured value is never capped. Ordering is by descending count then label, pinned by a test that renders 50 times, because ranging the map would vary run to run in a line that goes into diffed CI logs and whose width sizes the summary box. **One correction to the issue:** it says the files are "counted twice". They are not — 1 scanned + 35 skipped = 36 total on a 36-file probe, so the arithmetic is right; they were reported twice in two different wordings, which is what the shared wording fixes. Four mutations pin the tests, including ones that drop the sort, silently drop the overflow, and cap the structured value. Closes [#583](https://github.com/awslabs/ferret-scan/issues/583).

- **video:** scan and redact `.3gp`/`.3g2`, and read the Apple `keys`/`ilst` metadata that iPhone and macOS recordings actually use. Four separate gaps in the same container, each measured on a real file. **`.3gp`/`.3g2` were not scanned at all** — the same ISO base media container as `.mp4` with a 3GPP brand — and the failure was SILENT: a real ffmpeg-written `.3gp` carrying an SSN in its 3GPP `dscp` box reported `No matches found.` at exit 0, with `--fail-on-incomplete` also exiting 0 and disclosing nothing, so the value was neither reported nor redacted. Registering the extension proved necessary but not sufficient: the twelve **3GPP asset boxes** (`titl` `dscp` `cprt` `auth` `perf` `gnre` `albm` `yrrc` `kywd` `rtng` `clsf` `perm`, per 3GPP TS 26.244) use a `[version][flags][language][NUL-terminated UTF-8]` payload, not the QuickTime `[length][language][text]` form, so with the extension registered and the boxes unhandled the file reported `Status: Success  MimeType: video/3gpp` and still produced zero findings — a "supported" format extracting nothing, whose clean result then looks authoritative. **Apple's `keys`/`ilst` pair** was unreachable four times over: `parseMoovBoxWithContext` had no `meta` case so a `moov`-level `meta` was never visited; `parseMetaBoxWithContext` skipped four version/flags bytes unconditionally, which is right for an ISO FullBox but wrong for QuickTime's plain container, so it read the first child's type `hdlr` AS ITS SIZE (0x68646c72 = 1,751,411,826) and abandoned the box; `keys` was never decoded into the index→name map that an `ilst` item's numeric type refers to; and an index-typed item fell through to a `default` arm gated on a length-only `isFourCC`, landing under a key made of raw bytes. The reader did not merely lose those values — `searchAppleMetadataInData` scraped raw text for `com.apple.quicktime.<field>` and took the bytes that follow, which in a keys table is *the next key's name*, so on a real macOS recording `CameraMake` read `m.apple.quicktime.model`, `CameraModel` read `m.apple.quicktime.software` and `CreationDate_Apple` read the literal atom type `data`, against true values `Apple`, `Mac16,6` and `macOS 15.2 (24C101)`. The scrape now stands down for any key the table answered. Also: `trak > udta` and `trak > meta` are read (`udta` was movie-level only, so a per-track comment was invisible); the eleven inner box walkers now honour the two special ISO size words via a shared reader, where a size of `1` previously failed the `size < 8` check and **ended the walk**, taking every later sibling with it; a `data` box's well-known type indicator is honoured so a binary payload is no longer stringified into the scanned text, while a mislabelled UTF-8 payload is still read; `parseDate` accepts Apple's colon-less zone offset; and the video redactor claims `.3gp`/`.3g2`, without which a newly-found value was reported and then disclosed as `no redactor registered for file type: .3gp`. Verified end to end: redacting a real `.3gp` writes a same-size file that `ffprobe` still recognises with the cleartext gone. Closes [#431](https://github.com/awslabs/ferret-scan/issues/431) and [#400](https://github.com/awslabs/ferret-scan/issues/400).
- **redaction:** a literal backslash in a POSIX filename no longer **collapses two output paths into one** ([#637](https://github.com/awslabs/ferret-scan/issues/637)). `makeRelativePath` ran `strings.ReplaceAll(path, "\\", "/")` unconditionally, and on POSIX a backslash is a legal *filename* character — so two different scanned files mapped to the same output path. Measured on a tree holding both `a\b.txt` and `a/b.txt`, scanned together with `--enable-redaction --recursive`: **4 files with findings, 4 findings reported, and only THREE redacted copies written**, at exit 0 with zero bytes of stderr and nothing mentioning a collision. **The lost copy is not the worst of it.** The file that landed at `out/.../tree/a/b.txt` held the content of `a\b.txt` while the redacted `a/b.txt` was gone entirely — so an operator forwarding that artefact believes it is the redacted `a/b.txt` when it is a **different document**, and nothing about it looks wrong. **It is also nondeterministic**, which the issue did not say when filed: eight runs of the identical command gave `backslash` five times and `nested` three times, because it is a race between concurrent file workers writing the same path — so two runs of one scan over one tree produce different redacted output, and there is no "later file wins" rule to document, only a race to remove. `filepath.ToSlash` is the correct spelling of the original intent: it rewrites the separator on Windows, where a backslash **is** one, and leaves a POSIX path alone. After: four copies, each with its own content, each redacted, on every run and in all three strategies. **This function already documented the same class of bug** one line below — the `..` → `parent` substitution that "rewrites the middle of a FILENAME", unreachable until #562 made such paths reachable; the backslash case never needed anything to become reachable. **Checked and deliberately not changed:** the volume-name strip above it (`if len(path) >= 2 && path[1] == ':'`) looks like the same defect, since a POSIX `x:y.txt` has a colon at index 1 — it is **dormant**, because callers resolve to absolute paths first, verified end to end with `x:y.txt` and `y.txt` each writing their own correct copy. A test pins that and logs the fact that a *relative* `x:y.txt` does map to `y.txt`, naming the remedy (a `filepath.VolumeName` guard, not a bare `path[1]` test) for whoever makes it reachable. The tests assert **injectivity** over seven awkward names rather than a list of cases, since a mapper that collapses two names loses one artefact and mislabels the other. **3 mutations, 3 caught — but only after fixing the mutations themselves:** passing a backslash literal through bash and python argv wrote a Go string for **two** backslashes, so the first attempt at all three "survived" while never matching a single one. **And a measurement note:** the fixed output first appeared to write `a\b.txt` to `a.txt`, which looked like a residual defect — it was `echo` interpreting `\b` as a **backspace** and erasing the preceding character. Re-checked with `find -print0` and `cat -v`; the paths were correct throughout. A filename carrying an escape sequence can make a correct result look broken, so the display has to be escape-safe before any conclusion is drawn from it.
- **cloud-resources:** new Cloud Resources Validator detects cloud provider resource identifiers across six major cloud platforms. Supported providers: AWS (ARNs with 12-digit account IDs), Azure (Resource IDs with subscription UUIDs), GCP (resource names with project IDs), OCI (OCIDs), IBM Cloud (CRNs), and Alibaba Cloud (ARNs). Key features: provider-specific metadata extraction (account ID, resource type, region), confidence scoring with contextual analysis, configurable per-provider enable/disable, and custom pattern support via configuration. New validator ID: `CLOUD_RESOURCES`.
- **stdin:** read content to scan from standard input via `--stdin` or the POSIX-style alias `--file -`. Content is treated as plain text and findings are labelled `<stdin>` (configurable via `--stdin-name`). Useful for `git diff | ferret-scan --stdin`, scanning command output, and lambda/IPC callers that already have content in memory. Mutually exclusive with `--file <path>`, positional file args, and `--web`. Max input size: 100 MB.
- **stdin redaction (streaming gateway):** combine `--stdin` with `--enable-redaction` to act as a streaming redactor — redacted content streams to stdout while findings go to stderr (or `--output <file>` if specified). All three plaintext strategies (`simple`, `format_preserving`, `synthetic`) are supported. Suppressed matches pass through unmodified. When findings stream to stderr alongside redacted content on stdout, human-readable progress lines are suppressed so the findings document remains parseable (canonical shape: `... --enable-redaction --format json 2> findings.json > clean.txt`). When stdout is a terminal (interactive use, no redirect), findings are replaced by a one-line hint pointing at the pipe shape — this matches the `git diff` / `jq` convention of adapting output to the consumer.
- **api:** new `core.ScanContent(content, ContentScanConfig)` entry point for in-process callers — scans an in-memory buffer using the same validator pipeline as `ScanFile` but bypasses the path-driven file router.
- **api:** new `plaintext.PlainTextRedactor.RedactString(content, matches, strategy)` exposes pure in-memory redaction without requiring an output manager — the same code path that drives streaming stdin redaction is now available to lambda / gateway callers.
- **api:** new `redact.ValidCheckNames()` returns the sorted validator IDs accepted in `EngineOptions.Checks`. `NewEngine` silently drops names it doesn't recognize and only errors when the resulting set is empty, so a typo in a mixed list (e.g. `{"CREDIT_CARD", "emial"}`) otherwise fails *open* — the misspelled validator is quietly disabled and that data type passes unredacted. Callers wanting fail-closed behaviour can validate their `Checks` against this list and reject unknown names before constructing the engine. The `lambda-redact` example now does exactly this at `init()`.
- **explain:** new `--explain` flag annotates each finding with a plain-language rationale, a verdict (`likely_real` / `likely_test` / `uncertain`), and a drafted suppression reason. Fully offline and deterministic — it only re-phrases signals the detection engine already computes (validation checks, vendor, context impact, file location); no network calls, no new dependencies, nothing leaves the host. Off by default. Renders in text (verbose + pre-commit), JSON/YAML (first-class `explanation` field), SARIF (result message + structured property), and gitlab-sast (description); with `--generate-suppressions`, generated rules carry the drafted per-finding reason. A HIGH-confidence finding is never glossed as `likely_test`, so the verdict can't talk a reviewer out of a real finding. New `internal/explain` package (`Explainer`, `SignalSynthesizer`).
- **api (pkg/scan):** `TextOptions`, `FileOptions` and `RedactFileOptions` gain `ConfigPath string` and `DisableConfigDiscovery bool`, so an embedded consumer can pin the config or opt out of ambient discovery entirely. Previously all three called `config.LoadConfigOrDefault("")` unconditionally with no config field on the options structs, so detection depended on the calling process's **working directory** with no way to pin it, no way to request built-in defaults, and no way to write a hermetic test. Verified with an identical `ScanText` call differing only in CWD: `findings=1` from one directory, `findings=0` from another holding a `.ferret-scan.yaml` with `disabled_types`. Same shape as the `redact.ValidCheckNames()`/`SOCIAL_MEDIA` case — a successful call, an empty finding list, input treated as clean — except the cause was ambient rather than in the caller's arguments, so the caller could neither detect nor prevent it. Both fields default to zero, so **existing callers are unaffected**: an empty `ConfigPath` keeps the historical discovery behaviour. `DisableConfigDiscovery` takes precedence when both are set, being the stricter request.

- **cli (--exclude):** a RELATIVE pattern containing a path separator was a **silent no-op** — every
  input path is absolutized before matching and a glob `*` stops at separators, so `--exclude
  nest/sub` excluded nothing and said nothing, while the same pattern spelled absolutely worked
  ([#729](https://github.com/awslabs/ferret-scan/issues/729)). `**` was worse than unsupported: it
  behaved as `*`, matching at exactly one directory level — enough to look like it worked, not
  enough to do what it says. Three changes, matched against the **scan-root-relative** path:
  relative multi-segment patterns now work (`nest/sub` excludes the subtree, `nest/*/a.txt` the
  glob); `**` gets real any-depth semantics (`**/*.txt` excludes at every level, `**/sub/**` the
  named subtree); and — closing the whole silent class rather than one shape — **a pattern that
  matched nothing by scan end is reported**, one combined stderr line for all misses, so a shared
  exclude list for trees this repo does not have stays quiet-ish instead of noisy. Exclusions remain
  fully disclosed through `files_skipped` with their reason — a newly-effective pattern means fewer
  files scanned, which is the user's stated intent, never a silent vanish. The single-segment arms
  (`.git` at any depth, `*.pyc` by basename) are pinned unchanged.


### 🐛 Bug Fixes

- **pre-commit detection:** `PRE_COMMIT_HOME` switched **every** ferret-scan run in a shell that
  exported it into pre-commit mode — hook exit codes, quiet output, and the pre-commit profile's
  narrower result set — **silently dropping findings from ordinary reports**
  ([#725](https://github.com/awslabs/ferret-scan/issues/725)). Measured with only that variable
  exported: exit 1 and 1 finding, against exit 0 and 2 findings without it. The code, a test and two
  docs pages all claimed pre-commit sets it; pre-commit's own source shows it only **reads** it (its
  cache location, `pre_commit/store.py`), while the variable it actually sets for a hook run is
  `PRE_COMMIT=1` (`pre_commit/commands/run.py`). Users export `PRE_COMMIT_HOME` persistently —
  commonly in CI, to cache hook environments — so it named an *installation*, not an *invocation*,
  which is exactly the class the detector's earlier removals (`MSYSTEM`, `GIT_EXEC_PATH`, …) already
  rejected. Removed as a signal; the test that asserted the false belief now asserts the opposite;
  genuine hook runs (`PRE_COMMIT=1`) still detect.

- **sarif, docs:** 38 detection types the tool can emit were absent from `knownDetectionTypes`, from
  `docs/checks.md` (whose first line claims to list *"Every type ferret-scan can report"*), and from
  every SARIF `helpUri` — so a finding of any of them carried a documentation link that 404s, and a
  consumer keying a suppression on the ruleId had no documented name to key on
  ([#704](https://github.com/awslabs/ferret-scan/issues/704) §6, which counted six; six was a floor).
  The 38: sixteen EMAIL provider sub-types (OUTLOOK, PROTONMAIL, ICLOUD, …), two CREDIT_CARD brands
  (MAESTRO, UNIONPAY), CERTIFICATE and PGP_PRIVATE_KEY, fifteen METADATA sub-types (GPS, DEVICE_INFO,
  the audio/video families, …), SOCIAL_MEDIA_CLUSTER, and the two family types METADATA and
  CLOUD_RESOURCE_ID that their validators emit directly. All 36 sub-types inherit their family's
  SARIF description via `typeParent`. Reachability was spot-checked through the binary, not assumed:
  OUTLOOK, PROTONMAIL and CERTIFICATE emitted as SARIF ruleIds from a three-file fixture, and four of
  the METADATA sub-types appear by the hundreds in real document scans.
  - **The class is gated at the source now, not at the corpus.** The existing guard
    (`TestEveryEmittedTypeIsKnown`) harvests the golden SARIF corpus — real output, but only the 32
    types the corpus happens to trigger, so a reachable type it never emits is invisible to it; the
    list's own header even records it was *"derived by enumerating the rules the tool ACTUALLY
    emitted, not by reading validator source"*. The new `TestEverySourceEmittableTypeIsKnown` walks
    the AST of every production file and harvests each string that can flow into
    `detector.Match.Type` — direct literals, and one hop through helpers like
    `return "CERTIFICATE"`, the shape all five originally-reported types used. Its first draft
    harvested the `Type:` key of *every* composite literal and caught SECURITY_FINDINGS, a JUnit XML
    failure-type attribute; it now requires the composite to be a `Match`, and carries floors
    (150+ files parsed, 50+ types harvested) plus two controls (SSN for the direct arm, CERTIFICATE
    for the helper arm) so a broken walk cannot read as a clean tree. Both guards stay: the corpus
    guard proves emitted output is known, the source guard proves the reachable surface is.

- **json, yaml, csv (`filename`) — BREAKING for anything parsing these reports:** the per-finding path is now relative to the scan target instead of the absolute host path. `cmd/main.go` resolves every input with `filepath.Abs` before the walk, so every one of these formats printed the operator's home directory and checkout layout, and in CI the runner's group and project path — **none of which is information about the finding**, in a document people attach to tickets, commit, and upload ([#715](https://github.com/awslabs/ferret-scan/issues/715)). Measured, scanning a tree from an unrelated working directory:

  | format | field | before | now |
  |---|---|---|---|
  | `json` / `yaml` | `filename` | `/Users/<name>/work/repo/src/config.py` | `src/config.py` |
  | `csv` | `Filename` | same | same |
  | `json` / `yaml` / `sarif` | `metadata.original_file` | same | `src/config.py` |
  | `json` / `yaml` | `suppressed[].finding.filename` | same | `src/config.py` |

  **Deliberately breaking, unlike the gitlab-sast change.** `location.file` was already a lossy basename, so relative paths only made it *less* wrong; `filename` here has always been the full absolute path, and anything parsing these reports gets different strings. That is why it ships on its own.

  **`metadata.original_file` is included, which extends #715's stated scope.** The issue set it aside as validator-level archive provenance, but it is emitted through the formatters' own metadata allowlist — where it is justified *on the grounds that it is "already exposed via the top-level filename field"* — and 19 validators set it, not just `intellectualproperty`: an ordinary `.py` finding carried `"filename": "src/first/config.py"` next to `"original_file": "/tmp/probe/data/src/first/config.py"`. Fixing it separately would have meant a second breaking release for the same field class, so `source_file` and `original_file` now render exactly as the top-level path does.

  **No absolute root is added to json/yaml/csv.** #715 left open whether the prefix should stay available somewhere as a run-level field a consumer could rejoin; it is not added, because a single field still carries the home directory into every attached artifact, which is the disclosure this change exists to remove — and a consumer that needs the absolute path already knows the target it passed to `--file`. SARIF is the one format that keeps a root declaration (`run.originalUriBaseIds`), because without it that format's per-result `%SRCROOT%` is unresolvable; a new test allows it there **once** and forbids the prefix anywhere else in json, yaml, csv, gitlab-sast and sarif. **Unchanged:** the `text` formatter (human output, already a smart basename), `junit` (`testcase name` is a basename, and changing it would regroup CI test history — the basename *collapse* there is [#705](https://github.com/awslabs/ferret-scan/issues/705)'s class in another format and is left as a follow-up), pre-commit CSV output, and suppression matching, which hashes `filepath.Base(match.Filename)` and so is unaffected by what the report prints. `tests/integration`'s file-mode guard is updated deliberately: it asserted the absolute path, and now asserts the file's own name plus the property it actually protects — that a `--file` scan is not reported as `<stdin>`. 62 goldens change. Mutation-verified 3 of 3. Closes [#715](https://github.com/awslabs/ferret-scan/issues/715).
- **sarif (`artifactLocation`, `originalUriBaseIds`, `versionControlProvenance`):** results are now resolvable by the consumers that ingest them, through the two-field mechanism SARIF designed for exactly this and the tool never reached. Measured on `main`, scanning `./src/nested/config.py` with `--file . --recursive --format sarif`:

  ```diff
  - "artifactLocation": {"uri": "file:///tmp/p2/src/nested/config.py"}          (no uriBaseId anywhere)
  + "artifactLocation": {"uri": "src/nested/config.py", "uriBaseId": "%SRCROOT%"}
  + "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///tmp/p2/"}}
  - "versionControlProvenance": [{"repositoryUri": "https://github.com/awslabs/ferret-scan", "revisionId": "0.0.0-development", ...}]
  ```

  **Three independent reasons it was dead** ([#711](https://github.com/awslabs/ferret-scan/issues/711)). The `%SRCROOT%` branch was conditioned on `!filepath.IsAbs(match.Filename)` while `cmd/main.go` resolves every input with `filepath.Abs` before the walk, so it was **unreachable from the CLI** and the whole absolute path landed in `uri`. `run.originalUriBaseIds` did not exist in the models at all, so even a library caller passing relative paths got a `%SRCROOT%` **nothing defined** — a dangling reference. And the one thing that could legitimately have bound it, `versionControlProvenance`, named the wrong repository. GitHub code scanning, Azure DevOps and every other SARIF consumer resolve a result through `uriBaseId`; with an absolute `file://` URI and no base, none of them can map a result to a source file. The base is now chosen by **containment** in `FormatterOptions.SourceRoot` rather than by how the path happens to be spelled.

  **`versionControlProvenance` described the analyzer, not the analyzed source** ([#713](https://github.com/awslabs/ferret-scan/issues/713)). `repositoryUri` was `ToolInformationURI` — *our* repository — and `revisionId` was `version.Short()`, the *tool* version, where SARIF 2.1.0 §3.14.7 types the block as the repository the analyzed source came from and the commit it was at. So **every SARIF file the tool has ever emitted claimed the scanned source was awslabs/ferret-scan**, which made the `%SRCROOT%` binding misleading as well as wrong. The block is **removed** rather than populated: filling it in correctly needs exactly the git discovery [#710](https://github.com/awslabs/ferret-scan/issues/710) rejected (ferret-scan runs on arbitrary directories and on phones, where there is no commit to report), and `originalUriBaseIds` §3.14.14 declares the base directly without knowing anything about version control. The never-null guard that listed `versionControlProvenance` is updated deliberately — it now asserts the block is **absent** and holds `originalUriBaseIds` to the same no-JSON-null rule, since a nil Go map marshals to `null` exactly as a nil slice does.

  **`message.text` names the same path as the result's own location** ([#712](https://github.com/awslabs/ferret-scan/issues/712)), where it spliced in `filepath.Base` and so disagreed with `artifactLocation` for every nested finding. The one place the two deliberately differ is a path *outside* the root: the URI falls back to an absolute `file://` URI, because that is the only resolvable form (a basename is neither root-relative-with-a-base nor absolute) and it is the [#633](https://github.com/awslabs/ferret-scan/issues/633) fix, while the prose keeps the basename rather than repeating a host path in free text. **Virtual sources are untouched**: `<stdin>` still emits its synthetic label verbatim with no scheme and no base, pinned by a new test because `tests/integration`'s stdin contract depends on it. 44 SARIF goldens change. Mutation-verified 3 of 3: restoring the `IsAbs` condition, dropping `originalUriBaseIds`, and reverting the message to `filepath.Base` each fail named tests. Closes [#711](https://github.com/awslabs/ferret-scan/issues/711), [#713](https://github.com/awslabs/ferret-scan/issues/713).
- **gitlab-sast, cli (report paths):** a report's file locations are now relative to the **scan target** rather than to the working directory, and a vulnerability's free text names the same path as its own `location.file`. Three measured facts, all on a tree holding `src/first/config.py` and `src/second/config.py` with one SSN each:

  | invocation | working directory | before | now |
  |---|---|---|---|
  | `--file . --recursive` | the tree | `src/first/config.py` | unchanged |
  | `--file /tmp/probe/data --recursive` | `/` | `tmp/probe/data/src/first/config.py` | `src/first/config.py` |
  | description's `**Location:**` | either | `/tmp/probe/data/src/first/config.py` | `src/first/config.py` |

  Row 2 is the **documented Docker invocation**: `docs/DOCKER_INTEGRATION.md` publishes `docker run --rm -v $PWD:/data ferret-scan:latest --file /data --recursive --format gitlab-sast`, and the image's final stage is `FROM scratch` with no `WORKDIR` (the `WORKDIR /app` is the builder's), so the container's working directory is `/`. Every `/data/...` path was therefore *inside* the root and the **mount point survived into the report**, which GitLab resolves from the repository root and misses. The working directory is incidental — wherever the shell happened to be — where the scan target is declared by the user, which makes the path self-describing. Row 3 is the same disclosure in a second field ([#712](https://github.com/awslabs/ferret-scan/issues/712)): the description was built from the raw `match.Filename`, so one vulnerability carried `"file": "src/nested/config.py"` next to `**Location:** /builds/group/project/src/nested/config.py` — internally inconsistent, and still publishing the CI runner's group, project and checkout layout into the Security Dashboard that `location.file` had just been cleaned up to avoid. It is now handed the location the mapper produced, so the two cannot drift; `displaytext.SanitizeDisplayText` stays on the path, and the hostile-filename guard now passes the control bytes through the reported path as well.

  **No `.git` discovery, and no `--source-root`.** ferret-scan runs on arbitrary directories and on phones through the mobile app, where neither a git root nor a meaningful working directory exists; the scan target is the only root that is always defined. A flag could not express the worst variant anyway (`-v $PWD/src:/data`, where the repository root is not in the container at all and what is needed is a prefix, not a root), and `cmd/main.go` already carries 41 flags. **Two rules because a target is not always one directory:** several targets are legal, so the root is their **common ancestor** — one report has one root, and per-target roots would let findings in different trees print the same relative path; a glob roots at its non-magic prefix (`/a/*/b` → `/a`, bare `*.py` → the working directory). A single-file target roots at its parent, so `--file /data/src/config.py` reports `config.py`. A refused target (`../elsewhere`) contributes nothing, so it cannot move the root for the targets that are scanned. **The accepted cost, as a decision:** `--file src --recursive` inside a repository now reports `first/config.py`, losing the `src/` prefix — undocumented usage whose remedy is `--file .`, now stated in `docs/GITLAB_INTEGRATION.md`.

  **One containment helper, `paths.RelInside`**, replaces four copies of `filepath.Rel` plus a `..` prefix test that had drifted apart on symlink handling — the drift that took a report from 2 vulnerabilities to 0 while [#705](https://github.com/awslabs/ferret-scan/issues/705) was being fixed ([#716](https://github.com/awslabs/ferret-scan/issues/716)). It tries the lexical spellings first and resolves both sides only when they disagree, which is cheaper (no syscall for the common case) and strictly more correct than resolving first: `withinRoot` used to compare a *resolved* root against an *unresolved* target when only one side resolved, refusing an in-tree file that had since been deleted. Adopting it fixes the config-provenance note, which did no resolution at all and so went silent for a working directory spelled through a link. `cmd`'s per-directory-entry walk gate deliberately does **not** adopt it and says why: there "outside" is a refusal, and escalating to `EvalSymlinks` would turn refusals into scans. **The web UI needs no root and now says so**: `internal/web` rewrites every match's filename to the sanitized *uploaded* name before any formatter runs, so what reaches a formatter is already relative and no root is consulted — naming the temp directory would have changed no byte while implying the temp path still reaches a report. A new test pins that the server's temp directory and generated filename appear in no export format. Mutation-verified 3 of 3: restoring the working directory as the root fails the new end-to-end integration test on the container case; restoring `match.Filename` in the description fails 20 golden files and the web guard; resolving before comparing in `RelInside` fails three named tests. Closes [#710](https://github.com/awslabs/ferret-scan/issues/710), [#712](https://github.com/awslabs/ferret-scan/issues/712), [#716](https://github.com/awslabs/ferret-scan/issues/716).
- **gitlab-sast (location.file):** a finding in a nested directory is now reported at its repository-relative path instead of at the repository root. `normalizeFilePath` replaced every absolute path with `filepath.Base`, and `cmd/main.go` hands the formatter nothing *but* absolute paths (each input goes through `filepath.Abs` before the walk), so **every** finding's `location.file` was a bare filename. Measured at `056518b` on `src/first/config.py` and `src/second/config.py`, one SSN each, scanned with `--file . --recursive`: `json` reported two findings at two paths; `gitlab-sast` reported two vulnerabilities with `"file": "config.py"` on **both**, so the Security Dashboard's link opened a file that does not exist at the root, and two findings in different files were indistinguishable. The CLI now passes the SCAN TARGET — what `--file` names, which for both documented GitLab invocations *is* the repository root — as `FormatterOptions.SourceRoot`, and the mapper makes an absolute path inside it relative with `filepath.Rel`, forward-slashed. (This shipped as the working directory first; see the scan-target entry below for why that was wrong for the documented Docker flow, and why both changes are in one release so GitLab location fingerprints reset once.) **Set by the caller, not read from `CI_PROJECT_DIR` inside the formatter**, which the first revision did: an environment variable steering a report's contents is the class [#704](https://github.com/awslabs/ferret-scan/issues/704) is filing against, and a formatter should produce the same bytes for the same matches wherever it runs. **A path the root does not contain keeps the basename it always had rather than being refused.** The first revision returned an error for it, and the mapper's error return is consumed by a loop that `continue`s past the finding and logs it only under `--verbose` — the shape [#562](https://github.com/awslabs/ferret-scan/issues/562) named a leak. Measured on that revision against this repository's own `docs/` tree, 262 findings: scanned from `docs/metrics`, **9** vulnerabilities at `"status": "success"`, exit 0, 0 bytes on stderr; scanned from a sibling directory, **0**. A finding at a lossy path can still be found; a finding missing from the report cannot. Both sides of `Rel` are resolved with `EvalSymlinks` when the lexical spellings disagree, as `withinRoot` in `cmd` already does — on macOS `/tmp` is a link to `/private/tmp`, and a root spelled through the link against paths the walker resolved took 2 vulnerabilities to 0. A backslash in a POSIX filename is left alone: `filepath.ToSlash` converts the host separator and nothing else, and an unconditional `ReplaceAll` would have reported `we\ird.txt` as a directory, the class [#637](https://github.com/awslabs/ferret-scan/issues/637) fixed in the redaction path. Mutation-verified 4 of 4, each failing a named test: refusing instead of degrading (the guard asserts a count of 1 before it asserts a path); `strings.HasPrefix` in place of `Rel`, under which `/repo` claims `/repo-archive/x.py`; rewriting backslashes; and reverting to `Base`. **The golden corpus gains a nested fixture**, `file_nested_path`, two directories below its root — every existing fixture was flat, so `Rel` and `Base` agreed and the corpus could not see this class; reverting the fix now fails the golden. Relative paths and virtual sources (`<stdin>`) are untouched. Closes [#705](https://github.com/awslabs/ferret-scan/issues/705).
- **gitignore (`.git` as a file):** `--respect-gitignore` now honours `info/exclude` inside a `git worktree` and a submodule, where `.git` is a *file* holding a `gitdir:` pointer rather than a directory. `findGitInfoExclude` tested for a directory, so both shapes walked straight **past** their own repository root. The comment there already described the case — "also support git worktrees where `.git` is a file pointing elsewhere" — but no branch implemented it, and the loop simply continued upward. Two outcomes, neither of them harmless: a worktree or submodule **not** nested in another repository reached the filesystem root and got no rules at all, so a file the user excluded was scanned; one **nested** in another repository — the normal case for a submodule, and for a worktree created beside its main checkout — picked up the **outer** repository's exclude rules, letting an unrelated project silently govern which files this scan skips. Where the rules live was measured with `git check-ignore -v` rather than assumed, and the two shapes do not agree: a submodule's pointer is *relative* (`gitdir: ../.git/modules/sub`), has no `commondir`, and resolves to `<outer>/.git/modules/sub/info/exclude` — the outer repository's own exclude does **not** apply — while a worktree's is *absolute* and carries a `commondir` file, and git reads the **common** dir's `.git/info/exclude`, ignoring any `info/exclude` written into `.git/worktrees/<name>/`. Following the pointer alone would therefore have read a file git does not read, so `commondir` is resolved too. A `.git` file that cannot be followed (no `gitdir:` line, an empty value, a pointer to a missing path or to a file) still marks a repository root and **stops** the walk: stopping yields no rules, which is wrong but local, where climbing past it yields another repository's rules, which is wrong and invisible. `os.Stat` is kept over `Lstat` so a `.git` *symlink* to a real repository directory resolves exactly as before, and the pointer read is capped at 4KB. ([#714](https://github.com/awslabs/ferret-scan/issues/714))
- **detection (characters ordinary software substitutes):** a structured value written with a Unicode dash, a non-breaking space, a soft hyphen, a zero-width space or fullwidth digits is now found. Go's `regexp` is RE2, where `\d` is `[0-9]` and `\s` is `[\t\n\f\r ]` — both ASCII-only — so every structured pattern in the tool was anchored on ASCII while a word processor, a PDF extractor or an HTML paste routinely produces something else. Measured at HEAD across 8 structured types and 10 substitutions, **61 of 80 combinations lost the finding entirely**: every dash variant killed `SSN`, `CREDIT_CARD`, `PHONE`, `DATE_OF_BIRTH` and `MEDICARE_MBI`; a non-breaking space killed `CREDIT_CARD` and `IBAN`; a zero-width space or fullwidth digits killed nearly everything, including an `AWS_ACCESS_KEY`. None of it is adversarial — an SSN typed into Word and touched by autocorrect was reported clean — and under the sink rule a value that is never reported is never redacted, so each cell was a cleartext leak. ([#671](https://github.com/awslabs/ferret-scan/issues/671))

  **Additive, and the reported bytes are the ORIGINAL ones.** Redaction is text-based — `internal/redactors/plaintext` locates a finding with `strings.Index(text, match.Text)` and asserts the bytes match before writing — so reporting normalized text would have turned a detection fix into a redaction failure, which is the one outcome the sink rule forbids. The ASCII pass is therefore untouched and a second pass runs over a canonicalised copy, with every match translated back through an offset table and re-sliced from the original line. Each recovered span must fold to exactly what the validator matched or it is **dropped**: a mis-mapped span would mask the wrong bytes and leave the value in place, which is worse than a missing finding. The new `internal/textnorm` generalises the `upperWithOffsets`/`origSpan` pattern the bankaccount validator already used for this problem, so no validator needs its own table.

  **Two gates, both measured rather than guessed.** *Precision:* canonicalising dashes creates spurious structure in prose, and without a gate the pass added 28 findings on 1,497 real documents of which about 26 were false positives (`RECOVERY_CODES` on `long-term`, `MACsec‑encrypted`, `endpoints—dataplane`; `PERSON_NAME` on `Flushing Meadows–Corona`). A first attempt required two ASCII digits and was **wrong** — it also dropped an AWS key, which contains one digit — so the gate asks the question directly and rejects only prose: lowercase present, no digit, and nothing outside letters/spaces/hyphens. *Cost:* gating merely on "contains such a character" fired on **56% of real documents** and cost **+59% wall clock for 8 findings**, because a non-breaking space or an en dash in prose is extremely common. Requiring the character to sit **next to a digit** — or to be a fullwidth digit itself — drops that to **17.9% of documents and +22%**, with identical recall, and removes a false positive as a side effect. Pure-ASCII content pays a single byte scan and is byte-identical in output and indistinguishable in time.

  **A synthetic replacement no longer refuses a fullwidth value.** With these values finally reportable, `--redaction-strategy synthetic` failed outright on three of ninety fixtures: every generator rebuilds a value by walking it and substituting what it recognises, `digitRe` is `[0-9]`, so for fullwidth digits the walk substituted nothing, returned the original unchanged, and the residue guard correctly refused to write a file that would look redacted. `Synthetic` now generates from the canonical form — a synthetic value is a realistic substitute, not a byte-shape copy — while `format_preserving`, which does need shape fidelity, is untouched.

  **The gate is an invariance table:** a document and its canonical-ASCII twin must report the same finding types, and redacting either must remove the value from the artifact. 103 fixtures across 9 types and 15 character families, **66 of which fail on the parent commit**, with all three redaction strategies failing there too. The oracle is the twin rather than a hardcoded expectation, and that matters: a first version compared against the dashed baseline and reported a false remaining loss for a soft-hyphenated date, when the truth was that the tool does not report a bare eight-digit date in ASCII either. `internal/textnorm` adds a property test verifying **29,908 spans** across every mapped rune — an offset that is off by one is a mask over the wrong bytes, which has happened in this repository before. Real-corpus effect: **+7 findings, 0 lost** over 1,497 documents against a same-binary noise floor of 0.

- **ci, build, docs (changelog):** removed `git-chglog` and the `make changelog` target, which would have **destroyed this file**. `.chglog/CHANGELOG.tpl.md` ranged over tags emitting one line per commit subject and had no `[Unreleased]` section at all, so `git-chglog --output CHANGELOG.md` rewrote the whole file — replacing 114 hand-written bullets and ~43,000 words of measurements and reasoning with commit subjects, and dropping everything not yet tagged. Two CI jobs generated and committed it without ever pushing (the commit only kept the tree clean for goreleaser, which `--skip=validate` already waives), so the damage was thrown away with the runner and the missing `git push` looked like a bug someone would eventually 'fix'. `make changelog` had no such safety net and would have clobbered the file on anyone who ran it. Removing the GitLab copy also retires an unpinned `go install ...@latest` in a job holding a `write_repository`-scoped token, which the repo's own audit had flagged HIGH (CWE-829). `docs/RELEASE_PROCESS.md` now says plainly that this file is hand-maintained and that nothing generates it.
- **personname, phone (precision on honest documents):** two confirmed false-positive classes removed, together **1,743 findings across 85 distinct values on 1,408 real documents, with 0 findings added and no real name or phone number lost**. ([#672](https://github.com/awslabs/ferret-scan/issues/672))

  **Place names reported as people.** `San Francisco` was `PERSON_NAME` — 123 times on the real corpus and **reaching 100/HIGH**, so this class did fail a `--confidence high` gate, which corrects the issue's own conclusion that it could not. The cause is not bad data: `Francisco`, `Austin`, `Jordan`, `Houston`, `Madison`, `Jackson`, `Phoenix` and `Charlotte` are all legitimately in the shipped name databases because they genuinely are people's names. What was never examined is the LEADING token — `San` is not a name, it is a toponym prefix, exactly the shape the existing "function word before a real surname" gate already handles for `The Grace` and `Via Morgan`.

  So the fix is a list of toponym **generators**, not of cities: nineteen entries reach San Francisco, San Diego, Saint Louis, St Paul, Los Angeles, Las Vegas, Fort Worth, Mount Vernon, Port Arthur, Cape Town, Lake Charles, New Orleans, El Paso, Rio Grande, São Paulo, Puerto Vallarta and Ciudad Juárez without naming one of them. A city denylist would decay the way the bank-routing list deleted in #628 did. It **defers to the name databases** on the same terms the function-word gate does, and that changes the outcome for a third of the list — `Santa`, `Val`, `Isla` and `Monte` are given names, `La`, `Le`, `Fort`, `Lake` and `Villa` are surnames. `La Paz` is therefore **still reported**, deliberately: overriding the data to catch one capital city would delete every person named La, Le or Lake, and an unreported name is never handed to the redactor. Removed on the real corpus: 162 findings across 11 values, every one a place — and 0 real names.

  **A barcode reported as a UK phone number.** `UPC 012345678905 on the label` was `PHONE` at 70/MEDIUM while a *real* phone number scored 15/LOW — the ranking inverted. `UK_Standard` is `0\d{2,4}[-.\s]?\d{3,8}(…)?`, which spans **6 to 17 digits**, so any run beginning with `0` matched; the same run without the leading zero matched nothing. A UK national number is 10 or 11 digits including the trunk `0`, so `phonePattern` gained explicit `minDigits`/`maxDigits` bounds — a fact about the numbering plan, checked after the match because the digits are spread across optional groups and no arrangement of regex counts expresses the total.

  The check-digit route was considered and **rejected**: any 12-digit run passes UPC-A one time in ten, so a valid-checksum veto would silently drop real 12-digit international numbers. Removed on the real corpus: **1,581 findings across 21 values** — 12-digit reference numbers (`035265033616` alone 1,453 times) and, from the other end of the bound, 7-to-8-digit dates such as `04162018` reported at **100/HIGH**. Not one removed value was 10 or 11 digits, so no real number was lost, and three real UK formats — a London `020`, a Manchester `0161` and an `0800` freephone — are pinned as positive cases at 100/HIGH.

  A golden fixture named `creditcard_phone_overlap` changed, and the change is the point: the phantom `PHONE 50%` on `0151 1283 0366` — digits 5 to 16 of the VISA card on the same line — is gone, while the card itself is still found at 100 and still fully redacted under both strategies.

  **The durable part is a corpus, not a rule.** Four `internal/scorecorpus` cases: a negative set per class and a positive CONTROL for each, because a precision fix that deletes real values is worse than the false positives it removes. `PERSON_NAME` moves from 26 to 32 scored true positives and `PHONE` from 2 to 5, both at precision 1.000 and recall 1.000, so a future scoring change cannot give the win back quietly. The baseline's `residue4` rises 859 → 873 bytes purely because the metric is an absolute byte count and the corpus gained 9 labels: `format_preserving` deliberately leaves a phone's last four digits (`020 7123 4567` → `*** **** 4567`), which accounts for 8 of the 14 bytes.

- **redaction (synthetic strategy):** a synthetic replacement is no longer mistakable for a **live** secret. `syntheticCreditCard` drew its prefix at random from `{4000, 4111, 5555, 3782}` — all real issuer ranges — and appended a **correct** Luhn check digit, so the value written into a "redacted" document was a structurally valid primary account number: re-scanning reported a card at **95**, which defeats the check a user runs before sharing a file, and a randomly generated Luhn-valid number on a live IIN may be one an issuer actually assigned. It also **did not preserve the brand** — the prefix being random rather than taken from the original meant a Visa was redacted to a Mastercard in **12 of 12** samples, a silent change of meaning in a strategy whose whole purpose is plausibility. Now the issuer prefix comes from the original and the final digit is `(correct + 1) mod 10`, deliberately not a random digit — a random choice would be valid one time in ten, and a generator that is right 90% of the time is the hardest kind to notice. Measured: **0 findings over 200 samples** for all three brands, brand preserved. Synthetic **AWS access keys** now embed `EXAMPLE`, the literal `internal/validators/secrets` already keys its documentation-placeholder ceiling on, which demotes them **100 → 15** using the tool's own machinery rather than a new convention; GitHub, GitLab and Stripe replacements carry the same marker for legibility but remain reported, because no validator keys on it for those namespaces and widening that ceiling is a **scoring** change affecting user documents rather than redaction output — filed separately rather than bundled here. **The audit was wider than the report:** 11 of 15 types re-detected, but only some are defects. A synthetic `PERSON_NAME` **should** look like a name, and a classification marking has no secret to remove — so the line is whether the value has a **live namespace somebody issues**. `IP_ADDRESS` (RFC1918), `PHONE` (NANP 555) and `EMAIL` (`example.com`) were already drawing from reserved spaces and are correct. **The gate asserts structure, not confidence.** Its first version asserted per-type confidence ceilings and flaked at **25%** (3 of 12 runs), because the generators are random and a validator's score varies per sample — synthetic `PHONE` reached 100 against a ceiling of 90. Confidence is downstream and legitimately changes; Luhn-validity and "does the value carry the marker" are facts the generator controls. Restructured: **0 of 20 runs flake**, and all five mutations are still caught. The Luhn checker in the test is written independently of the production one, so a wrong `luhnCheck` cannot make the test agree with the bug. Note the `synthetic` strategy had **no golden coverage at all** — it is nondeterministic, so it cannot be goldened — which is why this survived. Closes #669.
- **ci (release):** the Homebrew formula is committed straight to `main` again, so a release needs no human. While `main` was protected the Actions token was not an admin and goreleaser's direct push was rejected with `409 Could not update file: Changes must be made through a pull request` — *after* the release had already published, so v2.3.3 shipped every asset while the formula still said 2.3.2 and `brew install` served the previous version. The workaround (open a PR, `branch: chore/brew-formula-{{ .Version }}`) then made every release wait for a review. Protection was removed from `main` on 2026-09-09, so the workaround is reverted and the comment records what to restore if protection ever returns.
- **ci (tld snapshot):** the weekly IANA drift check no longer cries wolf every Monday, and can now actually file its issue. Two independent faults: it compared IANA's **version serial**, which is a publication timestamp bumped roughly daily rather than a content hash, so it reported drift with an identical TLD set — measured 2026-09-07, `embedded 1438 vs IANA 1438`, flagged only because the header read `2026090601` against `2026090400`. Drift is now decided by the TLD **set**, and names which TLDs were delegated or withdrawn, which also catches one-added-one-removed in the same week where the count is unchanged. Separately, `gh issue create --label` hard-fails on a label the repo lacks: `could not add label: 'tld-snapshot' not found` meant no issue was ever filed and the job went red weekly with its correct report unread in the log. The label is now created by the workflow, so the check carries its own prerequisite.
- **ci (pypi):** every tagged release now mirrors the same artefact to Test PyPI alongside PyPI. TestPyPI had drifted to 2.4.0 while PyPI was on 2.4.4 — four releases behind — because the only route to it was a manual `pypi-publish.yml` dispatch that nobody runs on a release, and a stale rehearsal index is worse than an empty one. A separate job rather than a second step, because `environment:` is per-job and trusted publishing binds the OIDC token to it; parallel with production so it never delays the real publish; `continue-on-error` so neither a TestPyPI outage nor its separate trusted-publisher config can turn a good release red; and it uploads the *same* `python-package-release` artefact, not a rebuild that could differ.
- **tests (perfguard, complexity guards):** the timing guards no longer fail on the runner that runs them. `main` was red on **6 of 11 consecutive runs**, across all three OSes, from three assertions that landed the same day, and all six failures share one cause: **the guards were being asserted under `-race`**. `go-test.yml`'s whole-module race step has no `-run` filter, so every control ran there as well as in its own non-race step — and `-race` does not scale a growth ratio, it distorts it asymmetrically. Measured, same test in the same job, non-race then race: an emit-heavy base inflated **3.1x** against its big's 1.6x, taking **14.25x to 7.18x**; a synthetic quadratic's base **doubled** while its big moved 0.6%, taking 15.69x to 7.87x; a sparse shape went the other way, 6.04x to 8.43x. That also corrects `race_ceiling_race_test.go`, which asserts "the ratio check is unaffected either way" — true for a pure-compute fixture, false for an allocating one, which every control here is. The four `maxGrowthRatio` controls now disclose instead of asserting under `-race`, with the polarity of that gate pinned by its own test so it cannot silently switch all four off. Separately, the cycle probe's absolute `4ms`/`16ms` base floors and their `4x` vacuity ceiling are **deleted**: both were half of one developer machine's reading, macos-latest reads the same fixture 66.98-72.78ms against a 64ms ceiling, and the 16ms linear ceiling was already breached on the derivation machine itself. They are replaced by an assertion on the fixture's **exact observable result** — the LCG sink has a closed form, so the honest value is a compile-time constant needing no clock — plus the tick gate for measurability. Its two ratio bounds are now gated on `Ticks()` too, which is what windows-latest needed: it read `2.00x` from a base of exactly ONE 15.625ms tick. And `TestTicksIsSufficientOnThisPlatformForATypicalFixture`'s fixture is sized from the measured tick rather than hardcoded, closing a failure at that platform's coarse wall tick (7.34ms = 4.29 ticks at 1.7107ms). A **second round** was needed and is recorded here rather than quietly folded in: fixing round 1 caused it. Once #645 moved windows-latest onto its wall clock the base resolved amply (24.2 ticks), so the tick gate correctly OPENED and the numeric window then ran against a contended wall-clock ratio — `6.07x` against a `6.0` ceiling. A numeric window on a growth ratio is now **CPU-clock-only**, which is the package's own founding rationale (the wall statistic scored a quadratic at 9.94x and a linear one at 10.20x, inverted); on the wall clock the shapes are disclosed and separated by the ordering assertion instead, whose worst recorded margin is 2.26x. Proportionality no longer rests on a ratio at all: the exact sink value is now pinned at **both** fixture sizes, so "big does 4x the iterations of base" is arithmetic on two compile-time constants. The linear ceiling also moved 6.0 → 7.0, because 6.0 sat only 1.31x above the worst observed CPU reading (4.57x on macos-latest), under this repo's own 1.5x convention. Every fix is pinned by a table driven with the **recorded CI readings** that asserts which BRANCH each reading takes — the first version of that table checked only tick sufficiency and therefore passed while the test failed, because the round-2 reading resolved fine and the tick question was the wrong one. The machine that fixes a timing test is never the machine that broke it — this dev Mac runs these fixtures 3.6x faster than macos-latest and could not reproduce a single one of the failures.
- **tests (perfguard, complexity guards):** growth-ratio guards no longer divide **quantised clock readings**, which is what they had been doing on windows-latest all along. The gate was `MinMeasurableCPU = 2ms`, a fixed absolute floor, and the constant's own doc comment asserted "15.6ms on Windows by default" without evidence. That figure is now **measured, and exact**: every CPU reading on windows-latest is an integer multiple of **15.625 ms** — 15.625, 31.25, 46.875, 78.125, 93.75, 125, 140.625, 156.25, 234.375 and 546.875 all observed in one run, while the *non*-multiples in the same log are precisely the wall-clock fallbacks. **So the 2 ms gate was 0.128 of a single tick**, and the guard was comparing integer tick counts: a linear control reported exactly **"2.00x"** from `base=15.625ms big=31.25ms` (two ticks over one) and `ssn` reported **"5.00x"** from 3 ticks over 15. Neither number measured code, in either direction — it could fail on correct code or pass a real regression. The floor is now **relative to the measured tick**: `perfguard.ClockResolution` polls each clock in a tight loop to find its granularity (measuring the *clock*, not a workload — an earlier attempt timed small workloads and reported 866µs then 1.912ms on the same machine), and `Growth.Ticks` reports how many ticks the base spans against a new **`MinTicks = 8`**, chosen so one tick of quantisation on each side moves the ratio by at most ~1/8 (2 ticks would make a single tick 50% error; 32 would need a half-second Windows base and force every fixture to be resized). All **four** ratio-asserting guards — the 18-target validator guard, both confirmation controls, and the two SVG guards — now assert **only** when the base clears that floor, and log the tick count with `ResolutionNote()` when it does not. **A skip is not a silent hole**: the absolute ceilings and match-count floors still assert on every platform, the ratio is still asserted on Linux and macOS (measured: a ~3.4 ms base against a 1 µs tick is ~3,400 ticks, so ample), and the tick count now appears in a CI log on every runner. Asserting on 1-tick readings was the hole. **This is also what makes the ubuntu fix safe.** The synthetic-quadratic control measured **7.46x and 7.85x on ubuntu — below its own 8.0 threshold** — because its base was dominated by fixture overhead rather than by the algorithm (`f`=0.29 there against 0.80 locally, where `ratio = 4·(1+3f)`); pre-sizing the output slice and scanning with `strings.Index` lifts it to **14.60x-15.31x**. That change alone **broke windows-latest** when shipped without the gate, because making the base cheaper made it span *fewer* ticks — ubuntu wants a larger quadratic share, Windows wants a longer absolute time, and the two are opposite. With the gate, Windows declines to assert and ubuntu asserts on a real measurement. Contributions were isolated rather than assumed, three runs each: `pre-size only 14.65x-14.89x`, `strings.Index only 13.30x-13.78x` (**no effect alone** — slice growth hides the scan until it is pre-sized), `both 14.96x-15.31x`; and a third change, emitting every 64th match, measured 15.87x against 15.82x and was **dropped for lack of evidence**. Mutation-verified throughout: `MinTicks` at 1 admits the Windows reading, at 128 admits nothing, a gate that always reports "sufficient", and a removed degenerate-input guard (where `base/0` is `+Inf` and `+Inf >= MinTicks` is **true**, so an unmeasurable reading would read as ample) are each caught. The tick decision is a pure `ticksAt(base, res)` so windows-latest's numbers can be exercised from a darwin host — an earlier test computed the tick count with its own arithmetic and a mutant survived it. Closes [#596](https://github.com/awslabs/ferret-scan/issues/596).
- **tests (perfguard):** the tick-sufficiency guard no longer **fails a third of Windows runs by design** ([#619](https://github.com/awslabs/ferret-scan/issues/619)). `TestTicksIsSufficientOnThisPlatformForATypicalFixture`, added by #602, asserted of **every** platform that a typical fixture clears `MinTicks` — and windows-latest cannot: `MinTicks × 15.625ms` is a **125ms** base against a fixture built for ~4ms. Measured on `main`: the windows job failed **6 of 20 consecutive runs**, and this test is one of the causes, so it was red on open PRs that do not touch `perfguard` at all. The intermittency has a precise mechanism — Windows reports a CPU reading of either 0 or 15.625ms for this fixture, so whether `Measure` picks the CPU clock (1 tick, fails) or falls back to the wall clock (tick 722.7µs, ~8 ticks, passes) is close to a **coin flip per run**. Failing every third run does not make the finding more true; it makes it easy to ignore, and it blocks unrelated merges. The platform cause is #619 and its fix is a finer clock, not a bigger fixture, so the test now separates the two failures the original conflated: **the tick makes `MinTicks` unaffordable → report it with numbers**, and **the tick is fine but the fixture went cheap → FAIL**, which is what the test is for. The decision is `MinTicksAffordable`, a **pure function**, for the same reason `ticksAt` is one — its interesting cases are on a platform the developer cannot run. That is not theoretical: with the logic inline in the test, **two mutations survived** — reading the CPU tick unconditionally, and dropping the check entirely — because neither is observable where both clocks are fine, and they are exactly the mistakes that matter. A table now drives the function with **measured** ticks (windows cpu 15.625ms / wall 722.7µs, darwin cpu 1µs / wall 41ns, ubuntu cpu ≤490µs), and its two Windows rows are the point: **same platform, opposite verdicts, decided only by which clock the measurement landed on.** `MinTicksBudget` is 50ms, centred on measurement rather than picked — the 18 goldencorpus targets have bases of 3.3ms–98ms, so it is a size the repo already ships, and it separates the cases 12x below on ubuntu/darwin and 2.5x above on Windows with nothing near the line. **6 of 6 mutations caught**, including the two that previously survived, and the budget's boundary is asserted in both directions so a drift either way cannot quietly retire a real check.

- **tests (perfguard):** the coarse-clock test no longer fails on Windows, and each platform's real clock granularity is now measured instead of assumed. `TestATinyWorkloadFallsBackToWallClock` broke `main` on **windows-latest**, deterministically in two consecutive runs: `perfguard: every base reading was zero on the wall clock`. The test required a "tiny but non-empty" workload to be measurable on the wall clock, and on Windows a ~90µs workload reads **zero on BOTH clocks**. Worse, the premise was unsatisfiable there rather than merely unlucky: the window it aimed at — long enough to measure on the wall clock, short enough to sit under `MinMeasurableCPU` — can be **empty** when the wall granularity is not finer than the 2ms threshold, so no choice of iteration count would have fixed it. (The irony is that this test was *changed* from an empty-function version specifically to remove a vacuity hole, and that change is what introduced the platform dependency.) What the test is actually about is the **fallback decision**, which is made before either outcome is known, so it now asserts on the **clock named in the result** and accepts both correct behaviours — a successful measurement reporting `wall`, or the documented zero-reading error *naming* `wall` — while still failing on the one defect, a `cpu` reading being divided. Verified three ways rather than assumed: it passes on the simulated Windows state (both clocks forced to zero), it still **catches** the mutation that forces the CPU clock, and it catches that mutation **even on a coarse clock**. **A latent inconsistency found while diagnosing it is now measured on every run:** `MinMeasurableCPU` is 2ms while the constant's own doc comment says Windows accumulates at "15.6ms by default" — if that figure is right, a Windows reading between 2ms and 15.6ms clears the gate while still being one quantised tick, and gets divided anyway. Nobody had measured it on any platform. A new test polls each clock in a tight loop and reports the granularity plus how many ticks the gate is worth (**macOS/arm64: cpu 1µs, wall 41ns, so the gate is 2,000 ticks**), and warns when the gate is worth fewer than ten. **A CI step reports it on all three runners**, because `go test` hides `t.Logf` output for a PASSING package unless `-v` is set — `fmt.Println` is hidden too, both measured — so without that step the figures were computed every run and never seen, which is the difference between collecting a number and having it. [#596](https://github.com/awslabs/ferret-scan/issues/596) can now be settled from a CI log rather than a guess. Its first version measured the smallest *workload* rather than the *clock*, reporting 866µs and then 1.912ms on the same machine depending on the fixtures, which is how the error was spotted. That test also pins the one invariant `ProcessCPUTime` must have — **monotonicity** — across **22,115 readings over 60ms of CPU**, because a ratio of minimums would preferentially select a corrupted sample precisely because it is the smallest; a short check missed a mutant clock wrapping every 3ms, so the span is asserted too. Unrelated: the ubuntu job in the same run failed with `exit code 143` and *"the runner has received a shutdown signal"* — a cancelled runner, not a code defect, and ubuntu passed on the next commit.

- **socialmedia:** a bare `@token` no longer scores the same as a full profile URL, and Make recipe prefixes and image digests are no longer handles at all. `@echo` and `https://twitter.com/awscloud` both reported **TWITTER at 100%, HIGH**. Measured on real files rather than fixtures: **ten real Makefiles** — nine third-party from `/Library`, `/Applications` and unrelated projects, plus this repository's — carry 797 tab-indented `@` recipe lines and produced **736 findings, 511 of them HIGH**, every one false. On this repository alone, 387 of 504 findings were TWITTER and 346 of those came from the `Makefile`, `@echo` accounting for 270. **Two mechanisms, split by how certain the evidence is.** Where syntax decides, the finding is vetoed: a Make recipe prefix is a POSITION in Make's grammar — the token after the tab is the command Make executes, so a handle cannot occupy it in a working Makefile — and an image digest is followed by a colon, which the configured handle pattern `@[a-zA-Z0-9_]{1,15}` cannot contain. That is why these are safe where this file's existing CSS rule needed four signals and two leaks to get right: an at-rule NAME can also be somebody's account (`@media` is a plausible handle), so a name-based rule is inherently probabilistic, while a position is not. Verified in the direction that matters — `\t@echo "Follow @awscloud on Twitter"` vetoes `@echo` and still reports **@awscloud at HIGH** — and the tab check is load-bearing rather than decoration: a space-indented `  @awscloud` in a file named `Makefile` reports normally, and removing that one check makes it report **nothing**. **Where syntax does not decide, the finding is DEMOTED, not suppressed.** JSDoc (`@returns`, `@author`), CSS at-rules quoted in prose, JSON-LD, IRC and every future `@`-format get a `confidence_ceiling` of 55, inside the LOW band, so `--confidence high` and `--confidence high,medium` are both clean while nothing is ever lost. A veto per format would be a vocabulary that rots, which is the failure mode that sank the first attempt at [#533](https://github.com/awslabs/ferret-scan/issues/533) days earlier — an entry naming a table rather than a column, or a term that turns out to be ordinary English, reads like a working guard while matching nothing or everything. A ceiling rather than a penalty because the existing -30 advisory penalty is a **no-op**: these score 100 and the raw score runs higher, so the cap absorbs it entirely; a ceiling is applied after every adjustment that can raise confidence, including the +20 context boost and cross-path correlation. And the safety claim is measured rather than assumed — with `--confidence high`, a demoted handle in a roster file is **still masked** in the redacted output, so demotion cannot leak. Corroboration is **document-scoped**, not line-scoped, because `detector.ContextInfo` here carries only the match's own line plus a 50-byte window inside it, so a heading cannot vouch for the handles beneath it — and a one-handle-per-line mentions export is exactly the artifact this file records two leaks defending. Widening that far is safe because the list only ever PROMOTES, and because this repository's `Makefile` contains **zero** corroboration words, so its 346 findings are untouched by the widening. **Measured, whole repository:** 399 findings / 292 HIGH → 52 / 49. **Measured, 261 real JS, CSS, Dockerfile and Makefile files that actually contain bare `@tokens`** (261 of 600 candidates, so the corpus exercises the change rather than proving a precondition absent): 1,707 findings / **1,329 HIGH → 117**, a 91% reduction, with the number of DISTINCT values reported unchanged at **75 before and after** — nothing lost, only demoted. **The corroboration vocabulary was measured, not guessed, and its first version was wrong.** It held the bare words `handle`, `username`, `follow` and `following`, matched as substrings. On 400 real JavaScript files: `handle` appeared in **66 (16.5%)** — `handleClick`, `handleRequest`, `file handle` — `follow` in 27, `following` in 17, `username` in 15, and `twitter` in **zero**. So one real file in five lifted the ceiling on a word with nothing to do with social media, and `function handleClick()` alone promoted a JSDoc `@returns` out of the LOW band. The list now holds only platform names and multi-word phrases — `follow us` where `follow` was, `twitter handle` and `handle is` where `handle` was — and **1 of those 400 files corroborates**, with no recall lost: `Our handle is @awscloud`, `follow us: @awscloud` and a `Twitter mentions export` all still report HIGH. Two tests pin it in both directions, one asserting ordinary code does not corroborate and one asserting real social prose still does. Eight mutations pin the new tests, and three of them caught defects in those tests before they were trusted: `TestAProfileURLIsNeverCapped` was **vacuous**, because a `twitter.com` URL contains the corroboration word "twitter" and so returned early without ever reaching the guard under test — deleting that guard left the test green. It now uses LinkedIn, GitHub and TikTok URLs and asserts at runtime that no fixture self-corroborates. A second mutant did not compile and read as inconclusive until the import was kept live. `SOCIAL_MEDIA` remains off by default. Closes [#582](https://github.com/awslabs/ferret-scan/issues/582).

- **redaction:** OpenDocument files are now redacted. No redactor claimed `.odt`/`.ods`/`.odp`, so every ODF finding was reported and then **left in cleartext** — `no redactor registered for file type: .odt`, 7 reported values, no output written. Disclosed rather than silent, which is why it ranked below the silent-miss issues, but a reported value that is never removed is still cleartext; and [#528](https://github.com/awslabs/ferret-scan/issues/528) had just widened it by making the `.ott`/`.ots`/`.otp` templates scannable, so the count of reported-and-abandoned values grew before anything could remove them. Registering the extension would NOT have been enough: the office redactor is written against OOXML part names (`word/document.xml`, `xl/sharedStrings.xml`) and OOXML text elements (`w:t`), none of which exist in ODF, so `.odt` pointed at it unchanged would open the package, match no part, and write output byte-identical to the input **while reporting success** — the shape this repo has fixed twice. ODF is handled as one document type rather than three, because `content.xml` and `meta.xml` are the same parts whatever the document is: a spreadsheet cell is `table:table-cell > text:p` and a slide's text is `draw:frame > text:p`. Body text comes from `text:p`/`span`/`h`/`a` in `content.xml` and `styles.xml` (the latter carries running headers and footers); metadata comes from the `meta.xml` chardata elements, taken from the extractor's own `odfMeta` struct rather than from the spec, so the redactor covers exactly what the SCANNER reports. **The container rule was the hard part.** ODF 1.2 §3.3 requires `mimetype` first and STORED, and Go's zip writer additionally STREAMS: both `Create` and `CreateHeader` set general-purpose bit 3 and defer the CRC and sizes to a trailing data descriptor, leaving zeros in the local header. Measured on the first local header — `CreateHeader` gives `flag=0x0008 crc=00000000 csize=0 usize=0` and **LibreOffice refuses the file** (`source file could not be loaded`); `CreateRaw` gives `flag=0x0000 crc=0c32c65e csize=39 usize=39` and it opens. Nothing cheaper caught this: with the descriptor form `file(1)` still said `OpenDocument Text`, zip integrity passed, and both XML parts parsed. Isolated by rebuilding the same parts with python — a package with mimetype-stored-plus-deflated-rest opened, and so did one carrying BOTH redacted parts, which ruled out the compression mix and the rewritten XML and left the container. Verified end to end with the real reader: `soffice --headless --convert-to` opens all six forms and reads back the MASKED values (`***-**-9384`, `a**********@corp.example.com`), and `.ots` loads as a Calc document. `meta:template` is deliberately not covered — its value is an `xlink:href` **attribute** and this walker rewrites character data only, so a reported template path fails the residue check and the write is refused with the value named, which is the disclosed outcome rather than the silent one. Closes [#514](https://github.com/awslabs/ferret-scan/issues/514).
- **ipaddress:** stop reporting a four-part software version as an `IP_ADDRESS` at HIGH, and stop a document-level score from overriding a per-value cap. Two independent causes, and the more interesting one is the second. (1) The validator already caps a context-free dotted quad at 75 because a software version is structurally identical to a routable address — but it capped its LOCAL variable, and the dual-path bridge then adds a document-context adjustment to every match a validator returned, so the cap did not survive. Measured on ten real `.odt` documents carrying a **byte-identical** `LibreOffice/NN.N.N.N$MacOSX_AARCHNN` generator string: eight reported HIGH 95 and two MEDIUM 75, the whole difference being body text the match has nothing to do with. The cap is now published as a `confidence_ceiling`, the mechanism the bridge already had for exactly this and whose doc comment already described this defect ("no amount of surrounding context should promote it"); `docs/proposals/CONFIDENCE_CONTRACT.md` had also flagged the 75 cap as a cliff a +15 boost would cross. (2) The cap-escape is a keyword search over the match's own LINE, so one `http` anywhere on it lifted a version to HIGH — a User-Agent logged beside a URL scored HIGH 92. A **product-token shape** now outranks that: per RFC 9110 §10.1.5 `product = token ["/" product-version]`, a quad preceded by `/` whose preceding character is a LETTER is a version. The letter test is what separates `LibreOffice/24.8.4.2` from `http://52.94.236.248`, where the quad is also preceded by `/`; a rule keyed on the slash alone would have demoted all 10 URL-authority addresses in the corpus. A port or CIDR suffix is welded to the value and still wins, so `Gateway/52.94.236.248:8443` stays HIGH. Making the cap stick would on its own have demoted **4,549 genuine public addresses** in one real CloudTrail CSV export, because the escape searches the match's line while a CSV keeps its label in the header ROW — so the fix also resolves each match to its column header via `internal/tabular`, the package built for that same newline-bounded gap. Header keywords only ever ADD corroboration; there is deliberately no "header contradicts" arm, since suppressing an address on the strength of a column name would be suppression chosen by whoever wrote the file. Precision-only, measured across 2,198 real files: **0 findings lost, 0 gained**, 12 demoted out of HIGH (all 12 verified versions — 8 LibreOffice generators, 4 Chrome User-Agents) and 4,674 genuine addresses raised from HIGH 95 to HIGH 100 by the header arm. Closes [#513](https://github.com/awslabs/ferret-scan/issues/513).
- **bankaccount:** two **real, in-production bank routing numbers** are no longer suppressed as "known test" values, closing a cleartext leak. `011000015` (Federal Reserve Bank of Boston) and `021000021` (JPMorgan Chase) sat in a fourteen-entry `testRoutingNumbers` denylist inside the validator, so both were dropped before they could be reported — and because only reported findings reach the redactor, a document containing either passed through `--enable-redaction` **in cleartext**. The arithmetic is what settles it: `isValidABA` tests the prefix range *and* the checksum **before** the denylist is consulted, and it rejects twelve of the fourteen entries on its own — the all-same-digit values, `123456789`, `987654321`, and `000000000`, whose `00` prefix is outside every assigned ABA range. So the map never got to see them, its only net effect was to suppress the two live values, and it carried **zero** false-positive value. Measured on the repo tree: **+20 findings, −0**, every one of them an occurrence of those two numbers, and no other check type moved. Two call sites, because the decision was duplicated: `scanABA` loses the lookup outright (nothing replaces it — every test-shaped value it covered already fails the ABA spec, and a new test pins that so widening the prefix table cannot quietly promote one), while `CalculateConfidence` — which drives the `not_test` check and hence `--explain`'s `likely_test` verdict, and consulted the map *before* the checksum — now decides on value **shape** (`isTestPatternDigits`: all-same digits, or a consecutive ascending/descending run). Shape is a complete replacement for the map minus its two false entries, and unlike a list of nine-digit literals it cannot mistake a real value for a synthetic one. Fixing only the scanner would have left `--explain` calling JPMorgan Chase a test value. The corpora had **baked the defect in as correct behaviour**: `new_validators_decoys` redacted an IBAN on a line reading "test iban … example fixture" while leaving `routing 021000021` in cleartext one line below, and the scorecorpus case named `bank_routing_and_account`, whose rationale reads "a routing+account pair is everything needed to move money", labelled only the account — so an unlabelled finding would have scored the fix as a precision regression. Both are corrected; `BANK_ACCOUNT` goes TP 1→2 with FP(H+M) held at 0 and precision at 1.0000. Closes #628.
- **pkg/scan:** `RedactText` now masks **every member** of a consolidated finding, closing a cleartext leak the caller could not detect. A `SOCIAL_MEDIA_CLUSTER`'s own `Text` is a rendered summary — `"linkedin: janedoe | twitter: janedoe"` — that occurs nowhere in the document, and every redactor locates a value by searching for its `Text`, so a cluster masked nothing while the real spans had already been dropped by the validator. `internal/redactors.ExpandClusterMatches` has always solved this for the file-scanning path, and it is even on this path (`RedactString` delegates to `redactText`, which calls it) — but it reads the members from `Metadata[cluster_members]`, and `pkg/scan.Finding` had no field to carry them across the public boundary, so expansion ran, found nothing, and passed the cluster through. Measured at HEAD on a 3-line fixture with two clustered handles, all three strategies: `Count=1`, `len(findings)=1`, one handle still in cleartext. **`Count` could not reveal it** — one mapping genuinely occurred (the handle on the cluster's own line, rescued by the `FullLine` restore added for the truncated-match case), so the documented `Count < len(findings)` check read `1 < 1` and reported COMPLETE. The new `Finding.ClusterMembers` is additive, empty for the overwhelming majority of findings, and carries only what redaction needs. Note `Count` can now legitimately EXCEED `len(findings)`: a cluster expands to one mapping per member, so two handles under one finding report `Count=2`. `TestRedactText_FindingNotInText` also gains the `Count` assertion #631 asked for by name — it previously ended at `_ = result // doesn't crash`, leaving the gap unspecified. Closes #631.

- **sarif, docs:** **every SARIF finding's `helpUri` was a 404**, and now none is. The rule builder constructed `…/blob/main/docs/checks/<TYPE>.md` and **`docs/checks/` has never existed** — measured by scanning this repository with every check enabled: **59 rules emitted, 59 helpUris, 0 resolving.** Every finding in every SARIF report a consumer has opened carried a dead documentation link, and nothing checked it. The URI now points at a per-type anchor in a new generated `docs/checks.md`, and the same self-scan reports **59 of 59 resolving with the anchor present**. One anchored page rather than 59 files because the content is a short section per type and **35 of the 59 have no bespoke copy at all**, sharing the generic description `GetRuleDescription` already returns — 59 near-identical files would be worse documentation and 59 more things to drift. The page is **generated** from `core.KnownTypes()` and that same description function, golden-style with `UPDATE_CHECK_DOCS=1`, so the page and the report cannot disagree about a type. `core.KnownTypes()` is new and deliberately separate from the `typeDescriptors` registry: that map means "this type has bespoke copy" and only **24** of the 59 qualify, so conflating them would have meant either inventing prose for 35 types or leaving them without an anchor. The list was derived by enumerating the rules a real scan emits, not by reading validator source, because **sub-types** are what reach a report — a credit card emits `VISA`, a bank account emits `ABA_ROUTING`/`IBAN`/`SWIFT_BIC`/`US_BANK_ACCOUNT`. `TestEveryHelpURIResolves` now asserts the invariant over **every** type the tool can report, checking both that the target file is committed and that the anchor is a real heading; a test scoped to the 24 registry entries would have passed just as happily while all 59 links were broken. **A hand-maintained type list cannot be complete, so drift must not be able to cause a 404.** Two things make that true. First, the anchor is appended **only** for a known type — an unlisted one links to `docs/checks.md` itself, which is committed, so drift costs anchor precision and never link validity. Second, `TestEveryEmittedTypeIsKnown` harvests rule IDs from the **committed golden SARIF corpus** and requires every one to be listed; goldens regenerate whenever output changes, so a validator that starts emitting a new sub-type puts its ID there and fails the test until the list catches up — a source that maintains itself rather than one somebody must remember. That guard immediately earned its place: the list was **already missing five METADATA sub-types** (`AUTHOR_INFO`, `COMPANY_INFO`, `TEMPLATE_INFO`, `LAST_MODIFIED_BY`, `APPLICATION_INFO`) on the day it was written, because it was seeded by scanning a repository that contains no office documents — 64 types, not 59. The first draft of that test was **circular**, iterating `KnownTypes()` and asserting about `KnownTypes()`, which is exactly the shape that cannot detect the only thing that can go wrong. 42 SARIF golden files regenerated for the new URI.
- **ssn:** a CSV column of business identifiers is no longer reported as SSN at HIGH. The tabular header was already read, but only as a NEGATIVE signal drawn from a fixed ~45-word list — so `tracking_number` and `permit_number` were correctly capped at 55 while a header naming a DIFFERENT identifier that nobody had added to that list got no demotion at all. Measured on 500-row CSVs of SSN-shaped values, one column each: `parcel_id` **500 at 100 HIGH**, `meter_number` 498 at 100, `record_id` 495 at 100 (the pattern includes `\b\d{9}\b`, so undashed business IDs are swept in too). A second arm now tests the header's SHAPE rather than its vocabulary: a `<qualifier>_id` / `_number` / `_no` / `_code` header caps at 55 unless the qualifier names an identity document or a person. **The distinction is person-qualified versus thing-qualified** — a parcel, a meter and a shipment are not people, a member and an employee are, and US benefits and payroll exports really do key on the SSN itself. Two earlier versions of the rule were wrong in opposite directions and both were caught by tests already in the tree rather than by review: ignoring the qualifier demoted `employee_number` while `employee_id` stayed at 100 — the same concept split by its suffix, which is the very inconsistency this fixes — and excluding `member`/`participant` contradicted the scorecorpus, which labels `c19_honest_member_id` and `c20_honest_participant_id` **BandHigh** with the rationale "Real-world layout that must not hide an SSN from the redactor". A qualifier made only of identifier words (`id_number`) names nothing in particular and is not capped, matching `c17_honest_id_number`. **This CAPS, it never drops:** 55 keeps the value REPORTED and therefore still reaching the redactor — verified, redacting the capped `parcel_id` column still rewrites all 40 values with 0 cleartext survivors. Scored on the labelled corpus: **FP(H+M) 12 → 9 with the recall floor untouched** (`tp_high_medium` 154, `fn_missed` 0, `fn_band` 0), the three moving to `fp_low`; `internal/scorecorpus/testdata/baseline.json` is updated to lock that in. End to end the reported harm is gone — under a HIGH-gated pre-commit hook a `parcel_id` column went **rc=1 → rc=0** while an `ssn` column still blocks at rc=1. The cap remains tabular-only, so prose is untouched. Closes [#389](https://github.com/awslabs/ferret-scan/issues/389).
- **rtf (redaction):** a value the producer split across formatting runs is now **redacted** instead of the whole file being refused. The extractor reassembles `452-11-\f1\b 9384` into `452-11-9384`, so the value is reported — but it occurs nowhere literally, so byte substitution found nothing and the residue check refused the file: **2 findings reported, `values_not_redacted: 2`, 0 redacted files written.** Detected and disclosed, but not removed. The extractor now records a **span map** from each run of extracted text back to the source bytes that produced it, so the redactor can rewrite the bytes that *made* the value even though the value never appears contiguously. The control words **between** the halves are left alone — `Employee SSN: 452-11-\f1\b 9384\b0\par` becomes `Employee SSN: [SSN-REDACTED]\f1\b \b0\par`, so `\f1\b` and the document's structure survive; collapsing the whole span would delete the run and change how the rest of the paragraph renders. Verified end to end on all three strategies: the value, the joined form **and the trailing `9384` fragment** are absent, `{\rtf`/`\fonttbl`/`\par` intact, `textutil` reads the document back, and `--fail-on-incomplete` exits **0** where it previously exited 3. `format_preserving` yields `***-**-9384`, which is that strategy's documented masking and is **byte-identical to what it produces for the same value in a plain `.txt`** — checked, because a preserved suffix looks like a leak until compared against the non-RTF path. Hex-escaped spellings redact too (`452\'2d11\'2d9384` → `[SSN-REDACTED]`), which needed a second fix: the escape emit sites were passing an already-advanced offset, so every escape got an **empty** source range, its span was dropped, and any value containing one stayed unmappable. **Two more defects were found by the tests rather than by review**, both silent: merging spans whose output and source lengths differ (an escape emits one byte from four) produced spans like output `-11` against source `11`, so slicing them computed an offset inside a control word; and `strings.TrimSpace` at the end of `parse` shifts every output offset, so clipping a span had to move **both** ends of the mapping — adjusting only the output end left it off by the trimmed width, an error a document with no leading whitespace would never reveal. **Mutation-verified, and two mutations initially SURVIVED**, which is why the test suite has the shape it does: a structural round-trip test cannot see a span that is *missing*, and it waved through a wrongly merged span because its escape allowance ("the source contains a backslash") was too lenient. Replaced with the functional property — for **7 producer spellings**, redacting must make the value absent from a *re-extraction* of the redacted bytes **and leave its neighbours intact**, since an over-broad source range removes the value along with the surrounding text and passes every other check. One emit site (`\\`, `\{`, `\}`) is documented as uncovered rather than faked: catching it needs a value containing a brace or backslash, no realistic PII value has one, and its failure mode is a mapping gap, which makes the redactor refuse rather than corrupt. Closes [#593](https://github.com/awslabs/ferret-scan/issues/593).
- **office:** extract ODF metadata, so a creator name or an email in `meta.xml` is no longer invisible at exit 0. `.odt`/`.ods`/`.odp` were already in `officeExtensions`, so `IsOfficeFile` was true and the office metadata preprocessor CLAIMED them — and then `ExtractMetadata`'s format switch fell through to `unsupported file format: .odt`, the preprocessor returned that error, the router quietly moved on to the text extractor, and `meta.xml` was never read on any ODF document. Three layers each behaved reasonably and the value vanished between them; nothing said the metadata had been skipped. The documentation already promised this — `file-router-metadata-capabilities.md` lists `.odt/.ods/.odp` under "Document properties, author info, comments, creation dates" — so this makes an existing claim true rather than adding a capability. Measured on real files rather than fixtures: eight real `.docx` documents converted to `.odt` by LibreOffice on the author's host, plus LibreOffice's own shipped samples — **identity values extracted went 1 of 10 to 10 of 10, and total findings 5 to 31**, with four files that had reported *completely clean* now reporting five or six each. **ODF's `dc:creator` is not OOXML's**: ODF 1.2 §4.3.2 defines `meta:initial-creator` as who created the document and `dc:creator` as who last modified it, the inverse of OOXML's `dc:creator`/`cp:lastModifiedBy`, so copying the OOXML arm would have attributed every ODF document to the wrong person — both values are reported either way, so nothing would have been lost, but the attribution is the entire content of a metadata finding. Also read: `dc:title`/`subject`/`description`/`language`, repeatable `meta:keyword` elements (a scalar field would keep only the last), `meta:generator`, `meta:printed-by`, the `meta:template` `xlink:href` path under the same `Template` key the OOXML path uses, and `meta:user-defined` custom properties — the last under a prefixed key, because the name comes from the document and an entry named `Template` would otherwise overwrite the real path read from `meta:template`. A package with no `meta.xml` is not an error (ODF 1.2 §2.2.3 makes it optional). This also answers the open question in the issue about `.ods` reporting zero: it was the same single defect, not a second one — all three types now emit an `office_metadata` section where none appeared before. Closes [#498](https://github.com/awslabs/ferret-scan/issues/498).
- **images:** the JFIF comment scan now WALKS the JPEG segment chain instead of byte-scanning for the pair `0xFF 0xFE`. A given byte pair turns up about once every 64KB of compressed data, so on a real JPEG the scan found noise and handed it to the validators as document text. Measured on an Apple-shipped asset (`/Applications/Numbers.app/.../9f5178abe0a74d6f0a905b2974c7c7a203b965.jpeg`, 139,103 bytes) which has **no COM segment and no Exif APP1** and exactly **one** `0xFFFE` in the whole file — at offset 557, **inside** the Display P3 ICC profile carried in APP2, which spans bytes 2–566 — declaring 59,392 bytes: extracted text went **210 → 59,599 characters** and the validators reported **five `SOCIAL_MEDIA` `TWITTER` findings at HIGH 100/91** (`@hf`, `@K_pIa`, `@am`, `@E4`, `@L_`) for handles present nowhere in the file. Those phantom findings then drove the image redactor, which decodes and re-encodes: a "redacted" copy **was written for a file holding nothing**, 139,103 → 95,213 bytes, with **418,816 of 487,080 decoded pixel bytes different (85.99%**, max channel delta 60) and the **ICC profile gone**. A lossy redactor must act on "this part holds a reported value", and here the value was an artefact of the reader. This was reachable only after [#480](https://github.com/awslabs/ferret-scan/issues/480) stopped `ExtractExif` returning early on a failed EXIF decode — correct in itself; the `isJPEG` gate added there excludes PNGs, but a JPEG's own compressed bytes are exactly where this collision lives. Walking is the fix rather than a tighter length check, because no check on the length can tell a marker from two bytes that merely look like one: a COM segment is one only if the chain leads to it, and the walk stops at SOS where markers stop being addressable. A genuine COM segment is still recovered, including after APP0/APP2/DQT segments, behind fill bytes, and after payloadless restart markers. Closes [#490](https://github.com/awslabs/ferret-scan/issues/490).
- **svg:** scan an SVG's prose instead of its geometry, and stop reporting path coordinates as personal data. `.svg` was excluded from embedded scanning and handled as raw XML standalone, so every Bézier coordinate reached the validators. Re-measured at HEAD on a 75KB glyph-path drawing: **1,313 findings, 1,143 of them PHONE, 162 at HIGH** — the exclusion's stated reason was real and has grown ~39% as detection improved (the branch was written against 943). On real files: **400 SVGs from `/Applications`, `/Library` and `/System/Library` go from 394 findings (125 HIGH) to 1**, and `/Applications/LibreOffice.app/Contents/Resources/shell/about.svg` alone went from 26 PHONE findings at confidence 100 — matching coordinates like `00074.56695-7` — to none. A separate 1,842-file public AWS icon corpus went from 111 to 9 with no HIGH remaining. There are 1,870 `.svg` files in one developer's working directories, so this is not a corner case. A new `text-extract-svgtextlib` collects `<text>`/`<tspan>`/`<textPath>`, `<title>`/`<desc>`, `<metadata>`, Inkscape flowed text, the `<foreignObject>` subtree, XML comments and a short allowlist of prose attributes; geometry, `<style>`, `<script>` and every unanticipated construct are dropped **by construction**, because the collected set is an allowlist. **One value-conditional exception, and it is the recall half of the change:** a `mailto:` or `tel:` link target IS collected, because an `<a xlink:href="mailto:…">` wrapping a "Contact the owner" label is the commonest way a real diagram carries a contact — the address sits in the attribute and only the label in the text node. Excluding every `href` would have traded 1,313 false positives for a real miss: measured, such a diagram reported the address at HIGH under the old raw-XML scan and **0** under prose-only extraction, and now reports 4 values (3 emails and a phone). Only those two schemes are admitted, which is what keeps the flood out — 300 `<a>` elements with ordinary numeric CDN asset URLs yield **256 PHONE and 9 NPI** findings when their targets are scanned, and **0** under this rule. The scheme is matched case-insensitively per RFC 3986 §3.1, and percent-decoding uses `PathUnescape` rather than `QueryUnescape` because the latter decodes `+` to a space and silently destroyed the international prefix of a `tel:` number, losing the very recall the rule exists to restore. Redaction rewrites the original drawing rather than the extracted prose, preserves geometry byte-for-byte and is verified by reading the written file back; a value duplicated into an attribute the extractor does not read makes that check refuse the output, which is **disclosed** with a `WARNING: redaction incomplete` naming the file and exits 3 under `--fail-on-incomplete` — whether a refusal should also fail the default exit code is a cross-redactor contract question left to [#459](https://github.com/awslabs/ferret-scan/issues/459). Closes [#314](https://github.com/awslabs/ferret-scan/issues/314).
- **redaction:** the redacted plaintext copy is now written **atomically**, so a failed write leaves nothing behind ([#639](https://github.com/awslabs/ferret-scan/issues/639)). Measured on a deliberately filled 2 MB volume, an 862 KB redaction: the run reported correctly — *"no redacted copy was written; the original values remain in cleartext"*, naming ENOSPC — and left a **zero-byte file at the output path**. Both statements were true and they contradicted each other on disk. **Not a leak, and worth being precise rather than alarming:** the bytes being written are the *redacted* text, so any prefix has its values already masked, and the remnant was empty in every case reproduced (0 bytes at 168 KB, 400 KB and 600 KB free, never partial). The hazard is a phantom artefact — a pipeline globbing the redaction output directory finds a document-shaped path where the tool says there is none. It also contradicted a promise the redaction guide already makes: *"the output is removed, so a file that looks redacted and is not cannot be picked up by something downstream"* — and four sibling redactors (`svg`, `video`, `rtf`, `image`) already honour it. **Write-to-temp-then-rename rather than remove-on-failure**, and the difference matters: `os.Remove(outputPath)` after a failed write was the first fix, and when the failure is at *open* nothing has been truncated, so it would delete a **previous run's perfectly good copy**. A rename cannot, because the destination is only ever touched by a rename that has already succeeded — and it closes the window in which a concurrent reader sees a half-written "redacted" file. The temporary is created in the **destination's** directory, not `TMPDIR`, so the rename stays within one filesystem (no `EXDEV`) and never lands somewhere with weaker permissions; `Close` is checked **before** the rename rather than deferred and dropped, since a buffered write can only fail there and ignoring it is how a short write becomes a "successful" redaction — the same defect the #630 audit found in the office redactor's discarded `zipWriter.Close()`. **Both write sites now go through one function.** `RedactDocument` and `RedactContent` each had their own copy of the write, and my first attempt patched only `RedactDocument` — which is not the path a CLI scan takes, so the orphan survived and the fix appeared to do nothing with no error to explain it; found by checking the binary was newer than the edit and then grepping for *every* write in the file. This repository has already paid for dual-path drift in the metadata validator. **3 of 4 mutations caught**, and the two that first survived were real gaps rather than equivalent code: moving the temporary to `TMPDIR` passed everything because a developer machine shares one filesystem, now observable by pointing `TMPDIR` at an unwritable directory; and deleting the rename-failure cleanup passed everything because nothing could force a rename to fail, now forced with a non-empty destination directory. The fourth — dropping the cleanup after a `Close` failure — remains unobservable in-process and is **stated rather than papered over**. ENOSPC itself is reproducible without root on macOS via `hdiutil create -size 2m -fs HFS+`.
- **images:** the 4MB PNG text budget is now consulted BEFORE a chunk is read or inflated. It was checked after `parsePNGText`, which is where the zlib inflation happens, so the WORK was bounded by `maxPNGChunks × maxPNGTextChunkBytes` — 65,536 × 1MB, i.e. **64GB of decompression** — rather than by the 4MB of text actually kept. Both caps existed and were individually correct; they simply did not compose in that order. Measured on valid PNGs whose only additions are N `zTXt` chunks, each ~1KB compressed and inflating to exactly the 1MB per-chunk cap: a **69.4MB / 65,535-chunk** file cost **81.27s and 135MB RSS** against 0.09s and 30MB before this reader existed, and was reported at **rc 0 as a fully scanned clean file**; 2,000 chunks already cost 7.95s. After the fix the cost is **flat across a 14,000× range in chunk count** (5.0–6.1s from 5 to 65,535 chunks) because it is bounded by the cap rather than the file — recovered text is exactly 4.00MB in every case. The residual is the validators reading that bounded 4MB, which is what any PNG legitimately carrying 4MB of text costs. `eXIf` is exempt from the budget: it is not text, does not draw on it, and is the one chunk whose loss would be a coverage regression rather than a saving, so the skip continues the walk header-only instead of stopping it. Ordering note: `decodePercentEncoded` still runs before the cap, deliberately, so the budget counts scanned text rather than its encoded form — what moved is the inflation. Closes [#491](https://github.com/awslabs/ferret-scan/issues/491).
- **images:** decode a percent-encoded PNG text chunk before scanning it. A tool that stores a document inside a text chunk commonly percent-encodes it — draw.io writes the diagram source into a `tEXt` chunk keyed `mxfile`, run through `encodeURIComponent` — and scanning that as-is costs recall AND precision at the same time, which is why decoding is a fix rather than a trade. `Employee%20SSN%20449-87-4100` reported **0 findings** while the same text unencoded reports SSN: `%20` glues characters to the value so no pattern matches, and only reported findings reach the redactor, so it was a silent miss. Measured end to end on **2,500 real PNGs** from this host: **526 findings → 130**. Of the 425 lost, **every one is `RECOVERY_CODES` at MEDIUM** — percent-encoded XML fragments (`%3C`, `%22`, hex-ish runs) read as codes — and **zero were in the HIGH band**, so no real value was lost. 29 are gained, and they are reported honestly rather than counted as all wins: 6 `IP_ADDRESS` at **HIGH** (dotted quads out of decoded network diagrams, genuine and previously unreachable), 1 `INTELLECTUAL_PROPERTY`, and **22 `PHONE` at LOW/MEDIUM on a bare six-digit run, which are new false positives**. The gate is "does the text hold at least one VALID `%XX` escape", chosen over two narrower alternatives after measuring all three across **5,989 real PNGs** (1,645 carrying a text chunk, only **18** containing a `%` at all): keying on the `mxfile` keyword would cover one vendor and not the next tool, and keying on `%3C`/`%3E` — an encoded `<` — was the first version and is derived from the XML population, so it misses a payload encoded WITHOUT markup, which is exactly the reported recall case. The wide gate is measurably free: the only real chunks it newly considers are two Adobe XMP packets, and a decode leaves them **byte-identical**, because their `%` is not followed by two hex digits. Residual risk stated rather than hidden: prose containing a percent followed by two hex-ish characters (`50%2B off` → `50+ off`) would be altered; nothing like it appears in 5,989 real files, and a mangled metadata string costs at most one chunk whereas not decoding costs a silent miss. The decoder is **lenient** rather than `url.PathUnescape`, which fails the whole string on one malformed escape — a payload that is only partly encoded would then stay entirely encoded, turning a precision fix into a recall miss. `+` is deliberately not treated as a space: that is form encoding. Decoding runs after inflation, so it reaches a **deflated** `zTXt` payload that no byte scan could, and BEFORE the size caps, so the budget counts what is actually scanned — an encoded payload is up to three times its decoded size, so counting the encoded length would exhaust the 4MB total on a third of the real content and silently drop later chunks. Decoding strictly shrinks the payload, so it adds no expansion bound. Closes [#481](https://github.com/awslabs/ferret-scan/issues/481).
- **redaction:** a reported value is now removed from every standalone occurrence, and the written output is verified before it is kept. Redaction located each match at its reported POSITION while the detector deduplicates occurrences upstream, so unreported copies of a reported value survived. Measured on **480 real files** (320 public assets from `/Applications`, `/Library`, `/System/Library` plus 160 ordinary documents): **143 reported values were left in cleartext inside 29 files the tool reported as successfully redacted** — 44 `RECOVERY_CODES`, 29 `PERSON_NAME`, 26 `DATE_OF_BIRTH`, 23 `INTELLECTUAL_PROPERTY`, 5 `OTP_SECRET`, 3 each of `DRIVERS_LICENSE`, `PHONE` and `IP_ADDRESS`. One name occurred 137 times with 4 copies remaining. After: **the same 168 artifacts, 0 leaky, 0 values in cleartext**, verified by an independent scan rather than by the new check itself. **The design separates two jobs that were conflated.** Locating a match at its position is best-effort — correlation can fail, spans shift, overlaps collapse to one span — and it owns output fidelity and the audit map. Guaranteeing the value does not survive is an invariant. A new leaf package `internal/redactverify` holds both halves: `ResidualTypes` is the PREDICATE, applied as a floor at both dispatch points (whole files in `internal/parallel`, embedded parts in `internal/redactors`) and at the `--stdin` gateway, where redacted text goes to stdout and there is no file left to inspect; `SweepRemaining` is the ENFORCER, which a redactor **opts into** only where its output is text. That asymmetry is deliberate — a `.docx` is a zip, and sweeping its bytes would corrupt the archive to close a leak — and the floor is what catches a redactor that should have opted in and did not, which was #459's actual complaint: verification was per-redactor policy, so omission was a way to skip it, and #449 was the case where one forgot. It is a leaf because `internal/redactors/tagmeta` imports `internal/redactors`, so the existing residual helpers cannot be reused from there; a transitive import-closure test pins that property rather than a direct-import check, since a cycle could arrive through `internal/detector` or `internal/embedded`. **Two rules bound the sweep, and the first was learned from this repo's own golden corpus.** A value embedded in a longer token is NOT rewritten: the fixture reports an 11-byte member ID that also occurs inside `0xDEADBEEF12345678` on a decoy line the corpus exists to keep clean, and a blind substring sweep corrupted it — silently, at exit 0, under all three strategies. A length floor cannot protect that, so an occurrence counts only when no letter, digit or `_` abuts it, and the predicate applies the same rule so the two cannot disagree about scope. Values shorter than 4 bytes are swept only at their reported position. Narrow text, UTF-16LE/BE and XML **named** entity spellings all count as the same value; numeric character references are not yet recognised and that gap is stated in the package doc rather than left to be discovered. A value whose replacement contains the value is declined individually rather than failing the whole document, which an earlier draft did — one self-masking value produced no artifact at all for its file. **Exit codes are unchanged.** A refusal is still disclosed without altering the exit code; giving these refusals a code of their own remains [#441](https://github.com/awslabs/ferret-scan/issues/441), because it would also escalate 91 pre-existing refusals unrelated to this change. `legacyole` deliberately does not opt into the sweep: `altSpellings` is not length-preserving (a 14-byte UTF-8 name against a 14-asterisk mask yields a 4-byte delta in the wide pairing), and an OLE container's validity depends on it, so the floor's refusal is the right outcome there and a format-aware writer is follow-up work. Closes [#459](https://github.com/awslabs/ferret-scan/issues/459).
- **office:** ODF **templates** (`.ott`/`.ots`/`.otp`) are now scanned. They were absent from `officeExtensions`, and the router's `isBinaryDocument` derives from `IsOfficeFile` there, so a template was refused as an unsupported type **before any preprocessor was consulted** — its `meta.xml` was never read, while the identical value in a `.odt` is reported. Measured on **12 real templates** from this host, every one carrying identity metadata: **0 findings and no `office_metadata` section on all 12, now 3-10 findings each and a section on all 12.** The names in them are real (`meta:initial-creator='Alexander Wilms'`, `dc:creator='Jun Nogata'`, `dc:title='CV'`); a CV template carrying its author's name is exactly the document a PII scanner is expected to look at, and **119** such templates exist on this host. ODF 1.3 §3.3 gives templates their own media types but leaves the package layout, `meta.xml` included, unchanged, so the ODF reader added in #498 handles them as-is.
- **secrets:** the two AWS documentation placeholders no longer report as real credentials. `AKIAIOSFODNN7EXAMPLE` and its matching example secret key are published BY AWS as placeholders, and they were reporting at MEDIUM — measured before this change, and appearing as live findings across **40 golden files**. A new `awsDocPlaceholderCeiling = 15.0` (top of LOW) is applied at the two AWS emit sites and **published** as `Metadata["confidence_ceiling"]`, modelled on the `unlabelledHexIdentifierCap` prior art in the same file. **Demoted, not vetoed**, and the reasoning is now written down as `CONFIDENCE_CONTRACT.md` §7c: nothing withholds these strings from also being real, and only reported findings reach the redactor, so a veto would leave a value in cleartext where a demotion still redacts it. **The restriction to the two AWS types is the load-bearing part of the design.** "Value contains `EXAMPLE`" is only safe where an attacker cannot put it there: `isAWSAccessKey` is a prefix plus a total length of exactly 20, so appending `EXAMPLE` to a real key makes it 27 and the gate rejects it; and the 40-char secret capture cannot contain both a full real secret and the marker in one window. The generic `API_KEY_OR_SECRET` type is deliberately excluded because it has no length gate, where `token = <real secret>EXAMPLE` would be attacker-controlled suppression. **Precision alone is not correctness**, so the opposite direction was measured too: genuinely random IBAN- and AWS-shaped values that are not the reserved examples still report at their previous confidence. Golden is re-locked as its own commit so the diff is reviewable in isolation, and the scorecorpus baseline delta is stated with its cause. **Two documentation-example IBANs are deliberately NOT changed** and the issue is corrected on this point: no authority reserves any IBAN value, so a suppression list would be unciteable — recorded in §7c rather than left as a silent gap. Also corrected while writing §7c: the section cited three existing ceilings (`phone.reservedFictionalCeiling`, `otp.publishedSecretCeiling`, the `creditcard` test cards) as precedent for a PUBLISHED ceiling, and measurement shows none of those three packages references `confidence_ceiling` at all — they clamp locally, so an unpublished bound stops holding after a later re-score. Only this change publishes it; retrofitting the other three is left as its own work. Closes [#364](https://github.com/awslabs/ferret-scan/issues/364).
- **precommit, formatters:** an explicit `--quiet=false` now reaches the formatter, so asking for output in pre-commit mode stops producing an EMPTY document. The detection path guarded this correctly — it applies the pre-commit quiet default only when the operator did not ask — but **five other places read the DETECTED value instead of the decision**, and four of them were wrong. Measured on a clean file with `--format json`: no flags **238 bytes**, `--quiet=false` **238**, `--pre-commit-mode` **0** (the correct default), and `--pre-commit-mode --quiet=false` **0** — the operator asked for a document and got nothing, so a consumer sees a parse error or reads no findings. That is the same harm the `--output` half of #353 fixed, arriving by a different route. **The `--stdin` path was worse and differently broken:** it returns before the flag guard is ever reached, so no explicit `--quiet` was honoured there at all — `--stdin --pre-commit-mode` gave 1 byte and `--stdin --pre-commit-mode --quiet=false` also 1 byte, against 20 with no flags. The real defect was not any single site but that **one rule had five implementations**, so the fix is a single shared `effectivePrecommitQuiet(precommitConfig)` that reads the flag through `flag.Lookup` — which is what lets `main.go` and `stdin.go` share one definition, a second copy being how this diverged. It replaces the direct reads in the three `FormatterOptions` sites, in `shouldSuppressProgressOutput` (which forced suppression regardless of the flag), in `printPrecommitError`, and in the stdin quiet decision that lacked the `!isFlagSet("quiet")` guard entirely. `finalConfig.quiet` could not carry this on its own: it is a snapshot taken **before** the detection guard runs and is never reassigned. **Only the two defective cases change** — 0 -> 238 and 1 -> 20 — while no flags, `--quiet=false` alone, `--pre-commit-mode` alone and `--pre-commit-mode --quiet=true` are all byte-identical, which is what says this is a fix rather than a behaviour change. A guard test now fails if any `FormatterOptions` site goes back to reading the detected value. `docs/PRE_COMMIT_INTEGRATION.md` already claimed `--quiet` was respected when passed; that claim was true of the progress output and false of the report, and the distinction is now stated. Closes [#547](https://github.com/awslabs/ferret-scan/issues/547).
  Registered at **all six** sites rather than one, because this is the shape that has now recurred three times — #497's `.docm`/`.xlsm`/`.pptm` and the `.3gp` work both produced a format that was *claimed and then unhandled*, which returns "unsupported file format" and reads exactly like a clean file: `officeExtensions`, the text preprocessor's advertised set **and** its dispatch switch, `containerExtensions` (which stops a package being sniffed as plain text), the body-text extractor, and the metadata switch. A mutation for each of those six is caught by a different test.
  **Measured across 788 real files: 201 findings gained, 0 lost, and every gain on a `.ott`/`.ots` — zero on any non-template file.** Chiefly `AUTHOR_INFO` (58), `APPLICATION_INFO` (58), `LAST_MODIFIED_BY` (32), `DOCUMENT_DESCRIPTION` (22) and `PERSON_NAME` (3). Reported honestly rather than counted as all wins: 4 are `IP_ADDRESS` at 80 matching `4.3.3.2` out of `Application: LibreOffice/4.3.3.2$Linux_X86_64...`, which is the **pre-existing** [#513](https://github.com/awslabs/ferret-scan/issues/513) and not caused by this change — proved with a control pair whose `meta.xml` is byte-identical under both extensions, where the PARENT already reports that finding on the `.odt` and reports nothing at all on the `.ott`. The remaining 19 `DATE_OF_BIRTH` come from résumé-template body text (`May 2010`, `Jan 2013 – Mar 2014`), which is ordinary body-text scanning of a document that was previously not scanned at all.
  ODF still has no redactor ([#514](https://github.com/awslabs/ferret-scan/issues/514)), so the new findings are reported and the gap is **disclosed** rather than silent: a template reports `no redactor registered for file type: .ott`, writes no output, and raises `--fail-on-incomplete` to **3**. Ten documentation sites listing the ODF extensions are corrected. Closes [#528](https://github.com/awslabs/ferret-scan/issues/528).
- **tests:** the validator complexity guard no longer fails on CORRECT code. Its growth-ratio check fired on a single pair of wall-clock readings, which is not a stable statistic under contention: five readings on unmodified validators sat in `(8.0, 12.0]` — dob **8.60x** under `-race`, medicalid **9.68x** plain — every one of which passes at the pre-#535 threshold of 12.0 and none of which is a defect. CI runs this suite with `-race` on shared runners, so that is the configuration that matters. **The statistic was the defect, not the threshold.** Measured on the four flakiest targets at load average 160 on 14 CPUs, 24 trials each: a single pair spans `1.20-6.82x`, min-of-independent-mins `2.87-6.07x`, and the **median of paired readings `3.58-6.03x`**. Note the single pair's **1.20x on linear code** — contention inflates the BASE term too, which drives the ratio DOWN; that is why a minimum is unsafe (biased toward passing, so it could mask a real quadratic) and why the median, robust in both directions, is the right choice. A threshold could not fix it either: a reproduced quadratic reads 15.4-15.6x plain but only 12.4-12.7x under `-race`, so the bound must stay well below 12.4 while contended correct code reached 9.68x — no single number has margin at both ends. The guard now **confirms before failing**: when the first reading exceeds the threshold it measures 7 fresh pairs and fails only if their median still exceeds. The happy path pays **nothing** — an unregressed validator on an idle machine is still measured exactly once. Two design errors were caught by the new controls rather than by review: including the triggering reading in the median let the suspect sample vote (measured `[9.68x 4.02x 14.18x 3.85x 15.64x]` → median 9.68x, a false failure), so fresh pairs only; and a first control asserted every sample must exceed the threshold, which failed at load 84 when a genuine quadratic produced `[13.38x 22.06x 5.96x 20.13x 7.54x 13.12x 12.31x]` — median 13.12x, correct, with two samples below 8.0 — so the contract is the median and nothing stronger. Detection is pinned in both directions by a synthetic O(n²) validator (median **14.6-16.1x**, tight) and a contended-outlier case (first 9.68x → median **4.24x**). Verified under the failing condition: **6 of 6 runs pass at load ~100**, where the single-shot design failed 2 of 5. The happy-path control then failed on macos-latest under `-race` at **8.17x with a 34ms base** — not small-measurement noise, but an allocation-heavy synthetic that is not linear in wall clock when every access is instrumented; it asserted a SINGLE reading and so contradicted the premise of this very change. It now judges the median and pre-sizes its output slice: **4.13x under `-race`**, 5 of 5 runs green under load. Closes [#546](https://github.com/awslabs/ferret-scan/issues/546).
- **tests (validators):** a ninth metadata key on a finding costs a whole second Go map bucket, and **no existing guard could see it**. A finding's `Metadata` reaches exactly 8 keys — one from the validator plus the seven `dual_path_bridge.go` writes — and 8 is exactly one bucket, so the ninth is a cliff rather than an increment. Measured by injecting one 24-byte key: the document bridge went **658→964 and 670→998 B/finding**, and the JSON representation **496→824 and 502→830** — the cost is paid *twice*, roughly **656 B/finding**, which is 110 MB on a 168,645-finding scan. Both existing budgets **passed** (1200 and 1000), and `bridgeRetentionBudget`'s failure message specifically named "a NINTH metadata key" as the likeliest cause of a breach it could never fire for. `TestFindingMetadataStaysBelowTheBucketCliff` now asserts the **key count** against the bucket boundary instead: exact, identical on every platform and in every mode, and unable to flake — unlike every other assertion in that file, which measures live heap. It names the offending key in its failure, and refuses to pass vacuously (a run with no findings, no metadata, or no semantic categories fails loudly rather than satisfying `<= 8` trivially). The byte budget's message is corrected to say what it actually catches. Refs #621.
- **tests (perfguard):** two SVG complexity guards no longer fail on correct code, and the growth-ratio estimator becomes a shared package. `TestCollapseSpaceIsLinear` failed on **macos-latest at 3.37x against a 3.0 bound** while `collapseSpace` is linear — the fourth flake of this exact shape after [#509](https://github.com/awslabs/ferret-scan/issues/509), [#504](https://github.com/awslabs/ferret-scan/issues/504) and [#579](https://github.com/awslabs/ferret-scan/issues/579) — because it took **one wall-clock sample per size**, the statistic [#581](https://github.com/awslabs/ferret-scan/issues/581) established cannot reliably order quadratic above linear on a contended runner. Both SVG guards now take one 4x step on the CPU clock with GC off and compare minimums, via a new `internal/perfguard`: they read **4.19x** and **4.17x** against a bound of 8.0, and pass 3/3 under 28 busy-loop processes with `-race`. Every non-timing floor is kept — node counts, distinct-value probes, the growth check — because those are what stop a guard passing vacuously. **`internal/goldencorpus` now calls the shared package instead of keeping a private copy of the estimator**, a net **-135 lines** of test code and two fewer `cputime_*_test.go` files. That migration was verified rather than assumed: all **18 validator targets** were A/B'd before and after, all 18 still measure on the CPU clock, every ratio sits inside run-to-run noise (3.42x-4.55x before against 3.55x-4.24x after, worst per-target shift 0.4x where the threshold is 1.9x away), and the match-count non-vacuity floors still fail when the count is stubbed to a constant. `AssertNoParallelTests` is shared too and now polices `perfguard` as well as `goldencorpus`, since the CPU clock is process-wide and a stray `t.Parallel()` in either package is charged to whatever is being measured. The new package ships **9 tests of its own, 6 of 6 mutations caught** — and the sixth test exists only because the first five missed its mutation: dropping the minimum on the **big** side survived everything else, yet that is precisely the direction that fabricates a false O(n²) on correct code. **One residual error source was measured instead of being left as a worry.** CPU time is not a perfect proxy for work done — on identical, allocation-free work the minimum CPU reading drifted **+9.5%** (16.137ms → 17.676ms) under 28 competing processes, because a thread can be rescheduled onto a slower core, and a hardware cycle counter would not have that bias. But it very nearly cancels in the **ratio** the guard actually asserts: over 12 trials the median ratio for a true 4x moved **3.985x → 4.007x, 0.55%**, while the absolute base reading underneath it moved 15.5%. The bias is real, a single threshold still separates 4x from 16x with margin, and no non-portable counter is required. Closes [#586](https://github.com/awslabs/ferret-scan/issues/586).
- **tests (detector):** the line-memo complexity guard no longer divides by a possibly-zero timing reading, which could report an O(n²) regression against correct code. `TestAssignLineColumnsMemoIsLoadBearing` computed `ratio := float64(tBig) / float64(tBase)` and asserted `ratio > 2.5` **with no `tBase > 0` check**, while the two other ratio assertions in the same file already carry exactly that check (`if fBase > 0 && fRatio > maxCountGrowth`, `if tBase > 0 && ratio > maxGrowth`) — an inconsistency inside one file rather than a house style. It matters because this is the **smallest timed workload in the repo**: measured on darwin/arm64, a base reading of **358µs** plain and **1.1ms** under `-race`, and a wall-clock reading that small can come back as exactly **zero** where the clock advances at timer-tick granularity. Not hypothetical — windows-latest returned a zero *wall* reading for a ~90µs workload in `internal/perfguard`, which is what broke [run 33899001272](https://github.com/awslabs/ferret-scan/actions/runs/33899001272). Both arithmetic outcomes are wrong and the louder one is the false alarm: **`x/0` is `+Inf` and `+Inf > 2.5` is TRUE**, so a zero base reports *"the per-match line hash is back"* on unmodified code, while **`0/0` is `NaN` and `NaN > 2.5` is FALSE**, so the guard passes having measured nothing. Both verified in Go rather than reasoned about, and the false failure was **reproduced against the real test**: forcing `tBase = 0` with the guard removed yields `cost +Infx more (base=0s big=276.084µs)`. With the guard it passes. Crucially the guard still **catches what it exists for** — destroying the line-id memo makes it fail at **6.28x** (base=5.131ms big=32.199ms), so adding the divisor check did not quietly switch the assertion off. **Deliberately NOT also failing when `tBase == 0`**, which would trade a false pass for a false failure on any platform whose granularity exceeds this fixture: the real granularity on windows-latest is still unmeasured, and assuming it is precisely the mistake that produced the break this hardens against. [#596](https://github.com/awslabs/ferret-scan/issues/596) now collects that figure on every CI run; once known, either the fixture grows until it clears the clock or the pair moves onto `internal/perfguard.Measure`, which refuses a zero reading outright instead of dividing it. The three remaining unguarded divisions in the file feed `t.Logf` only, so a `NaN` there is cosmetic — checked rather than assumed, by mapping all six divisions to their assertions.
- **tests (complexity guard):** record the O(n²) guard's **per-platform** ratio populations, and pin what its threshold can and cannot catch ([#599](https://github.com/awslabs/ferret-scan/issues/599)). Comments and tests only — no production code, and `maxGrowthRatio` stays 8.0. 8.0 was derived on darwin/arm64 alone and claimed a 1.74x/1.75x margin that was **not checkable anywhere else**, because `go test` hides `t.Logf` for a passing package unless `-v` is set, so no CI log had ever contained a single one of these ratios. The reporting step added in #602 has now run: **ubuntu-latest 3.30x–4.64x correct code against a 15.16x quadratic control; macos-latest 3.86x–4.65x against 15.49x** — 8.0 sits 1.72x above the worst correct reading and 1.90x–1.94x below the quadratic, so the repo's ≥1.5x margin holds on **both** sides on both platforms that assert. The extremes are the same validators on each (passport lowest, personname highest), and the population is the **plain** one, not `-race`, which the old comment mislabelled. #599's headline — that an emit-heavy regression could read ~7.5x and slip under the gate on ubuntu — is **refuted at HEAD**: the 7.46x/7.85x readings came from `-race` instrumenting every copy of the large `detector.Match` struct, and #602 removed the detector from this guard, so the amplifier is gone rather than merely diluted. Verified with the second control #599 asked for: a quadratic validator emitting a production-shaped `Match` per finding (unsized append, `Context` spans, a `Metadata` map) reads **14.94x against the clean control's 15.07x — 1% of dilution, not a factor** (13.33x even under `-race`). **Two things the run exposed that #599 did not anticipate.** First, **windows-latest asserts 0 of 18 targets and neither control**: its CPU clock advances in 15.625ms steps and every base spans 1–7 of them, under the 8 `perfguard` requires, so the tick gate declines them all. The gate is right — vin's raw reading there was "7.00x" from `base=15.625ms big=109.375ms` with per-pair samples `[9.00x 3.50x]`, one integer over another, and that 9.00x would have **failed correct code** — but it converts a false failure into a silent skip and leaves the platform uncovered; filed separately, since closing it means resizing 18 fixtures to hold a ~125ms base. Second, the guard has a **detection floor** distinct from its margin, and it is arithmetic rather than a tuning mistake: `ratio = 4·(1+3f)` for a 4x step, so `ratio > 8.0` requires the quadratic term to exceed a **third of the base reading**. A genuinely O(n²) path taken on a sparse subset of matches falls under it — measured across a density × size grid, a 1-in-16 rescan reads 9.45x/12.55x/14.87x at 3k/12k/48k reps but a 1-in-4096 rescan reads **4.82x–5.37x and passes**. No threshold fixes that: correct code reaches 4.65x, so a bound between them would carry 1.10x margin. `TestGrowthRatioMissesASparseQuadratic` now asserts that wrong-but-real behaviour, with a non-vacuity check that the quadratic path actually ran (an assertion that something is *not* detected passes trivially against a linear fixture) and instructions to **invert** it rather than delete it when the gap closes.
- **scorecorpus:** delete two dead test branches and un-hide four cases from the redaction leak gate — narration that outlived the fix it described, in both directions. (1) **#385, dead by construction, twice over.** `unscanned_test.go` guarded a `t.Logf("KNOWN GAP (not yet fixed): ... emitted \`[]\` ...")` behind `json.Unmarshal(stdout, &results) == nil` where `results` is a `[]json.RawMessage`. Machine output stopped being a bare array in `33b1f44` (#316, "always emit stats in json and yaml"), so unmarshalling an object into a slice errors and the branch could never run again — live one week, dead five. Its sibling `KnownFalseAlarm` branch is dead too: a 0-byte file is no longer reported as not-scanned, so the flag sat `true` on a case that no longer false-alarms. The `KNOWN GAP` branch becomes the assertion its own comment promised ("when it lands, this becomes an assertion") — `stats.files_not_examined >= 1` for every `MustNotBeReportedClean` case — and it is a LIVE gate: dropping the field's json tag makes it fail on both fixtures. The `KnownFalseAlarm` field, its `true`, and its doc block are gone. (2) **#315, the more consequential half: four cases were excluded from the redaction leak gate for a reason that had stopped being true.** `c04_tsv`, `c45_tsv_no_header`, `s09_html_table` and `s11_sql_insert` carried `Redactable: false` because `.tsv`, `.html` and `.sql` had no registered redactor. PR #359 (`2a0e96c`) made `GetRedactorForFile` fall back to the same `preprocessors.LooksLikeText` sniff the router uses to admit a file, so scan admission and redact admission now agree by construction — **verified end to end on 10 extensions** (`.svg .tsv .html .sql .tf .tfvars .properties .swift .kt .proto`): 10 redacted copies written, 0 "no redactor registered", 0 cleartext. So the sink gate covered **196 of 202 labels** and a case outside a gate cannot fail it. Now 202 of 202, `whole_leak=0`. The baseline moves by exactly two lines, both accounted for: `sink_labels 196 -> 202` and `residue4 829 -> 859` — the six newly-covered labels contribute **5 bytes each**, which is the length of the `-5728` tail `format_preserving` deliberately preserves (`130-07-5728` -> `***-**-5728`), so 6x5 = 30 = the whole delta. Not a redaction regression; more coverage. The `Redactable` field is KEPT, because the capability boundary is real (ODF has no redactor, #514), but `TestTheSinkGateCoversEveryLabelledCase` now asserts the skip list is empty — so removing a case from the leak gate is a deliberate act that must be justified rather than a default that quietly happens. **The rest of #315 is already fixed and is reported as such rather than re-fixed**: its headline redaction gap, its `--fail-on-incomplete` claim and its "exit-code decision unrecorded" claim were all refuted at HEAD. Closes [#385](https://github.com/awslabs/ferret-scan/issues/385). Closes [#315](https://github.com/awslabs/ferret-scan/issues/315).
- **office:** macro-enabled OOXML (`.docm`, `.xlsm`, `.pptm`) is now scanned. It was not scanned **at all** — a `.docm` whose `word/document.xml` and `docProps/core.xml` are byte-identical to a `.docx` reported **0 findings at exit 0 with no disclosure**, where the `.docx` reported 2; a properly-built `.xlsm` and `.pptm` reported 0 where their `x` counterparts reported 4. The root cause was **seven disagreeing extension lists**: the macro forms were registered in `plaintext_preprocessor.go` and `redactors/manager.go` and absent from every site that does the work — including a direct contradiction where `manager.go` routed `.docm` to the office redactor whose own `GetSupportedTypes()` said it did not support it. The decisive one was `officeExtensions` in `shared_utilities.go`, because the router's `isBinaryDocument` derives from it through `IsOfficeFile`: while the macro forms were missing there, the file was rejected before any preprocessor was consulted, so nothing further down the pipeline could have helped. These are the same ZIP container as their plain counterparts — a different content type plus a `vbaProject.bin` — so each one dispatches to the existing reader rather than to a copy of it, and body text, `docProps` metadata and redaction all work unchanged. Verified as a **control pair** in every case: byte-identical parts under both extensions, with the plain form scanned in the same test, because asserting only that the `.docm` reports would also pass on a reader that ignored the extension and sniffed the ZIP — a different fix with different consequences for the redactor. The documentation asserted coverage the whole time: `docs/reference/quotas-and-limits.md` says "An OOXML container (`.docx`, `.xlsx`, `.pptx` **and their macro-enabled forms**) can hold arbitrarily …", which requires them to be processed before any budget could apply. Seven other doc files that listed the `x` forms only are corrected. Closes [#497](https://github.com/awslabs/ferret-scan/issues/497).
- **formatters, cli:** control-byte escaping now covers the coverage/redaction **disclosure** channel, `--verbose` with colour, and `--preprocess-only`. #534 escaped the findings table but the escaping was wired in **per sink**, and three sinks were missed — the most important being the channel that says a file was **not scanned**, which #529 and #540 had since added messages to. Measured on one run with two files whose names both carry `\x1b[2K\r` (erase-line, carriage-return), one scannable and one oversize: the findings row was escaped and the disclosure row was **raw** — `'    /tmp/.../big\x1b[2Kskip.mp4  file too large (max size: 500MB)'`. A terminal blanks that line and returns to its start, so the row reporting an unscanned file disappears while the summary still counts it. Filename bytes are chosen by whoever created the file, so this is untrusted input at a display sink. **The root cause was architectural, not a missed call.** `SanitizeDisplayText` lived in `internal/formatters/shared`, which imports `internal/formatters` — so `internal/formatters` and `cmd`, where the disclosure emitters live, **could not import it at all**. Escaping "at every sink" is only possible if every sink can import the escaper, so it moves to a new dependency-free leaf package `internal/displaytext`, guarded by a test asserting it imports nothing from this repository. Fixed sinks: the disclosure block (one shared emitter, which closed the leak in **all seven formats on both streams** — it is written raw to stderr for every `--format`), the `VALUES LEFT IN CLEARTEXT` block, the redaction `refusing to write` warning (path **and** reason, since the reason quotes an embedded part's name), `--preprocess-only`'s `=== FILE: ===` header, and the two verbose emitters. Those last two are the instructive ones: `Match found in` escaped in the `NoColor` arm and printed **raw** in the coloured arm, so `--verbose` leaked on the **default** invocation and was clean only if the operator passed `--no-color` — and the suppressed-match emitter printed raw in **both** arms. Both now derive one sanitized value before branching. The test that should have caught it hardcoded `NoColor: true`, testing the arm that already worked; it now runs both. Column alignment is preserved by sanitizing **before** the width is measured, since each escaped byte adds three characters. Verified end to end: **13 combinations across 7 formats and 6 flag settings, 0 raw control bytes on either stream**; 4 mutations all caught. Closes [#544](https://github.com/awslabs/ferret-scan/issues/544).
- **cli, config (`--confidence`):** a value the parser does not understand is now **refused** instead of silently producing a filter that matches nothing. Every unrecognised token was dropped by a `switch` with no `default`, so the filter had all three levels false and the report came back **empty while the same document's stats block reported findings**. Measured on a file holding three: `--confidence nonsense` and `--confidence hi` each returned `results: []` with `total_findings: 3`, at exit 0. A document that contradicts itself is worse than either answer — a CI job reading `results` saw a clean tree while one reading `stats` saw three findings, and the text formatter printed "No matches found at the specified confidence levels", which reads as a statement about the file. `--confidence hi` is an ordinary typo. ([#683](https://github.com/awslabs/ferret-scan/issues/683))

  **Three of the broken spellings were the DOCUMENTED value.** The `all` wildcard was compared with `==` against the raw string while the token loop lowercased and trimmed, so `ALL`, `All` and `" all "` each selected **nothing**, and `all,high` silently meant *high only*. The help text has always said `high,medium,low,all`. Normalisation now applies to every token including the wildcard, and `all` is accepted anywhere in a list.

  **The config file and the flag no longer disagree.** `internal/config` already validated `confidence_levels` — but through `validateEnumField`, whose wildcard check has the same case-sensitivity, so a config file saying `confidence_levels: ALL` was **rejected** while `--confidence ALL` was accepted, and the same held for `All`, `" all "`, `all,high` and even `HIGH`. A user moving a working command line into a config file got a validation error for a value the tool itself accepts. Confidence levels now have their own validator rather than sharing one with `checks`, because the two domains have opposite case rules: check names are canonical UPPERCASE identifiers (`SSN`, `EMAIL`) while confidence levels have always been case-insensitive.

  The web UI's `/scan` handler takes this value as a **request parameter** and passed it through unchecked, so an unrecognised token produced a response whose `results` array was empty while its own stats reported findings — the UI would show a clean scan of a document that is not clean. It now refuses the request and says which values exist.

  Modelled on `--checks`, where an unrecognised name is already a hard error for the same reason: failing open there ran **zero** validators and reported clean. **Redaction is not affected, and that was measured rather than assumed** — the redactor consumes the unfiltered match set, so the parent binary given `--confidence nonsense` reported `results: []` while still writing a fully redacted file, and the `--stdin --enable-redaction` gateway likewise emitted correctly redacted bytes. The damage is confined to the report, which is precisely what a reviewer, a CI job and the web UI read. A separator-only value such as `","` resolves to *all* rather than nothing, deliberately: unknown tokens have already errored by that point, so the only way to select nothing is that no level was named, and reporting more than asked costs review noise while reporting nothing hides findings.

  **The gate is agreement, not a second list.** `TestConfidenceSpellingsAgreeWithTheScanner` feeds one 22-spelling table to both the config schema and the scanner's parser and requires the same verdict from each, with a companion test asserting the table holds at least five accepted and five rejected values so the agreement cannot hold vacuously. `internal/config` cannot import `internal/core` — core imports config — so agreement is asserted rather than shared, the same arrangement the existing check-name and formatter guards in that file use. At the CLI level, a self-contradiction test asserts the report never claims findings it does not show while every level is selected; all three of its groups fail on the parent commit.

- **office:** an embedded part whose reported value is spelled with an XML character reference is no longer judged clean and skipped. The admission gate asks "does this part hold a reported value" with a raw byte search, so a part spelling the value differently from the way it was reported looked empty — and because the gate treats "nothing found" as permission to SKIP the part, that blindness was a leak rather than a missed optimisation. Measured on a `.docx` carrying `word/embeddings/inner.docx` whose `document.xml` held `Patient SSN 449-87-410&#48;` (the final `0` as a decimal reference): reported as one SSN finding, then skipped, and Python `ElementTree` read `449-87-4100` straight out of the "redacted" file at **exit 0 with no warning**. Both controls redacted correctly — the same value spelled plainly in the same embedded part, and the same escaped value at TOP level — which is what localises the defect to the gate: `rewritePartText` already matches character data on its DECODED form and re-emits it escaped, so the redactor was always capable. The fix therefore yields **full redaction, not a refusal**: the inner text node becomes `Patient SSN ***-**-4100`, the character reference is gone, and both zips and every XML part still parse. The gate now searches the part's bytes AND the same bytes with references resolved, because enumerating spellings cannot work — `&` introduces character references, so any character at any offset can be respelled in decimal or hex with arbitrary leading zeros, and `449-87-410&#48;`, `&#52;49-87-4100` and `449&#45;87&#45;4100` are all the same SSN. `embedded.XMLEscapeVariants` still contributes the five predefined entities, covering the opposite direction where a value is REPORTED in escaped form. The decoder moved to a new stdlib-only leaf, `internal/xmlref`, because a second caller now needs the identical answer and two copies of a codec that decides whether a value is PRESENT is how the two halves drift apart — `internal/redactors/tagmeta` switched to it, so there is one implementation. Cost: one decode per part rather than per value, so the work stays linear in part size, and `xmlref.Decode` returns its input unchanged **without copying** when there is no `&` at all — the overwhelming majority of embedded parts, since most are binary. Dispatch is lossy (the image redactor re-encodes and strips metadata), so the widened gate is tested in both directions: a part full of legal references but holding no spelling of the value is still skipped. Closes [#475](https://github.com/awslabs/ferret-scan/issues/475).
- **office:** the embedded-part extraction budget is now bounded over a whole file's traversal, not per container, and an embedded part that FAILS to process is disclosed instead of vanishing. Two defects in the same loop, both silent.
  **The budget (#474).** `embedded.BudgetBytes` was documented as bounding 200MB of embedded bytes, and it did — per container. Every child was materialised as its own temp file and re-entered extraction, drawing a fresh 200MB allowance, so the aggregate scaled with **container count**: `MaxDepth` bounded the depth factor and nothing bounded fan-out. Measured on `.docx` fixtures built from a real document, bytes written to temp during one scan: 4 levels of nesting, 198KB in → **180MB**; 16 sibling containers, 642KB in → **713MB**; 64 siblings, 2.4MB in → **2,733MB**, a 1,096x write amplification, all at exit 0 with `--fail-on-incomplete` also exiting 0 and nothing on stderr. A single container already refused and disclosed correctly, so only the aggregate was unbounded — the "declared size bounds declared size" shape one level up, where every individual check passes and the checks compose to nothing. `--max-live-bytes` did not bound it either, being a cap on extracted content held in memory rather than on temp files. New `embedded.Budget` is created once per **top-level file**, inherited by every descendant, and released when that file finishes; it hangs off the same per-in-flight-file map on `FileRouter` that already carries `embeddedDepth`, so nothing threads through the `Preprocessor` interface. Per-file rather than process-wide **on purpose**: files are scanned by a parallel worker pool, so a shared counter would make which parts get examined depend on worker interleaving, and a bomb early in a directory would silence later files. After: 135MB / 180MB / **141MB** — flat rather than linear, and under `BudgetBytes`. Two details decide whether it works. It is reserved on a part's **declared** size before any bytes are written and trued up to the real length afterwards, because charging after the copy bounds what is *scanned* and not what is *written* — measured with the charge post-copy, 12 of the 16 fan-out parts were correctly refused and disclosed and all 16 had already written their 45MB, 659MB of disk with the bound working exactly as designed. And the io.Discard metadata loop is deliberately **exempt**: it materialises nothing, and charging it too put the aggregate at exactly 2x the bytes ever written, which would refuse parts that loop had already counted into `EmbeddedMediaCount` and the `EmbeddedMedia_N_*` properties — text the validators scan, so it would change **detection**, not just cost. `MaxDepth` is now also consulted **before** parts are materialised rather than only in the router afterwards, where the deepest level's bytes were written and immediately discarded. **Detection is unchanged**: identical findings on every fixture (2,470 = 2,470 on the 64-child bomb, because the refusals fall on bomb padding rather than content), and across **381 real Office documents** — 147 carrying embedded parts, 2,625 parts materialised, 360MB inflated — both binaries report the same **6,844** findings with zero refusals and no timing change (9.2s vs 9.3s).
  **The disclosure (#404).** The success arm `if perr == nil && processed != nil && processed.Success` had no `else`, so an embedded part that reached the router and failed fell off the loop with nothing recorded. A real `.docx` carrying one corrupt embedded part was **byte-for-byte the same report as a document carrying no embedded part at all** — same 38 findings, exit 0, exit 0 again under `--fail-on-incomplete`, not one byte of disclosure — while the part survived into the "redacted" output with its cleartext intact. Now `embedded item "attach.docx" was not examined: it could not be processed`, which raises `--fail-on-incomplete` to **3**; both negative controls (no embedded part, and a valid one) are untouched at rc 0. The underlying error is deliberately **not** interpolated: its text is `all preprocessors failed for file: /var/folders/.../office_embedded_4107861223.docx`, a temp path whose random suffix would inject fresh nondeterminism into stderr, every machine format and any golden file. Identical disclosures are collapsed with a count (`... (x60)`) because a traversal budget lets many sibling containers refuse for the same reason — before collapsing, the 64-child fixture produced one **12,000-character** warning line that was the same 200 characters sixty times over; it is now 252. Also removed: `extractEmbeddedImages` returned an `error` it could never produce (one `return nil` in the body), so the caller's `if err != nil` arm was unreachable — and had it ever run it wrote the diagnostic into `metadata.Properties`, which is rendered wholesale into the text the validators scan, manufacturing findings from the error string. Closes [#474](https://github.com/awslabs/ferret-scan/issues/474) and [#404](https://github.com/awslabs/ferret-scan/issues/404).
- **medicalid:** report an MRN whose label is a CSV column header. `medicalid` had a column-header arm for the INSURANCE scan and none for the MRN scan, both in the same file and both added by the same change — so a tabular export whose header names a medical record number reported **nothing**, while the identical layout naming an insurance member ID reported normally. Measured on the parent: `patient,medical record number,order number` / `Smith,5729183,1234567` gave **0 findings**, a bare `mrn` header also 0, while the same value written inline as `medical_record_number: 5729183` gave 1 at HIGH. The value is a bare 6-10 digit run, so with no context on its own line the MRN regex never ran — and an unreported identifier is never handed to the redactor either, so it stayed cleartext in a file the scan exits 0 on. Demonstrated end to end: the parent writes **no redacted output at all** for such a file (nothing found, nothing to redact), while this branch removes both MRNs under all three strategies and leaves the neighbouring order number intact. The MRN gate now consults the header row for ADMISSION and each candidate's OWN column for the decision, mirroring the insurance arm exactly. That split is the whole precision story: admission is per row and deliberately permissive, because a row cannot be scanned column-by-column before its candidates are found, so the per-column gate in `evaluateMRN` is what stops one medical column turning its neighbours into findings — an `order number` / `invoice number` / `tracking number` / `zip code` / `year` / `ssn` / `fax number` column beside a `medical record number` column reports nothing. The base score is 15, which clamps to a reported LOW rather than being dropped, so that gate is load-bearing rather than decorative. Header keywords only ever ADD context; there is deliberately no "this header contradicts" arm, since suppressing a medical identifier on the strength of a column name would be suppression chosen by whoever wrote the file. Column names are matched as real systems write them, verified against published schemas rather than invented spellings: `PATIENT` (Synthea's own `CSVExporter`), `PAT_MRN_ID` (Epic Clarity), `MRN` (Cerner Millennium), `patient_identifier`. The OMOP CDM's `person_id` is deliberately **not** matched — a generic surrogate key of that name appears in countless non-clinical schemas, and `hasMedicalContext` already records the position that a bare generic identifier must not decide that a line is a medical setting. The admission predicate is also hoisted to once per document rather than per row, since whether any header is medical cannot change between lines; a 40-column, 16,000-row table with its medical header removed runs in 2.33s against the parent's 2.35s, so a document this arm does not apply to pays nothing. Closes [#436](https://github.com/awslabs/ferret-scan/issues/436).
- **audio:** a FLAC block or field that declares more than it holds is now read to what exists and DISCLOSED, instead of being discarded in silence. [#476](https://github.com/awslabs/ferret-scan/issues/476) correctly removed an allocation bomb by clamping the block read to the bytes the file holds, and that clamp stays — but it exposed two behaviours behind it. **(1) A cleartext leak.** `parseVorbisComments` discarded any field whose declared length ran past the buffer, and every LATER field with it, because the bound was a `break`. Before the clamp the buffer was sized to the *declared* length with a zeroed tail, so the bound passed — for the wrong reason, by comparing against invented zeroes — and the partial field reached the validators. Measured on a real libFLAC encode (ffmpeg, from `/System/Library/Sounds/Submarine.aiff`) with `PADDING` dropped so `VORBIS_COMMENT` is genuinely last, then truncated five bytes past an SSN: **before #476 `PERSON_NAME` + `SSN` with 0 cleartext SSN in the redacted copy; after #476 `PERSON_NAME` only with 1 cleartext SSN**. The untruncated file reports 2 findings on both, and exiftool, ffprobe and ffmpeg all read it cleanly, so the difference is specifically the truncation. The value is complete in the bytes that ARE present — only the padding after it is missing — so the fix is the same principle #476 applied one layer up: clamp to what exists, and use it. **(2) A lost disclosure.** The old read returned `io.EOF` when *zero* bytes were available, which propagated out as a parse failure and produced `cannot parse` at rc 3; clamping returns a short buffer and no error, so a 46-byte file whose `VORBIS_COMMENT` payload is entirely absent, and the 8-byte #457 bomb itself, both went from **rc 3 to a silent rc 0**. Declared-vs-present is now checked at the BLOCK level too, because the field-level check structurally cannot see a payload that is entirely absent (the parser returns on its short-buffer guard first) and because the block check also covers `STREAMINFO`. The vendor string is a third over-declaring site and is disclosed as well. Two distinct warnings, because the remedies differ: a short *block* means the file is truncated or corrupt, a short *field* means one tag is unreliable. Both go through `ExtractionWarning`, the channel the WAV path already uses for its exact sibling ([#423](https://github.com/awslabs/ferret-scan/issues/423)), and both are payload-free (BSC4) — they name the spec's block type, never the document's field keyword or value. Net result is better than either binary: on the truncated-field fixture even pre-#476 reported at rc 0 with no disclosure, and this now gives rc 3 with the value recovered. A compliant FLAC still carries no warning. Closes [#493](https://github.com/awslabs/ferret-scan/issues/493).
- **ipaddress, tabular:** a column header spelled in camelCase no longer decides whether a genuine address is HIGH, and the ambiguity ceiling is now published whenever it applies. Two defects found by verifying the v2.4.3 merges against the built binary. **(#548)** Headers are stored lower-cased, and lower-casing runs BEFORE any word splitting — so `sourceIPAddress` collapsed to `sourceipaddress`, one unbroken token that no whole-word keyword lookup can see into. Measured on a 3-row CSV of genuine public AWS addresses differing only in the header: `Source IP address` and `source_ip_address` gave **3 findings at `--confidence high`**, `sourceIPAddress` and `SourceIpAddress` gave **0**. Real CloudTrail writes the spaced form; anything derived from the JSON field name writes the camel form. `tabular.NormalizeHeader` now splits camel and Pascal case **before** lower-casing, including the acronym case (`IPAddress` → `IP Address`, not `I P Address`). Fixed in `internal/tabular` rather than in one validator because **all six** header-reading validators do whole-word lookups and all six were equally blind. It is provably inert on any header that already carries separators — asserted, since that is what bounds a change to shared infrastructure. **(#545)** The `confidence_ceiling` was published only when the cap had already fired (`ambiguousShape && confidence >= 90`), so an ambiguous value scoring below 90 got no bound — and the dual-path bridge adds a document-level adjustment after the validator returns, leaving nothing to clamp. Eligibility is now separate from application: the ceiling describes the value's CLASS, not its current score. **Blast radius, measured:** across 17 real CSV/TSV files on this host whose header row contains a camelCase transition, **23,838 findings before and 23,838 after, zero band shifts** — the normalisation only ever finds more of the vocabulary, and only where a keyword was actually hidden. `parcelId`, `recordId`, `meterNumber`, `buildVersion` and friends still cap correctly, so it manufactures no signal. 4 mutations, all caught, one of them by #513's own pre-existing ceiling test. Closes [#545](https://github.com/awslabs/ferret-scan/issues/545) and [#548](https://github.com/awslabs/ferret-scan/issues/548).
- **office (part coverage):** a value carried in an OOXML part that nothing enumerated is no longer invisible to both halves of the tool. The headline case, and the sixth instance of one class: relationship parts are named `*.rels`, not `*.xml`, so a **hyperlink target** — `Target="mailto:…"`, or an internal URL with an identifier in its query string — failed the `.xml` gate in the redactor, in the residue guard that exists to catch exactly this, and in `partsHoldingRunJoined`, where the `.rels` allowance was live in the name filter and **dead in practice** because `partSpans` reads character data and a `.rels` part has none. A guard sharing the blind spot of the code it polices cannot fail. Measured on a LibreOffice-authored `.docx` with no surgery: the planted address and identifier were reported by nothing, written to the "redacted" copy verbatim at rc 0 — silent even under `--fail-on-incomplete` — and converting that copy back to HTML recovered **two live, clickable `href`s** still carrying them. Now 0. ([#670](https://github.com/awslabs/ferret-scan/issues/670))

  **Detection.** `word/comments.xml`, `word/footnotes.xml` and `word/endnotes.xml` — present in 18%, 48% and 45% of 330 real `.docx` — were read by nothing, as were `xl/comments*.xml`, `xl/threadedComments/`, `xl/persons/` and every external relationship target. All are now extracted. Over 422 real containers: **+433 findings, 0 lost**, against a same-binary noise floor of 0, moving the HIGH band from 1,049 to 1,430; the new values are dominated by real names and corporate email addresses, and include a live-format `AWS_ACCESS_KEY` at confidence 100 that previously shipped in cleartext. Header and footer parts were already covered, which is precisely why the omission stayed invisible — the frame of reference was "running text is covered".

  **Removal.** Rewriting ran by two routes with different part scopes, and the broad one only ran when the narrow one found nothing: the located route takes parts from `textPositions` (gated by an allowlist), while `recordSplitRunValue` searches every zip member. So coverage depended on whether a value happened to be locatable, and the consequence was **backwards** — an SSN in a `.pptx`'s speaker notes alone redacted cleanly, while the *same* SSN in the slide **and** its notes was located in the slide, never triggered the broad search, and made the whole presentation un-redactable. A name on a slide and again in its speaker notes is ordinary. `recordCoverageForRemainingParts` now asks each text-bearing part once, after every match is resolved, whether it still holds a reported value — one `strings.Replacer` trie pass per part, so the cost does not grow with the value count, the same two-stage shape the residue guard already uses for the same measured reason.

  **Inverted, not extended.** Part selection and the residue guard stop enumerating what to include and instead exempt what is provably binary. The exempt list is measured, not imagined: every member of 403 real containers was enumerated, and two of the non-XML types turned out to be **text** that no previous predicate reached — `.svg` (407 members) and `.vml` (12). Widening the residue guard's name filter carries no new risk because it is content-gated: a part that does not tokenize as XML is skipped on its bytes. The element-level gate is inverted the same way, excluding only the base64 families (`blob`, `oblob`, `storage`, `stream`, `cf`, `binData`, `binary-data`), where a same-length replacement would produce invalid base64 and a refusal is the honest outcome — a constraint an existing test caught this change violating twice.

  **The gate.** `TestOfficePartRedactionContract` is one row per part asserting the full contract: the value is reported, is absent from every member of the output read **decompressed**, and the document still parses. **8 of its 14 rows fail on the parent commit**, and the 6 that pass are exactly the controls, which is what proves the fixtures rather than the tool are sound. This gate is needed because the golden corpus contains **zero** Office containers, so it is structurally blind to this class — which is how five earlier instances shipped.

  **Measured and rejected:** scanning `customXml/item*.xml` (207 of 402 files) was implemented and backed out. It added 403 findings that were false positives essentially throughout — zero-padded record ids read as `PHONE` (`0011874.`, `00125.37`), sequential ids as `DRIVERS_LICENSE`, and `Hong Kong` / `Saudi Arabia` / `Amazon Web Services` as `PERSON_NAME` at 93-100, i.e. in the band a reviewer reads. The part is a schema dump of bare identifiers, so every context-weighing validator has nothing to weigh. An earlier estimate from dumping its character data to a `.txt` and scanning *that* looked like a clear win and was wrong. `word/settings.xml`, `styles.xml`, `theme1.xml` and `fontTable.xml` are likewise not scanned: they yielded **zero** findings across the same 403 containers. All remain covered for removal.
- **audio:** clamp a declared box/block length to the bytes the file actually holds before allocating. Every length in these containers is read out of the file, so it is producer-chosen, and the only previous guard on the `.m4a` `mvhd` size was a floor (`size < 24`) — a **52-byte** `.m4a` declaring `0xFFFFFFFF` allocated 4096MB, and an **8-byte** `.flac` whose first metadata block declared `0xFFFFFF` allocated 16MB. End to end, a directory of six such `.m4a` files plus one real recording (220KB of input) reached 4.03GB of peak RSS in 2.57s; now 0.03GB in 0.74s. Note for anyone reproducing this class: a SINGLE bomb shows almost nothing, because Go does not zero a span taken fresh from the OS, so 4GB is reserved and never written — the pages only become resident once the runtime reuses a dirty span and must zero it. Also fixes a correctness defect in the same code: the buffer was sized to the declaration and a short read tolerated, so an `mvhd` claiming more than the file holds parsed its zeroed tail as a real creation date and duration. Field access is now bounded by the bytes actually read. Verified on 600 real audio files (548 `.m4a`, 50 `.wav`, 2 `.mp3`): report output byte-identical, 17 findings, 0 empty outputs. Closes [#457](https://github.com/awslabs/ferret-scan/issues/457).
- **perfguard:** the growth guard now picks a clock that can RESOLVE the workload rather than one that merely clears a floor. windows-latest advances its CPU clock in 15.625ms steps, so a single-tick reading cleared `MinMeasurableCPU` (2ms), the CPU clock was chosen, and `Growth.Ticks` then correctly refused to divide a 1-tick base — measured on one run, **15 of the 18** O(n^2) targets asserted nothing while every one of the 15 had a wall base of 4.26ms-102.6ms (6 to 288 wall ticks). Recomputed on the wall clock those 18 targets read 3.28x-4.72x, mean 4.08x against the 8.0 bound, so the finer clock is both usable and tighter than the quantised CPU readings it replaces (which ranged 1.00x-6.00x). This package's own ratio tests now size their fixture from the measured clock and gate on `Ticks` like every other guard in the repo, ending a windows flake in `TestTheRatioUsesMinimumsNotTheFirstReading` that reported "1.00x" when base and big quantised onto the same tick.
- **rtf:** extract an RTF's prose instead of its markup, so a value a producer split across formatting runs is no longer silently missed. An `.rtf` is ASCII markup, so the byte-sniffing plaintext path claimed it and handed the whole document — control words included — to every validator. Unlike the SVG case this is not a flood of false positives but **silent misses**, which by the sink rule is worse: only reported findings reach the redactor, so a value nobody reported stays cleartext in a file the operator was told was clean. **The cause is real producer output.** macOS `textutil` — the engine behind TextEdit and Pages — writes a bolded fragment as a new formatting run, so `452-11-9384` reaches the validators as `452-11-\f1\b 9384` and no SSN pattern can match across a control word. Measured at `f91ad60` against identical content as `.txt`: a **bold** `textutil` RTF reported **0 findings against the twin's 3**; an entirely **unformatted** `textutil` RTF reported 3 against 4, because the trailing `\` line-break escape alone suffices; a hand-written plain RTF reported 1 against 2; and hex-escaped punctuation (`452\'2d11\'2d9384`) reported **0 against 2**, since the bytes reaching the validators contained no hyphens at all. Throughout, the file was reported `files_processed: 1, files_skipped: 0` and `--fail-on-incomplete` exited **0**, so nothing signalled a miss. `.rtf` now routes to a dedicated `internal/preprocessors/text-extractors/text-extract-rtftextlib`, keyed on the `{\rtf` signature in the BYTES rather than on the extension, which is the issue's own "Hazard 1". It emits only character data from document destinations — an **allowlist**, as with SVG — decoding `\'hh` and `\uN` escapes (discarding the ANSI fallback byte rather than doubling the character), and never emits `\*\pict`, `\object`/`\objdata`, `\fonttbl`, `\colortbl`, `\stylesheet`, `\listtable`, `\info`, `\generator` or any `{\*\…}` ignorable group. **The two halves pull in opposite directions and both are pinned by test:** a word meaning "same run, different formatting" (`\b`, `\f1`) is DROPPED, which is what reassembles the split value, while one meaning "new paragraph, cell or line" (`\par`, `\cell`, `\row`) emits a SEPARATOR — deleting those instead would fuse two adjacent table cells into a value that appears nowhere in the document. **Verified on every real `.rtf` on a macOS install** — all **60**, Apple licence agreements under `/System` and `/Library` spanning Latin, Hebrew, Arabic, Japanese and Chinese locales: **105 more `INTELLECTUAL_PROPERTY` and 26 more `PERSON_NAME` findings**, all genuine licence text the old path was mangling, and **9 fewer `PERSON_NAME`** — every one a false positive (`NEM MIN`, `EI LUO`) the old path produced by mis-decoding non-Latin escapes. No real finding was lost. Extraction is linear (a 4x input allocates **3.97x**, asserted in allocated bytes rather than on a clock), input over 64MB is refused with an error rather than truncated, and a file named `.rtf` whose bytes are not RTF falls back to a raw-bytes scan rather than returning empty text, which would read as a false all-clear. **Redaction rewrites the FILE, not the extracted prose,** which is the same rule `internal/redactors/svg` established and the failure was measured the same way: the worker pool prefers a redactor's `RedactContent` (the extracted text) over `RedactDocument` (the file), so routed to the plaintext redactor a 115-byte RTF's "redacted" output was two lines of prose with **no `{\rtf` header, no font table and no control words**, and `textutil -convert txt` read **0 bytes** of text back out of it where it read 54 from the same file redacted by the older path — an operator redacting a directory of RTFs would have silently converted every one to plain text. So `.rtf` gets its own `internal/redactors/rtf`, which deliberately does not implement `RedactContent`, and a redacted RTF is still an RTF (`textutil` reads the surrounding prose back). **A value the producer SPLIT across runs is reported but cannot yet be redacted, and that is disclosed rather than hidden:** the reassembled value occurs nowhere literally in the file, so a byte substitution finds nothing, and a residue check at the sink — run against the DECODED rendering as well as the raw bytes — refuses to write the file, naming only the finding TYPES and never the values (BSC4). Measured on the `textutil` bold fixture: 3 findings still reported, `files_not_redacted: 1`, `values_not_redacted: 3`, a warning on stderr, and `--fail-on-incomplete` exits **3**, against 0 findings and exit 0 before this change. Span-mapped redaction of split values is tracked as [#593](https://github.com/awslabs/ferret-scan/issues/593). **Two of the issue's claims are corrected rather than inherited:** `.rtf` was never "reported as an unsupported type at exit 0" — it was scanned, wrongly, which makes this an extraction bug and not a registration gap — and its "Hazard 2" claim that the plaintext path already turns `\pict` hex into findings does not reproduce: a 302KB RTF holding a 300KB hex `\pict` yields exactly 1 finding, the planted SSN, and 0 false positives. The hazard is real for *this* reader if it did not skip the destination, which is why it does — and both the `{\*\shppict{\pict …}}` and bare `{\pict …}` forms are covered, because they are dropped by different code and a test using only the first passed even with `pict` removed from the skip list. Closes [#421](https://github.com/awslabs/ferret-scan/issues/421).
- **office redaction:** a value split across adjacent `<w:t>` runs inside an **embedded** `.docx` is no longer written out in cleartext. The residue gate that decides whether an embedded part is redacted searched the child's bytes **contiguously** — raw, and with XML character references resolved — and a value spelled across two runs (`<w:t>456-78</w:t><w:t>-1234</w:t>`) occurs in neither view, because `</w:t><w:t>` sits between its halves. The scanner's extractor strips tags and inserts nothing between runs, so that value **is** reported at confidence 100; this gate then found nothing and `continue`d **without recording anything**, so the container was written as if the part were clean. Measured on `main`: one finding at 100, both halves recoverable from the "redacted" file with no mask, at **rc=0 even with `--fail-on-incomplete`**, and not one word of diagnostic — while the identical value *unsplit* redacted correctly, and the identical split at **depth 1** was already a disclosed refusal. So nesting was converting a disclosed refusal into a silent leak, which is the outcome this project ranks worst. A **third view** — the run-joined `runText` rendering `decodedPartText` already builds for the depth-1 residue guard, reused rather than reimplemented so the two cannot drift — makes the split value visible, and the container is now refused with the chain named: `word/embeddings/inner.docx (… 1 reported value(s) still present …)` at rc=3. This is the same failure family as the `&#48;` character-reference spelling that the second view was added for, and the gate's own comment already said why blindness here is a leak rather than a missed optimisation: the caller treats "nothing found" as permission to skip. The value is still not *rewritten* across runs — that needs a source span map (#627) — so the end state is an honest refusal rather than a silent leak. Gated on a cheap XML sniff, because `decodedPartText` pre-sizes builders at half the part length before it can discover a part is a PNG; measured cost against the parent binary on containers of 25–200 embedded XML parts: 95/132/214/324 ms vs 92/132/201/330 ms, i.e. no measurable change. Closes #652.
- **redaction:** a container carrying an embedded part that is not a readable archive is no longer written as "redacted" with that part copied through verbatim. Measured on a real `.docx` carrying `word/embeddings/attach.docx` whose bytes begin with the zip magic and are not an openable archive — a truncated or corrupt attachment — the output was written at **rc 0** with the part, and its cleartext SSN, bit-for-bit intact, on all three strategies.
- **office redaction:** a value split across adjacent `<w:t>` runs is now **redacted** rather than costing the whole file. Two views of the same document disagreed: the scanner's extractor strips tags and joins runs with nothing, so it reads `456-78-1234` and reports it at confidence 100, while the redactor's own `extractTextFromXML` trims each character-data token and writes a **space** between text elements, so it reads `456-78 -1234` and `locateMatch` could never find the value. The residue guard then refused the file — honest, but it also denied redaction to every *other* value in it, so one split value cost the entire document. A run-joined **span map** now maps each character-data token's place in the concatenated text back to its bytes on disk, so a match crossing a run boundary is rewritten in the tokens that hold it. Whole tokens are re-escaped rather than spliced by offset, which is the existing convention (`rewritePartText` already does exactly this) and is what makes the escaped case safe: for `<w:t>Smith &amp;amp; Co SSN: 456-7&amp;#56;</w:t>` the token is 30 source bytes against 22 decoded, and the RTF span map's rule of taking a non-1:1 span whole would have deleted `Smith &amp; Co SSN: ` along with the value — verified that the surrounding text and the ampersand survive. The rewrite is confined to the families `isTextElement` already allows, so a value in a `vt:blob` is still refused rather than rewritten into invalid base64. Cost, measured against the parent binary: **+4.6%** on 2,000 contiguous values where nothing is split (the pass bails before tokenising when no value was reported as split), and **+18.7%** on 2,000 values that are *all* split — where 1,996 values are now masked instead of the whole file being refused. Closes #627.
- **scan, gitlab-sast, redaction:** a file whose NAME contains `..` is now scanned, and the refusals that remain are disclosed. `strings.Contains(inputPath, "..")` was a SUBSTRING test where a path-SEGMENT test was meant, so `report..final.txt`, `2024..2025.csv` and any name a tool writes as `name..ext` were refused as path traversal. **Three things made it worse than a refusal.** The direct scan printed only `No files to process` and exited **0**; `--fail-on-incomplete` also returned **0**, so the flag whose entire purpose is to make incomplete coverage fail did not fire; and in a directory scan the accounting was **false** — `total_files: 1, files_processed: 1, files_skipped: 0` for a directory of two files, so a consumer reading `files_skipped: 0` concluded coverage was complete. Only reported findings reach the redactor, so the SSN in that file stayed in cleartext with a success exit code and nothing saying so. Measured after: 2 findings, `total_files: 2`, and **two** redacted artifacts where there was one. **The issue named 5 sibling sites; there were 8.** Six input-side gates are now segment tests and the refusals that remain are entries in the existing coverage ledger (so they reach `files_not_examined`, the NOT FULLY EXAMINED report and **exit 3** — measured `rc 0` -> `rc 3` for `../../etc/passwd`); two of the eight were dead by construction and are deleted; and the two `--output` sites **keep** their refusal, because refusing where the tool WRITES loses no coverage and is already loud at exit 1, where the input refusals printed nothing at exit 0. A genuine climb is still refused everywhere, asserted in both directions. **Two further defects the fix exposed, both fixed here.** `internal/redactors/output_manager.go` rewrote every `..` to `parent` rather than every `..` SEGMENT, so `report..final.txt` and `reportparentfinal.txt` mirrored onto one output path and one redacted file clobbered the other — measured, 2 findings reported but only ONE artifact written. And the **gitlab-sast formatter silently dropped** any finding whose filename contained `..`: on two byte-identical files differing only in name, `json` reported 2 and `sarif` 2 while `gitlab-sast` reported **1 with `"status": "success"` and nothing on stderr**, because its loop `continue`s past a failing vulnerability and logs it only under `--verbose`. A GitLab gate read a successful security report with a real SSN missing from it. All three formats now agree. A separate consumer-facing question is left open and filed: a partial gitlab-sast report is still labelled `success`. Closes [#562](https://github.com/awslabs/ferret-scan/issues/562).
- **tests (validators):** a live-heap guard for finding retention, and a **measured correction** to what drives peak RSS at scale ([#467](https://github.com/awslabs/ferret-scan/issues/467) acceptance criterion 3). Test-only, no behaviour change. #467 asks for "a regression guard measuring RSS (or live heap) against finding count, with a findings floor", and it had to come first: the issue lists four candidate fixes and none of them is verifiable without a number to move. **Building it changed the diagnosis.** #467 reports ~4.4–5.1 KB retained per finding and treats that as the cause of the peak. Measured end to end at HEAD — a heap profile taken inside `cmd/main.go` where `allMatches` is fully populated — retention is **2,056–2,111 B per finding**, while **total allocation is a near-constant 24.8 KB per finding, twelve times what stays live**; at 32,000 findings the runtime held `HeapSys=389 MB` with `HeapIdle=320 MB`, so **82% of the heap was idle spans not yet returned to the OS**. Peak RSS is therefore set by churn, not retention, and a fix aimed only at retention can remove at most a twelfth of it. That is worth knowing before choosing among the four directions. Per-layer retention, three runs each, spread under 2%: **the findings themselves 634–670 B/finding, the formatter's confidence-filtered copy 275–295 B/finding, the JSON representation 496–502 B/finding** — so #467's "second full struct copy" is **278 B/finding: 13% of retention and 2.8% of peak RSS**, real but a twentieth of what the headline implies, and the JSON representation beside it is **1.8x larger**. Four representations are live at once, not two. The guard asserts three separate per-layer budgets rather than one total, because a single number goes vacuous the moment one layer shrinks while another grows, and these layers change for different reasons. It measures live heap after an explicit GC rather than RSS deliberately: RSS on this workload is a function of `GOGC`, of how promptly spans are returned and of the OS, and this repo has twice been burned by ceilings that flaked on a runner nobody had measured (#509, #546) — the layered statistic reproduced to within 2%. Non-vacuity is layered too: a 1,000-finding floor, a check that the confidence filter dropped nothing (or the budget would be charged for a smaller set than it divides by), and an assertion that `ContextInsights` still carries semantic categories — without which the bridge takes its cheap no-context branch, every budget drops, and the guard would pass while measuring code #467 is not about. **Five mutations, five caught**, each confirmed to be a real assertion failure and not a build error, which two of them were on the first attempt. The fifth exists because the other four all tripped a *budget*, leaving the growth check unexercised: it is calibrated so both sizes stay under budget (695 and 1118 B/finding) and only the 1.61x ratio fires, since an assertion arm no mutation can reach is not a guard.
  **The chain, and why the write side was not at fault.** The SCAN could not parse the part either, so the value inside it was never REPORTED — the run's six findings all came from the outer document's metadata. Absent from the reported set, the value was absent from the residue scan's search list; the scan found nothing; and the admission gate reads "nothing found" as "holds none of the reported values" and skips the part. That reading rests on a premise stated in `AdmittedExts`' own doc comment — *"OOXML — deflated, but the scan inflates archive members"* — and an unopenable archive breaks it silently. This is the sink rule at one remove: a detection miss IS the leak, and #404's disclosure (`embedded item "attach.docx" was not examined`) was already firing with nothing on the write side able to act on it.
  New `embedded.ContentInspectable(name, content)` answers from the BYTES what `ResidueInspectable` answers from the name, and the office gate now uses it. An unopenable zip-backed part takes the **opaque** path that PDF already takes — always dispatched, and the container refused rather than written if no redactor can rewrite it. Scoped to `.docx`/`.xlsx`/`.pptx`: images, audio and legacy OLE store their text uncompressed, so a flat byte scan is sound for them whatever their bytes look like, and an undecodable `.jpg` must not refuse its container.
  Dispatching rather than refusing at the gate is deliberate and an earlier revision of this change got it wrong: refusing early threw away a capability that exists — a part holding its value in the clear can still be rewritten — and broke `TestEveryAdmittedChildIsDispatched`, whose `oleObject1.docx` fixture is exactly that. The refusal summary is also reworded from "still contain reported values" to "could not be shown free of reported values", because for this case nothing was ever reported from the part: the old wording was a true refusal under a false heading.
  **Blast radius, measured: zero.** Across 372 real Office files from this host, NOT ONE carries a zip-backed embedded part — so findings (6,501), outputs written (238) and refusals (134) are all identical between binaries. Because the corpus therefore cannot demonstrate the positive direction, purpose-built controls carry it: a readable embedded document holding nothing is still skipped and the container still written; one holding the value is still dispatched and redacted; an undecodable image still writes. Cost is 1.01x-1.05x wall clock across 25-200 embedded parts. Closes [#517](https://github.com/awslabs/ferret-scan/issues/517).
- **formatters:** stop a filename from the scanned tree erasing or fabricating report lines. A filename's bytes are chosen by whoever created the file — a contributor to a repository, an upload directory, an extracted archive — and the text and csv reports wrote them out raw. Measured across seven formats on three hostile names, the raw-control-byte sinks were exactly two: `text` and `csv` carried ESC=4 and CR=2 each, while `json`/`yaml`/`junit`/`sarif` carried none (they escape, and `encoding/xml` substitutes U+FFFD for 0x1B). What that buys an attacker, each reproduced end to end: a name containing `\x1b[2K\r` blanks its own finding row, so replayed through a CSI interpreter the report showed **2 finding rows while its own summary said "Findings: 3"** — a HIGH SSN finding gone from the operator's screen while still being counted; and a name containing `\n\nNo sensitive information found. Scan complete: 0 findings.` added that sentence to the report as its own line. Exit codes were never affected, so machine gates were not fooled; the damage was to the report a human trusts at a glance. New `shared.SanitizeDisplayText` escapes C0, DEL, C1 and invalid UTF-8 to a visible `\xNN` form at every display sink — the text formatter's filename column and its `--verbose` "Match found in" line, `escapeCSVField` (RFC 4180 quoting passes a control byte straight through, inside the quotes), and the gitlab-sast `**Location:**` line. It is an **allowlist** encoding rather than a denylist strip, per BSC1 Output Encoding, because a denylist of known-bad sequences is always incomplete — `\x1b[2K\r` and a bare `\n` do unrelated damage and neither would appear on a list drawn up for the other. Applied **unconditionally, not gated on `--no-color`**: these bytes are the attacker's, not ferret's styling. Invalid UTF-8 is escaped byte-faithfully rather than replaced with U+FFFD, so two files whose names differ only in an invalid byte stay distinguishable in the report. Ordinary names are untouched, including non-ASCII ones, and the clean path is allocation-free at 2.0 GB/s — the fast path was narrowed twice under benchmark, since treating any byte >= 0x80 as suspicious sent every `café` down the slow path, and stopping at the 0xC2 lead byte still caught `£ © ° µ ½`. The gitlab-sast fingerprint is deliberately left unsanitized so existing GitLab vulnerabilities keep their identity across the upgrade (verified byte-identical). Also fixes a markdown defect in the same sink: the code fences were hardcoded to three backticks, and CommonMark §4.5 closes a fenced block at the first run of **at least** the opening length — so a real SSH private key whose body carried a three-backtick line left the closing fence acting as an opener and **swallowed the Remediation section**; an even number of injected fences re-paired into balanced blocks and leaked the key body as prose instead, which is not safer, only less obvious. `shared.MarkdownFenceFor` now outruns its content. Recorded as TM-12 in `THREAT_MODEL.md`. Closes [#381](https://github.com/awslabs/ferret-scan/issues/381).

- **memory:** findings no longer pin the whole extracted buffer of the file they came from. Every string on a finding (`Text`, and the `FullLine`/`BeforeText`/`AfterText` context windows, plus content-derived metadata) was a Go substring of the file's entire extracted content, and a substring retains its parent's whole backing array — so one 16-byte finding kept that file's buffer alive until the process exited. `detector.DetachMatches`, called once at the scan convergence in `parallel.RunValidators`, replaces those strings with copies that share one allocation per line. Measured on 64 files of 2 MB with one EMAIL each (128 MB of input, 64 findings): peak RSS **248 MB → 109-146 MB**, which is the same band as scanning the identical bytes with **zero** findings (115-142 MB) — i.e. a scan that finds things now costs what a scan that finds nothing costs. Reported values are unchanged (byte-identical golden corpus, and suppression hashes are computed over values, so saved user rules keep matching). Two things this deliberately does not do: a document that is a single long line is left aliased, because there the copy would be as large as the buffer it frees; and it does not bound memory by finding COUNT, which is a separate retention term ([#337](https://github.com/awslabs/ferret-scan/issues/337) mechanism 2) in different files.
- **formatters, validators:** one unmarshalable metadata value no longer voids the ENTIRE report while exiting 0. `confidence_boost_percentage` was `(confidenceBoost / primaryMatch.Confidence) * 100` with no zero check, at `intellectualproperty/validator.go:2369` and `socialmedia/validator.go:4614`, so a consolidated finding whose primary match had confidence 0 produced `+Inf` (or `NaN` when the boost was 0 too). `encoding/json` refuses to marshal either and fails the **whole document**, not the field — and the JSON formatter then did `return fmt.Sprintf("Error formatting JSON: %v", err)`, handing the error text back as the DOCUMENT with no error returned. Measured on a real 892,246-byte file: **2,962,657 bytes and 2,633 findings became 52 bytes at rc 0**; over a 1,009-file directory, **57,786 findings became 52 bytes at rc 0**. A CI job doing `--format json > findings.json` saw an empty finding set and a green build. Exactly ONE field on ONE of those 2,633 findings was responsible.
  Three fixes, and the first two are independently sufficient — verified by applying each alone to the real file, both recovering all 2,633 findings. **The cause:** both divisions now go through a `boostPercentage` guard returning 0 for a zero base; the single-match arm 200 lines earlier already set this key to a literal `0.0`, so the safe value was already in the file and only the consolidated arm divided. **Defence in depth:** `shared.SanitizeMetadata` — whose job is already making metadata safe to serialize — now drops a value that cannot be marshalled at all, so a diagnostic percentage can never again cost the findings. **The severe half:** the JSON and YAML formatters now RETURN their marshal error instead of stringifying it into the output. The `Formatter` interface has always returned an error and `cmd/main.go` has always exited 1 on it; only these two functions declined to use the channel.
  Two things worth knowing. `--format yaml` was the diagnostic that identified the field, because `yaml.Marshal` renders a non-finite float happily as `.inf` — so this was JSON-only, and YAML's error branch has no reachable trigger today (a func makes it panic, a cycle makes it hang), which is stated in its test rather than papered over. And **SARIF was broken too**: on the same input it produced 0 bytes at rc 1, and now produces a report — a 1.5GB one, for the reasons [#521](https://github.com/awslabs/ferret-scan/issues/521) describes, which that issue has been updated to cover (`json` ×1, `gitlab-sast` ×254, `sarif` ×320 under `--show-match`).
  Also added: a **README `## Exit codes` section**, which `docs/configuration.md` has been linking to at `../README.md#exit-codes` while no such anchor existed. Closes [#520](https://github.com/awslabs/ferret-scan/issues/520).
- **suppressions (committed artifact):** every generated rule carried two extra digests in its
  metadata — `context_hash` and `match_text_hash` — each a **16-hex (64-bit) unsalted SHA-256** of the
  matched value and of its surrounding text, written into a file teams **commit to their repository**.
  Both are now gone from all four write sites.
  ([#673](https://github.com/awslabs/ferret-scan/issues/673))

  Sixty-four bits of digest do not protect a nine-digit value, because the search space that matters is
  the space of **values**, not the space of digests. Measured, single-threaded in Python: given the
  16-hex prefix for a US SSN the whole 10⁹ space falls in **367 seconds**; a date of birth (10⁴) is
  instant; and a search bounded to a known area and group number recovered a planted SSN in **5
  milliseconds**. A digest of a low-entropy value is equivalent to the value.

  **Nothing in the tool ever read either field.** The rule's identity is the separate `hash`, and the
  only reader of rule metadata at all is a generic sorted dump in `cmd/suppress`. So these were removed
  rather than salted — a salt would be strictly worse, because the file has to match the same finding
  on a teammate's machine, so the salt would have to travel in the file beside the digests.

  Verified in both directions: a rule still matches with the fields gone (2 findings → 0), and — the
  compatibility half — **rule files generated by the previous build still suppress under this one**, so
  there is no hash churn and no migration. The repo's own committed baseline was cleaned in place: 490
  lines removed, all **245** identity hashes byte-identical, and the file is line-for-line identical to
  the original once those two keys are stripped.

  **The identity hash cannot be fixed, and the documentation now says so.** It is derived from the
  value and from the line the value sits on, and it is load-bearing — a rule cannot be matched without
  it. So the residual risk is real and is stated plainly instead of being described as *"privacy-safe"*.
  Six documentation claims were corrected, including `README-Suppressions.md`'s
  *"suppression files don't contain actual sensitive information"* and `suppression-system.md`'s
  *"Actual sensitive content never stored in suppression rules"*. A suppression file is as sensitive as
  a report, which is why it is written `0600`, and committing one is a **disclosure decision** — a
  defensible one, since sharing suppressions is the point of the file, but one to make deliberately.

  **The guard is written against the shape, not the two field names.** It generates a real rule for a
  known value and asserts that **eight** value-derived digests appear nowhere in the file — the value,
  its context, its full line, the line-plus-value, each half of the context, the lowercased value and
  the value with separators stripped — so a newly added informational field is caught without anyone
  remembering the test exists. A second guard pins *where* the helper may be called: every
  `hashSensitiveData` call must sit inside `findingHashVersion`, comments excluded, because the next
  person adding a metadata field has every reason to reach for that helper. On the parent commit the
  first guard reports 3 leaked digests and the second names all 7 offending call sites.

  Two of the issue's three items are **not** changed here. The two digests at `suppression.go:319`/`:323`
  look like a third write pair and are not: they are components of the identity composite, and removing
  them would change every rule hash and break every existing rule file. And the issue's second item —
  that config narrowing is disclosed only generically — did not survive verification; it is left open
  for its own change.

- **explain:** make `--explain` say something a reviewer can act on. Three separate accuracy defects, and the first thing the audit turned up is that **one of the four filed claims was already fixed** — `verdict()` reads the test signal through `hasFailedTestCheck` over a seven-name `testCheckKeys` family (added by #365), not through a bare `checks["not_test"]`, so the signal does arrive for every validator; EMAIL's `test@example.com` now reports `Verdict: likely_test` with the failed check named in the prose, and `PERSON_NAME` "Jane Doe" — which the issue recorded as unreported — is reported at 54% LOW and handled correctly. What was still live: (1) **the variant keys leaked into user-facing prose.** `passedChecks` skipped only the bare `not_test`, so validators using a variant name rendered it raw — verbatim at HEAD, `"... it passed the not reserved check, the not test ip check, the reasonable use check ..."` for IP_ADDRESS and `"... the not sequential check, the not ssn pattern check, the not test number check ..."` for PHONE, while the identical concept stayed correctly hidden for creditcard. The skip set is now DERIVED from `testCheckKeys`, which is what keeps the two in step: widening the verdict without widening the prose is exactly how this half was missed. (2) **Four validators recorded nothing they checked**, so the synthesizer had nothing to narrate and `--explain` restated the type plus a confidence the reviewer had already been shown: `"Flagged as an aws secret access key. (confidence 75%, medium)"` and `"Flagged as an aws arn. (confidence 55%, low)"` — a MEDIUM secret and a LOW ARN are precisely the findings that need help being judged. `bank_account` now reports its mod-97 proof, `physical_address` the street-suffix requirement that is its primary false-positive defence, `cloud_resources` its format/length/account-ID judgements, and the dedicated AWS-secret path in `secrets` its entropy, shape, label and pairing signals. Every value is one the validator had ALREADY decided, so nothing is recomputed: **confidence is untouched** (the 18-file golden diff is 178 insertions and 0 deletions, with no confidence line changed) and metadata is not a suppression-hash input, so parent-generated rules still match — verified 22 findings suppressed to 0 in all four cross-binary directions. Two of the four also now report `not_test_data`, spelled to match the key the explain layer already consults, so an `EXAMPLE`-embedded AWS placeholder discloses its own test judgement instead of leaving it in a metadata field nothing reads. (3) **Acronyms rendered with the wrong case and the wrong article**, because `friendlyType` lowercases and the article was then chosen by SPELLING: `a ssn` (said "ess-ess-en"), `an us street address` (said "you-ess"), `an aws arn`, `an iban`, `a vin`. A `typeDisplays` table fixes these with the article stored per entry, since no rule over spelling can separate "an SSN" from "a SWIFT code". EMAIL and SOCIAL_MEDIA are handled by FAMILY instead — they set `Type` to the provider or platform, so `"Flagged as a business"` and `"Flagged as a twitter"` had no noun at all, and a table row per value would rot as those lists grow in their validators. 13 rendered phrases change; `SOCIAL_MEDIA_CLUSTER` now reads "a group of social media profiles" rather than describing several profiles as one. `docs/development/adding-a-validator.md` already said populating `validation_checks` was **critical** and four validators diverged from it anyway, so it now points at the test that enforces it. Closes [#363](https://github.com/awslabs/ferret-scan/issues/363).

- **preprocessors (goroutine safety, PDF page completeness):** four goroutines that run third-party parsers over untrusted file bytes had **no `recover`**, so a panic in any of them would have killed the **process** rather than the file — the run stops mid-scan, every remaining file goes unscanned, and no report is produced at all, which is strictly worse than a disclosed refusal. A Go panic does not cross a goroutine boundary, so the `recover` in `ExtractText`'s own defer could not see the per-page goroutines it started; that `recover` existing at all is the evidence this library panics. **Latent rather than observed** — 323 real PDFs and 24 deliberately damaged ones (truncated at 50% and 90%, `%%EOF` removed, a 512-byte run zeroed) produced **zero** crashes — so this is defence in depth, and the issue's original "process death" framing was too strong. Audited all **14** goroutines in non-test code rather than the one reported: 4 were exposed (PDF page text, PDF metadata, audio metadata, and Office XML `Decode`) and all 4 now recover and report through the channel they already write to. **The gate is the durable part.** `internal/goroutineguard` walks the module and requires every `go func` body to contain a `recover` or to carry a file+function exemption with a stated reason — keyed on the enclosing function so it survives edits above it, and rejecting a **stale** exemption, because an exemption that no longer matches anything claims a hazard was reviewed when the code is gone. Its first version was **unable to fail**: it matched `recover()` inside comments, so the very comment explaining why a recover was needed satisfied it — the gate passed with the real `recover` deleted. Caught only because the mutation was verified to have landed (the file's `recover()` count dropping 3→2) before the gate was run; a mutation that silently does not apply reads exactly like a gate that works. Separately, PDF **per-page failures are now disclosed** instead of counted into a local and dropped under a comment reading *"Silent tracking of extraction completeness (no output)"*. The decision moved into a pure `pdfExtractionDisclosure` so all four branches are testable — including the pages-failed branch, which **no document in the corpus reaches**, and which would otherwise have shipped on the strength of having been read. Three ordering cases are pinned: truncated-and-empty must report truncation, truncated-and-failed must report truncation, and all-pages-failed must not claim the file "held no document text". Refs #665.
- **medicalid:** report which checks a medical identifier passed, so `--explain` names the evidence instead of only the type. #363 gave four validators their `validation_checks` and medicalid was the **fifth, missed** case — missed for an understandable reason: its sentence was not empty, so it did not read as "no rationale at all". It just never named a check. Verbatim at HEAD, for a line carrying a CMS-valid NPI: `"Flagged as an NPI; nearby context raised confidence by 30%."` — the check digit HAD been verified and the reviewer was not told. It now reads `"Flagged as an NPI; it passed the CMS NPI check digit, the phone-context exclusion, and the provider context check; nearby context raised confidence by 30%."` All five subtypes were silent and all five now speak; measured on one fixture exercising each: DEA gained "the DEA check digit and the prescriber context check", MBI "the Medicare MBI positional format and the Medicare context check", MRN "the NPI-overlap exclusion, the medical context check, the medical-record-number label check, and the other-number-type exclusion", and insurance member ID "the insurance label check, the letters-and-digits shape check, the more-specific-identifier exclusion, and the other-identifier-shape exclusion". This was the **last** of the 19 validators recording nothing, which means `docs/validators-new.md`'s design principle "Every validator populates `Match.Metadata["validation_checks"]`" was false as written until now; the same document's next principle already advertised "Medical IDs exclude phone-context 10-digit numbers", a decision the code made and the output never mentioned.
- **formatters:** the not-examined cap no longer drops **whole causes** from the machine formats ([#635](https://github.com/awslabs/ferret-scan/issues/635)). `CapNotExamined` returned a flat `files[:50]` prefix of a list its caller sorts **cause-then-path**, so the first cause in sort order took the entire budget whenever it had 50 or more entries. Measured on a tree of 60 unreadable files plus 3 unparseable PDFs, the SARIF report carried **50 notifications, every one of them `cannot read`**, and one summary reading *"63 file(s) … 50 listed here, 13 omitted"*. A consumer therefore learned that 13 files were omitted and had **no way to know that some of them failed for a reason with a completely different remedy** — fix the permissions, versus that file is not a PDF. It is the defect this project already names one field over, on `ScanStats.SkippedTypes`: *"a count is not a disclosure: the output is byte-identical whether the skipped files are build detritus or customer documents."* Same tree now yields **47 `cannot read` + 3 `cannot parse` + 1 summary**. **The cap is unchanged at 50**, because its reason is unchanged — an unbounded list is a denial of service against the consumer, and a tree of 10,000 unreadable files would push a SARIF upload toward GitHub's size-rejection limit and lose the whole report. What changed is how the budget is **spent**: slots are handed out one at a time, cycling through the causes, so the first cycle guarantees every cause is present. **Round-robin rather than proportional** is the substantive choice — proportional would give a cause with 5,000 entries almost the whole budget and hold a cause with 3 down to a single slot, which is the same imbalance that made a flat prefix wrong. Order is preserved: the result is a **subsequence** of the input, so the caller's cause-then-path ordering still holds and two reports of one scan stay byte-comparable, and a list under the cap is returned exactly as given so no ordinary report's bytes move. All three consumers benefit — `sarif`, `junit`, `gitlab-sast`. **Mutation testing changed the code, not just the confidence:** a mutation removing the separate "one slot each first" pass changed **nothing**, because the round-robin's first cycle already provides that guarantee — so the pass was dead and is gone, rather than left reading as load-bearing to the next person. Final state 4 of 4 caught, including one that fills each cause to exhaustion before moving on, which reproduces the original defect exactly. An earlier test attempt also failed to compile because it invented its own `NotExaminedCause` values, and that type is an **int enum** — they all stringified as `unknown` and collided in a map literal; it now uses the real constants, which additionally keeps the fixtures honest about the sort order the caller relies on. `docs/COVERAGE_DISCLOSURE.md`'s *Caps* section is the natural place to describe this and is **deliberately untouched**, being held by open PR #623.
  **Two honesty rules govern what may be recorded, and both are about not misleading a reviewer.** A check reported `true` that was never tested is a false statement to whoever is deciding whether to redact, so every key here is a decision the validator had ALREADY made — nothing is recomputed and no new rule was added. That is why `MEDICARE_MBI` records `mbi_format` and **not** a checksum: an MBI has no check digit, and the prose deliberately says "positional format" so it cannot be read as an arithmetic proof (a test asserts that wording). And a check that cannot vary carries no information: the three checksum-style entries are always `true` at the point of emission because a failing value is discarded earlier, so they say *which* proof was applied, while the context and exclusion entries genuinely differ per finding. A test asserts the varying ones actually vary in both directions, which is what distinguishes recording a decision from hardcoding a constant that would read identically in the output. All five also record `not_test_data`, spelled to match the key `testCheckKeys` already consults, so `"Test NPI example: …"` reaches `Verdict: likely_test` through the shared path rather than a medicalid-specific one.
  **Confidence and suppression are untouched**, which is what makes this safe to take on a metadata-only change: on the five-subtype fixture, all 5 findings kept byte-identical confidence (100/100/100/95/100) and byte-identical suppression hashes across the two binaries, and the only metadata delta on any finding is the added key. The 18-file golden diff is **396 insertions and 0 deletions** — every added line is a check name or its closing brace, with no confidence, type, text or line-number line changed anywhere. Also fixed: `medicare_context` rendered as "the medicare context check", lower-casing a proper noun in the same sentence that spells "Medicare MBI" correctly. `internal/validators/explain_rationale_test.go` gains medicalid as a case and loses `TestMedicalIDIsAKnownRemainingGap`, which existed to record this gap and asked to be deleted when it closed. Closes [#537](https://github.com/awslabs/ferret-scan/issues/537).

- **cli:** name a config file discovered in the working directory. `FindConfigFile` searches the current directory before the user config dir, so a `config.yaml` or `.ferret-scan.yaml` sitting beside the scanned content wins — and such a config can switch off whole detection categories via `validators.<name>.disabled_types`. Measured: the same binary, flags and input went from 1 finding to 0 because of a file dropped next to the content, with **nothing in the output naming it**. One stderr note (`Note: using project config .ferret-scan.yaml found in the working directory; it can disable detection types.`) now makes the substitution visible. Deliberately quiet for an explicit `--config <path>` (the user chose it) and for a config in the user config dir (a standing preference), because a line on every run trains people to ignore it. Not gated on `--quiet`: that suppresses progress output, whereas which config governed the run is a disclosure, and in CI it matters more. New `config.Config.SourcePath` records the provenance and carries `yaml:"-"` so a config file cannot claim an origin it does not have. This does **not** close the underlying trust-boundary question — whether a config discovered inside the scan target should require opt-in — which is a threat-model decision tracked in #293.
- **formatters (sarif, gitlab-sast):** the source line embedded per finding under `--show-match` is now bounded, so a report is no longer quadratic in findings x line length. Both formatters emit `Context.FullLine` verbatim once per finding — `sarif/mapper.go:180` and `:229`, `gitlab-sast/sanitizer.go:73` — which is harmless per line and catastrophic when a document's content sits on ONE long line, because every finding carries a copy of the same line. Measured on byte-identical content with 400 findings, `--show-match` against plain: **x1.3 / x1.0 across 200 lines, x15.1 / x12.6 with the same content on one line.** `json` is unaffected at x1.0 and never embedded the line, which is what localised this to these two.
- **make, install:** stop testing and advertising a `ferret-scan-precommit` wrapper the installer deliberately removed. `scripts/install-system.sh` states the wrapper scripts "have been removed in favour of direct integration" and prints that they are deprecated; nothing in the repo creates one. The Makefile had not caught up in three places: `install-system` told the user it installs a "ferret-scan-precommit wrapper to /usr/local/bin/" (it does not), and `test-precommit` probed for the wrapper on PATH — a branch whose only reachable arm was "not found", closing by promising that `sudo make install-system` "will install ferret-scan-precommit", the same false claim again. That branch also carried `FERRET_CONFIDENCE` and `FERRET_FAIL_ON`, and the binary reads neither: `os.Getenv` over `cmd/`, `internal/` and `pkg/` yields exactly **seven** distinct `FERRET_*` names and neither is among them (#555). The manual-uninstall hint and the installer's own wrapper removal are **kept** — an older install may have left one behind — but both are now labelled legacy, and the installer no longer warns when the wrapper is absent, since absence is the normal case and warning for the expected state teaches the reader to ignore warnings. **No guard is added, deliberately.** A first attempt added a 304-line Makefile-prose checker; review found four independent evasions — a quoted command word, the backslash-continuation idiom this Makefile uses throughout, and it could not detect the return of the very `echo` claim above — while its "does the binary read this variable" oracle walked `examples/` and `tests/`, so it accepted inert variables. A guard that misses the regression it was written for is false assurance. Closes [#563](https://github.com/awslabs/ferret-scan/issues/563).
  On a 258KB single line with 8,000 findings, sarif output was **4,143,145,063 bytes in 24.16s**; it is now 35,168,967 bytes in 1.01s. Growth per doubling of findings went from **8.7x to 2.3x** — quadratic to linear, in both size and time. On a real 892KB export with 2,633 findings the unbounded figures were gitlab-sast 771MB (x254) and sarif 1.54GB (x320); across a 1,008-file real corpus, sarif 1.23GB -> 195MB and gitlab-sast 1.38GB -> 100MB, with `json` byte-identical and **findings unchanged at 57,948, 0 lost and 0 gained**.
  New `shared.BoundedContextSnippet` with a **1024-byte** `ContextSnippetCap`. A line within the cap is returned unchanged, which is 61.2% of findings measured over 57,790 findings in 1,009 real files — including the median line at 647 bytes — so the golden corpus moves only for the `ip_consolidation_long_line` fixture it already had, and only in its sarif and gitlab-sast artefacts (3 lines, its sarif snippet 7,957 -> 1,017 bytes). The number was chosen by measuring both directions rather than guessed: 4096 leaves 91.4% of output untouched but leaves the worst ratio above **6x**, so it would not have fixed what was filed; 1024 brings it to **2.43x** while keeping the median line whole, and is proportionate to `consolidatedTextCap`, the 256-byte bound the intellectual-property validator already applies to a match's display text.
  Beyond the cap the snippet is a window **centred on the match** — a bounded snippet showing a different part of the line looks like context for the finding and is not — with `...` marking each trimmed edge, because bounding must be visible and never silent. Rune boundaries are respected: a split multi-byte sequence would put invalid UTF-8 into a JSON document. A match longer than the cap keeps its head rather than vanishing, and a match not findable in its line falls back to a bounded head. This bounds DISPLAY only — the finding's own text, line number and offsets are untouched.
  A cross-format ratio bound now covers **all seven formatters**, not just the two that were broken: the defect was that two of seven were wildly out of line with the rest, and only a cross-format comparison shows that. Documented in `docs/reference/quotas-and-limits.md`. Closes [#521](https://github.com/awslabs/ferret-scan/issues/521).
- **tests:** make three complexity guards detect the defects they name. An audit of all eight wall-clock complexity guards found four that do not do what they claim, and this fixes three of them; the other two were the flakes already closed by #505. (1) **Two guards in `line_span_complexity_test.go` could not fire at all.** Both name the line-id memo in their failure messages, and both assert only a 4-second catastrophe ceiling. Verified by forcing the memo hit in `ResolveLineSpans` to false: `RepeatedValue` costs **17.6ms** with the defect installed — it LOGS a 14.6x ratio and passes — and `ManyLines` is vacuous by construction, since one match per line means consecutive matches never share a line number, so the memo condition never holds and the correct and regressed paths are identical. A new `TestAssignLineColumnsMemoIsLoadBearing` closes the hole, and finding a fixture that can required measuring three candidate axes rather than reasoning about them: growing the match count at fixed bytes gives correct **3.14-4.73x** against regressed **3.23-4.37x** (overlapping, and this was the shape the issue suggested), one-match-per-line gives **2.76-3.93x** against **3.56-4.45x** (also overlapping), while holding the match count FIXED and growing only the line gives **0.66-0.95x** against **5.53-7.96x**. The two old guards keep their ceilings — a non-advancing cursor is still worth catching — but their messages no longer claim to detect a memo they cannot see. (2) **The validator gate's threshold rested on a false premise.** One `ratio > 12.0` governs all 18 validator targets, justified in a comment by "`-race` inflates both measurements equally, so the growth factor is preserved". Measured on a reproduced O(n²) (defeating dob's line-global keyword hoist): `-race` inflates the base **1.39x** and the big term only **1.11x**, so the ratio COMPRESSES from 15.5x to 12.5x — leaving **1.03x** of headroom over the very defect the guard exists to catch. The same compression was measured independently on the detector guard (7.3x → 5.6x), so it is a property of the instrumentation. The threshold is now **8.0**, chosen from 144 correct-code readings across all 18 targets and three configurations (plain 2.97-4.55x, `-race` 3.59-4.68x, `-race GOMAXPROCS=1` 3.22-4.58x), which clears every margin in both configurations — below 1.76x/1.71x and above 1.93x/1.55x, against 12.0's 1.03x above. No `-race` conditional is needed: one number does better in both configurations than 12.0 did in either. The ratio is also logged on every run rather than only on failure, so the evidence accumulates in CI output. (3) **The formfield guard switched instrument** from wall clock to allocated bytes, the same change that stopped `embedded_media_complexity_test.go` flaking in `c16909e` (#361). Its defect is a per-match `strings.Replace` loop that copies the whole document each iteration, so allocation is its signature and is near-deterministic: one-pass **3.19MB → 12.36MB (3.87-3.88x)** against per-match **72.89MB → 1095.75MB (15.03x)**, a correct population spanning 0.01x where the wall-clock version spanned 2.89-4.65x. An absolute floor on the base reading is added as an independent second signal. **Allocation turns out not to be neutral to `-race` either**, which the checklist's whole-module `-race` run caught before this shipped: the detector adds a roughly CONSTANT ~55MB to the base and ~61MB to the big term, so it swamps the small end and compresses the ratio from 3.91x to 1.26x — the same trap as the timing guard's false premise, in the opposite direction, for a different instrument. The ratio still separates cleanly under `-race` (**1.26x correct against 9.06x regressed**), so both thresholds are declared in a build-tagged pair and the guard stays live in CI rather than being skipped there. A fourth guard was resized after this branch's own CI caught it: `#505`'s fixed-line pair failed on `ubuntu-latest` against **correct** code at **2.90x** (base 25.15ms, big 73.06ms) where the audit host reads 1.08-1.32x. The cause is structural rather than noise — the ratio compares indexing the line ONCE (equal in both arms) against the per-match lookup (4x more in the big arm), so correct code sits near 1.0x only while the index term dominates, and on a runner where the per-match term is relatively dearer the same correct code climbs toward the regressed 3.9x. No threshold has a usable margin between 2.90x and 3.90x, so the fixture is resized instead: a 3x longer line with 4x fewer matches (300,000 values, matches 500 -> 2,000) takes correct from 1.30x to **1.00x** while the regression stays at 3.90-4.19x, more than doubling the below-margin at the unchanged 2.2 threshold. Verified to still fail on the installed regression under both plain and `-race`. `docs/testing/TEST_PLAN.md` gains the rules this produced, including that allocation replaces the clock only when the defect copies bytes, that an instrument's behaviour under `-race` must be measured rather than assumed, and that a ratio between two terms is only stable while one of them dominates. Closes [#509](https://github.com/awslabs/ferret-scan/issues/509).
- **passport:** a passport is no longer silently missed because of the holder's name or which letters its number happens to use. `isLikelyWord` — a heuristic that penalises a match whose vowel ratio falls in [20%, 60%] as "probably an English word" — was applied to the **whole match**, and the whole match is not a word. **On an MRZ the vowel content is decided entirely by the HOLDER'S NAME**, because the match is 44 characters of format (`P<` + issuing state + a `<`-padded name field). Measured on 16 real names, **10 were silently dropped** — 60 base + 20 for a valid country code − 40 here − 25 from `isPossibleFalsePositive` (which calls the same helper, so fixing one gate alone would have changed nothing) = **15**, under the 60 emit threshold. The failures were not random: `ERIKSSON`, `JOHANSSON`, `GARCIA`, `TANAKA`, `MUELLER`, `ROSSI`, `PAPADOPOULOS`, `OKONKWO`, `AALTO`, `KAMEHAMEHA` all missed, while `SMITH`, `GHYNSKI`, `OMOLLO`, `SINGH`, `NGUYEN`, `KOWALSKI` reported — the penalty falls on Swedish, Spanish, Japanese, German, Italian, Greek, Igbo, Finnish and Hawaiian orthographies, which use more vowels than English does. **The same root cause reached national passport numbers too**, which the issue did not mention: the Canadian shape `AE123456` (2 vowels of 8 = 25%) scored **0** where `BC123456` scored 45, and the EU shape `AE1234567` scored 0 — two letters of a document number decided whether it was reported. By the sink rule every one of these is a cleartext leak, since only reported findings reach the redactor. **The fix is narrower and more general than special-casing MRZ:** the vowel ratio now applies only when the match is *word-shaped*, meaning letters only, counted in runes so an accented word (`Café`) still qualifies. A digit and an MRZ filler `<` occur in no English word, so nothing correctly caught before is let through — the exact-match check against the common-word list stays unconditional, and `PASSPORT`, `DOCUMENT`, `IDENTITY`, `APPROVED` are all still penalised. All 16 holders and all six national shapes now score **identically**. **Verified on real files for new false positives, which is the direction this change risks:** 43,355 tokens across 40,001 real files on this host land in the affected vowel window, so 1,192 real files carrying them were scanned with both binaries under **all 20 validators** — **41,793 findings, 0 gained, 0 lost, 0 confidence changes, bands identical**. That zero is trustworthy because the same run carried a **positive control** (a vowel-rich MRZ, absent in the old binary and present in the new, 0 → 1) proving the comparison can detect a change, and a **negative control** (`IMPORTANT`, `TIMESTAMP`, `INTEGRITY` — all-caps English words matching the EU shape) that stays suppressed in both. No golden regeneration, and the complexity guard is marginally faster (3.44x against 3.52x on a 4x input) because the shape gate short-circuits before the vowel loop. Closes [#591](https://github.com/awslabs/ferret-scan/issues/591).
- **tests (perfguard):** a process-wide **CPU cycle counter** for Windows, and the capability probe that decides whether the O(n²) guard should use it ([#619](https://github.com/awslabs/ferret-scan/issues/619)). Additive: nothing changes what any guard measures today. The guard **asserts 0 of 18 targets on windows-latest** — its CPU-time accounting advances in steps of exactly **15.625 ms**, so every base reading spans 1–7 of them, under the 8 `Growth.Ticks` requires, and the resolution gate correctly declines all 18 plus both controls. That gate is right, not over-strict: `vin`'s raw reading there was "7.00x" from `base=15.625ms big=109.375ms` with per-pair samples `[9.00x 3.50x]` — one integer over another — and the 9.00x sample would have **failed correct code**. `QueryProcessCycleTime` now backs `ProcessCPUCycles`, chosen against the Win32 documentation rather than by guessing: it returns *"the sum of the cycle time of all threads of the specified process"* including *"cycles spent in both user mode and kernel mode"*, which is **exactly** the semantics `getrusage(RUSAGE_SELF)` and `GetProcessTimes` already have, so it would substitute without disturbing a single assumption the guard rests on — `AssertNoParallelTests` stays necessary for the reason it is today. **Deliberately not `QueryThreadCycleTime`**, which is the API that looks right and is the one this issue originally named: it is per-**thread**, and the Go runtime migrates goroutines between OS threads, so a single goroutine's work lands on several and a per-thread count under-reports unpredictably — correcting it would need `runtime.LockOSThread` around every measurement, which changes the scheduling of the code being measured. The counter returns a **count, not a `time.Duration`**, because Microsoft's own remark is *"Do not attempt to convert the CPU clock cycles ... to elapsed time"*; a ratio is unitless so the prohibition does not touch it, but a `Duration` would print fabricated milliseconds in every log line and make `ResolutionNote` claim a resolution the counter does not have. `timeBeginPeriod` was **refuted from the documentation** rather than measured: it requests a minimum resolution for *periodic timers*, says nothing about CPU-time accounting, no longer affects global timer resolution since Windows 10 2004, and *"can also reduce overall system performance, because the thread scheduler switches tasks more often"* — it would perturb the very thing being measured. The probe establishes the four properties a switch would depend on and **publishes them through `$GITHUB_STEP_SUMMARY`**, which is what makes this answerable at all: `go test` hides `t.Logf` for a passing package unless `-v` is set (and `fmt.Println` too, both measured), which is exactly why #619 sat open — the guard has logged its ratios all along and no CI log ever contained one. Writing to the job summary needs no workflow edit, so it does not touch a file another open PR holds, and it is a no-op locally. Non-vacuity runs on **every** platform, not just Windows: the probe's own linear and quadratic fixtures are measured on the ordinary CPU clock (**3.53x–4.36x** and **15.52x–16.34x** against a theoretical 4x and 16x) because they are otherwise dead code off Windows, and an elided accumulator loop would let the Windows probe report a clean 4x/16x from work that never happened. The stub returns an **error, not `(0, nil)`** — a zero count would be divided, or read as a genuine measurement of instantaneous work. `ErrCyclesUnsupported` lives in an untagged file because putting it in the `!windows` one broke `GOOS=windows go vet` with `undefined: ErrCyclesUnsupported`, a break that would have surfaced only on the Windows runner in a change whose entire point is Windows.
- **audio/video:** map the XMP packet at `moov/udta/XMP_`, which is the MAJORITY QuickTime layout and was left opaque. [#477](https://github.com/awslabs/ferret-scan/issues/477) mapped the packet carried in a top-level `uuid` box; this is the other home, the one Adobe's XMP Specification Part 3 prescribes for QuickTime and the one `exiftool` writes for a `.mov`. A census over **1,178 real ISO-BMFF files** on this host found **90 carrying `moov/udta/XMP_` against 24 carrying the `uuid` form**, and none carrying both — so the unmapped layout was **3.75× more common**. The packet sat inside a span labelled `MP4 udta`, and every consumer reads a span's label as the answer to "is this XML character data" (`video.blockRegion` sets `XMLText: span.Label == LabelXMP`), so `tagmeta.ResidualEncoded` was **structurally blind** to it — and that check exists precisely because XML permits `&apos;`, `&#39;`, `&#x27;` and so on without limit, which no raw byte search can see. Measured on a real Apple-shipped `.mov` (4.9MB, a 17,450-byte `XMP_` packet) tagged with `exiftool -Title="Patrick O'Connor"`: `exiftool` writes the value to BOTH homes, raw in `ilst` and entity-encoded in the packet, the scanner detects it from the `ilst` copy, and the redacted file came out with the raw copy masked, **the encoded copy intact, and `exiftool` reading `Title : Patrick O'Connor` straight out of it at exit 0 with no warning**. Now that file is REFUSED with the cause named (`… remain … as XML-encoded text after redaction (e.g. an apostrophe written as &#39;) …`), rc 0 by default and **rc 3** with `--fail-on-incomplete` — the same choice #477 made for the `uuid` layout, since masking an encoded occurrence needs a decoder carrying an index map. The udta payload is **split** around the XMP child rather than double-recorded, because each span becomes an independent block the caller reads, modifies and writes back, so two spans over the same bytes would clobber each other; the siblings keep their raw-byte `MP4 udta` treatment, since running an entity decoder over binary tag boxes could resolve bytes that merely look like `&#NN;` into a value the file never held. The `XMP_` atom's own 8-byte header is in no span, so a same-length overwrite cannot damage its size or type. A child whose declared size overruns the payload falls back to one opaque span rather than guessing a stride — without that clamp the span measured `[24, 4294901776)`, a 4GB region from a 292-byte payload. A value with no encodable character still redacts normally, and files with no `XMP_` child are untouched. Closes [#499](https://github.com/awslabs/ferret-scan/issues/499).
- **audio/video:** redact the XMP packet in MP4/M4A/MOV containers, not just the QuickTime/iTunes atoms. A metadata editor writes the same tag into two homes: measured on a real `.m4a` stripped with `exiftool -all=` and then given one tag, `Artist`, `Title` and `Author` each land in BOTH `moov/udta/meta/ilst` and an XMP packet, while `Comment` lands only in `udta`. The XMP copy was never mapped, so after the whole-file verify added in #451 those files were REFUSED outright — honest, but it made three of the four common tags unredactable. Now: refused -> written with zero residual, file size unchanged, `ffprobe` duration identical, and the packet still parses as XML. The packet is matched on the Adobe **user type** of its `uuid` box rather than on the box type, because `uuid` is the container format's extension point and also carries vendor and protection payloads a redactor must not rewrite; the 16-byte user type is deliberately left OUTSIDE the mapped span, so a same-length overwrite can never leave a `uuid` box that no longer identifies itself as XMP. Verified across 800 real ISO-BMFF files (726 `.m4a`, 50 `.mov`, 24 `.mp4`): 24 carry a top-level XMP `uuid` box, 14 carry `moov/udta/XMP_` which was already covered because `udta` is treated as one region, scan output byte-identical on all 800, and redaction output unchanged on every file that was already redactable. Mapping the packet also required closing a smaller leak standing behind it: a value in XML may be ENTITY-ENCODED (exiftool writes an apostrophe as `&#39;`), so the raw-byte write gate cannot see it. Before the packet was mapped, an unescaped copy of some OTHER value in it refused the whole file and incidentally protected the encoded one; overwriting that copy removed the refusal, and a `.m4a` tagged `Patrick O'Connor` was written at exit 0 with `Patrick O&#39;Connor` still in the packet — exiftool read the name back out of the "redacted" file. Both the audio and video write gates now also check for an entity-encoded survivor and refuse with that cause named. Refusing rather than masking, because masking an encoded occurrence needs an offset-mapping decoder; this is never worse than the behaviour it replaced, since such a file was refused before too. Enumerating escaped spellings would not work — XML allows `&apos;`, `&#39;`, `&#x27;`, `&#039;` and so on without limit — so the check DECODES instead, resolving exactly XML 1.0's five predefined entities plus numeric character references and leaving HTML-only names such as `&sect;` alone. Separately, the coordinate scrub reaches XML now that the packet is a region: it filled an ISO 6709 string with NUL, which XML 1.0 forbids outright, so a position inside an `exif:GPSLocation` element is masked with `*` instead — the position is still removed, and the packet still parses. Closes [#452](https://github.com/awslabs/ferret-scan/issues/452).
- **video/audio:** read the XMP packet in `.mp4`/`.m4a`/`.m4v`/`.mov`, so a value living only in XMP is no longer reported clean at exit 0. This is the detection half of #452, whose redaction half shipped in #477/#501 — if the value is in XMP and nowhere else, nothing reported it, so nothing reached the redactor either. An ISO base media file puts XMP in one of two places and the walks could reach **neither**: a top-level `uuid` box is outside `moov` entirely, so the `moov` arm never sees it, and `moov/udta/XMP_` holds an XML packet rather than the atom tree the `udta` walker understands — both were stepped over by the top-level `default` arm's arithmetic. The audio path is worse still: `parseM4AContainer`'s switch handles `moov`/`ftyp`/`mdat` and seeks past the rest, and its metadata walk starts *inside* `moov`. Located with `internal/redactors/isobmff`, which already finds both layouts for the redaction side — a second copy of "where is the XMP" is how the two sides come to disagree. Content is decoded by a new stdlib-only `internal/xmpmeta`, carved out like `internal/xmlref`. **Values live in ATTRIBUTES, not element text**, which decides the whole design: the 15,320-byte Adobe Premiere packet inside a file macOS ships (`.../MouseExtension.appex/Contents/Resources/Mouse.mov`) has 220 attributes and **zero** CharData values, so a CharData-only reader finds nothing in it — while an exiftool-written packet is the opposite, 310 bytes with values in element text. Both forms are read. Only the XMP properties that carry author-supplied text are promoted to scanned text, drawn from the schemas in ISO 16684-1 and Adobe's XMP Specification Part 2: keeping everything was measured across 114 real XMP-carrying files on a stock macOS install and produced **340 false findings** — PHONE LOW ×172, PHONE **HIGH ×144** and SSN LOW ×24 — from `xmpDM` cue-point JSON blobs and four-character application codes written as integers (`1347449455` is byte-identical to a ten-digit phone number, so no value-shape rule can separate them). The IPTC creator-contact block (`CiTelWork`, `CiEmailWork`, `CiAdrExtadr`) is on the list deliberately and is the most valuable entry: it is a standardised home for a phone number, an email address and a postal address, so a PHONE finding there is a **true** positive. Measured across **1,176 real media files** on this host: the 1,062 without XMP are **unchanged**, and the 114 with XMP go 4 → 12 findings — 8 of them `PERSON_NAME` HIGH from `creatorAtom:fullPath`, real developer identities embedded in `.mov` assets Apple ships inside the iOS Simulator runtime. Keys are prefixed `XMP_*` so a packet-supplied property cannot overwrite a value read from the atom tree, and collisions are suffixed so a repeated property or a second packet keeps every value. Closes [#478](https://github.com/awslabs/ferret-scan/issues/478).
- **formatters (breaking, json/yaml shape):** `json` and `yaml` now always emit an object with a `stats` block, so the coverage disclosure is present on the report that reads as a clean bill of health. Both formatters returned early on an empty result list and emitted a bare `[]` / `results: []`, bypassing the only code path that attaches `stats` — and with it `files_not_examined`. The disclosure was therefore present exactly when there were findings and absent exactly when there were none. Measured on a directory of two unreadable files: `text` printed `NOT FULLY EXAMINED: 2 of 2 files` (728 bytes) while `json` printed `[]` (2 bytes) at exit 0. `stats.files_not_examined` exists so a machine consumer can tell an unexamined file from a clean one, and the sarif/gitlab-sast/junit work assumed json and yaml already disclosed. **Breaking:** a zero-finding scan changes from `[]` to `{"stats":{…},"results":[]}` in json and gains a `stats:` block in yaml, so a consumer that assumed a bare top-level array must be updated. This also *fixes* a shape bug in the same stroke — the top-level type used to flip between array (zero findings) and object (with findings), so a typed consumer that worked on a dirty scan failed on a clean one with `cannot unmarshal array into Go value of type struct`; it is now always an object. `--precommit` output is unchanged and still silent on a clean run. Five zero-finding golden files were regenerated (`[]` → `{"results": []}`); no other golden moved.
- **docs (windows):** the Windows guides invoked the tool as `ferret-scan scan <path>` in **88 places** across five files, and there is no `scan` subcommand. The consequence is worse than a wrong word, because Go's flag package stops parsing at the first non-flag argument: `scan` is taken as the positional PATH, and **every flag after it becomes a path too and is therefore ignored**. Verbatim, from the documented form:
  ```
  $ ferret-scan scan p.txt --checks SSN --enable-redaction
  Error processing scan: path does not exist or is not accessible: stat ./scan: no such file or directory
  Error processing --checks: path does not exist or is not accessible: stat ./--checks: ...
  Error processing SSN: path does not exist or is not accessible: stat ./SSN: ...
  ```
  It then scans `p.txt` with **all** checks rather than the requested one, and **exits 0**. The sink case is the one that matters: with `--enable-redaction` in that position **no redacted file is written at all**, and the exit code is still 0 — so a reader following the Windows guide to redact a directory gets nothing redacted and a success code. Measured against the correct form, which writes `SSN: ***-**-9384`. This also corrects the issue as filed ([#556](https://github.com/awslabs/ferret-scan/issues/556)), which said the command "scans nothing": it does scan the intended path — what it loses is every flag. `ferret-scan web` had the identical shape in 5 more places; the real flag is `--web`, and `ferret-scan web` stats a path named `web`, reports "No files to process" and exits 0. All 93 invocations are rewritten to `--file <path>` and `--web`, and every rewritten shape was executed to confirm it parses. A guard, `cmd/documented_invocations_test.go`, now fails when any documented invocation puts a positional before a flag — narrow by design, so prose that merely mentions the program is not treated as a command, and a bare path with no following flags is not flagged either because nothing is dropped. Its allowlist is **empty**, which is the point: the next such invocation must be recorded with an issue rather than tolerated. Two absent flags in these files (`--continue-on-error`, `--file-list`) are deliberately left for [#555](https://github.com/awslabs/ferret-scan/issues/555), because they are tracked in the sibling guard added by #503 and fixing them here would make that guard stale in one merge order but not the other. Closes [#556](https://github.com/awslabs/ferret-scan/issues/556).
- **redaction, secrets:** a redaction that changes nothing no longer reports success, and this tool's own mask output is no longer re-detected as a credential. Two stacked defects with one visible outcome: scanning an already-redacted file reported the run of `*` as `API_KEY_OR_SECRET`, and `replacement.FormatPreserving`'s default arm returns `strings.Repeat("*", len(original))` — so the replacement equalled the original, the written "redacted" copy came back **byte-identical to its input**, `Success` was true at rc 0, and the audit log recorded an `original_file_hash` **equal to** its `redacted_file_hash`. That last part is the sharp end: `redacted_file_hash` exists so the log attests to the artifact it describes, and here it attested to a redaction that had not happened.
  **Detection (the cause).** `plausibleUnquotedSecret` now rejects a value composed *entirely* of the mask character. Safe as a veto rather than a confidence ceiling — unlike `unlabelledHexIdentifierCap` beside it — because it is **value-intrinsic**: a value containing nothing but mask characters carries no secret, so an author cannot use it to hide one, and the relabelling attack that rules out a negative list of field names has no analogue. Scoped to `*` alone, the only mask byte anything in this repo emits, and to values that are *entirely* mask characters: a real credential with `*` in it still reports at HIGH 100 and has its own test. **Measured across 1,069 real text files: exactly 2 findings removed, 0 gained** — `2fa secret: ****…` (16, conf 85) and `AWS_SECRET_ACCESS_KEY=****…` (40, conf 75), both shown to be mask runs. Scaled on file count, parent reports 2,000 and this branch 1,000 on a corpus that is half masked and half real: exact discrimination, with timing unchanged (0.93x-1.06x, linear).
  **Redaction (the guard).** A replacement byte-identical to the bytes it replaces is recorded as `replacement_identical_to_original` and left out of the redaction map, so it cannot be counted or attested. Kept even though the detection fix makes the known trigger unreachable, so the next value type that masks to itself cannot quietly re-enter the audit trail — and because #459's planned residual check needs identity replacements excluded from residue accounting to have a meaningful refusal set. Narrow by construction: it compares the whole replacement with the whole original, and a widening to a length comparison is caught by three tests.
  Also corrected: `docs/user-guides/README-Redaction.md` documented neither hash field, while claiming the log holds "every redaction performed". Closes [#522](https://github.com/awslabs/ferret-scan/issues/522).
- **precommit:** stop inferring pre-commit mode from a Git *environment* rather than a hook *invocation*, and always write an `--output` file the caller asked for. Detection is not cosmetic — it forces quiet output, disables colour and applies pre-commit exit-code semantics — and on Windows it fired for the normal case: `detectWindowsGitEnvironment` returned true for **`MSYSTEM`** or `MINGW_PREFIX` (Git Bash always sets both), `GIT_EXEC_PATH` (Git sets it whenever git runs a subprocess), `GITHUB_DESKTOP`, or "the working directory is a git repository containing a `pre-commit` hook file" — true for anyone working in a repo that uses pre-commit, hook running or not, and Windows-only so the same repository behaved differently per platform. Each was independently sufficient, verified one variable at a time. This class has already cost **two windows-only CI failures** whose causes had nothing to do with the tests that failed (#351 scrubbed nothing, #354 scrubbed `GIT_EXEC_PATH` but missed `MSYSTEM`); #351 fixed the `--format` half by letting an explicit flag win, and this removes the inference instead. `PRE_COMMIT`, `_PRE_COMMIT_RUNNING` and `PRE_COMMIT_HOME` are set by pre-commit itself and were always the precise signals; `PRE_COMMIT_HOOK` and `GIT_HOOK_TYPE` name a hook directly and now work on **every platform**, where they were previously reachable only on Windows and only when `COMSPEC` named `cmd.exe` — so the same hook behaved differently depending on the shell that ran it. `isInGitRepository` and `hasPrecommitHooks` are deleted with the branch; they shelled out to `git rev-parse --git-dir` on every scan to answer a question that is no longer asked. Three smaller things ride along, all from the same issue. **A new `FERRET_PRECOMMIT=0` opt-out**: detection could be tuned by `FERRET_PRECOMMIT_BATCH_SIZE` / `_EXIT_ON` / `_EXIT_ON_FIRST` but nothing could switch it off; it beats every environment signal including `PRE_COMMIT`, is deliberately **not** an opt-in (setting it true does nothing — `--pre-commit-mode` is how you force the mode), and `--pre-commit-mode` beats it as the more specific request. **`--quiet` and `--no-color` now outrank the inference** the same way `--format` has since #351; with no flag the pre-commit default still applies. And **an explicitly requested `--output` file is always written**: the json/yaml/csv formatters return an empty document in pre-commit mode when there is nothing to report, which is right for console chatter and wrong for a path the caller named — measured on a clean tree, `--format json --output r.json` wrote **237 bytes of valid JSON ordinarily and 0 bytes under `PRE_COMMIT=1`**, so a consumer got a parse error or read no findings. Quiet mode governs the console, not whether a requested artifact exists. Verified byte-identical redaction output, unchanged suppression hashes (1 finding suppressed to 0 in all four cross-binary directions), and all seven formats unchanged on an ordinary run apart from the nondeterministic `duration_seconds` field. Also fixes a **pre-existing** CI flake found while this branch was in review and unrelated to it: `TestCompleteScanIsByteIdentical/gitlab-sast` formats the same input twice and compared the results byte-for-byte, but gitlab-sast embeds `start_time` and `end_time` at one-second resolution, so two consecutive calls straddling a second boundary differ in exactly those two lines — reproduced by forcing the straddle, and the diff was those two fields and nothing else. gitlab-sast is the only formatter that emits a clock-derived value, so the other byte-comparison tests are unaffected. The timestamps are normalised in the comparison rather than removed from the formatter, which needs a real one for the GitLab schema; verified that a genuine `NotExamined` difference is still detected, so the test is stabilised rather than blinded. Closes [#353](https://github.com/awslabs/ferret-scan/issues/353).
- **socialmedia:** the doc-annotation filter no longer suppresses a bare `@handle` by word alone. All 34 words in `docPatterns` — `author`, `note`, `see`, `link`, `code`, `post`, `table`, `column`, `service`, `entity`, `component`, `controller`, `hack`, `example` among them — are also plausible account names, and the filter compared `usernameLower == pattern` with **no position check**, so each word could never be reported in any file type or any context. Measured on merged main with two prose lines per word in a `.txt` file, where the token can only be a handle: **0 of 16 reported, while four identically-shaped controls whose names are not on the list reported 4 of 4** — the controls are what make that non-vacuous. The suppression was silent: `No matches found.`, exit 0, no redacted file, and `--fail-on-incomplete` also 0. A recall hunt confirmed the cost is real rather than theoretical — `@yields` is a GitHub account credited in the `debug` package's CHANGELOG in the same credit-line shape as roughly twenty other real handles in that same file. The word is now one of TWO signals, the other being the position a doc annotation occupies. After the gate: **16 of 16 prose words report, controls still 4 of 4, and precision costs +18 findings out of 10,225 on 1,633 real CSS/JS files (0.18%)** — all 18 being annotations used mid-line rather than at the start of a comment body (`* Default: @see stream.getDefaultHighWaterMark().`), which is the irreducible residual of a line-local rule. Two annotation shapes are accepted, not one: **block** tags starting a line or a comment body (` * @author`, `/** @author`, `// @todo`, `# @param`, `; @note`, `-- @see`, and a bare `@author` inside a doc block) and **inline** tags written mid-line inside braces (`{@link Foo}`, `{@code x == 1}`). A first version accepted only the block shape and made precision **worse by 4,995 findings**, 4,950 of them `@link`, because rejecting the inline form as "not at the start of a line" was right about the position and wrong about the conclusion. This is not redundant with the pre-existing `earliestCommentMarker` check, which looks for `//` and `/*` before the handle: a JSDoc **continuation** line carries only a `*`, a Python or YAML comment only a `#`, a bare annotation no marker at all, and an inline `{@link}` no marker to its left — and those are where the bulk of real annotations live. A single `-` is treated as a Markdown bullet rather than a comment (the SQL and Lua marker is `--`), so a contributors list written `- @author` stays reportable; a single `*` cannot be distinguished from a JSDoc continuation on one line, so `* @author` in a bullet list is still suppressed, which is recorded as a deliberate residual far narrower than suppressing the word everywhere. Closes [#484](https://github.com/awslabs/ferret-scan/issues/484).
- **socialmedia:** the CSS at-rule veto now requires FOUR signals, because three still suppressed real handles in delimited export formats. `isCSSAtRule` needed only a known at-rule name, a statement-opening position, and a `{` somewhere later on the line — and a social-listening or webhook export carrying a brace-bearing column satisfies all three. Measured against the pre-veto binary: `@media,2026-08-25,"{""rt"":3}"` lost `@media` and `@page`, the semicolon-delimited form lost them from column 2 as well, a tab-separated row lost `@media` and `@layer`, and a chat line `@page joined the channel {general}` lost `@page`. In each case a real handle survived only when its name happened not to collide with an at-rule, and the cleartext survived redaction — with no other finding in the file, **no redacted copy was produced at all, at rc 0**, which is the worst failure this validator has. Two more signals, both measured over **9,346 real at-rule occurrences in 1,881 CSS files** that already pass the earlier ones: what FOLLOWS the name must be able to begin a CSS prelude (`<space>` 92.91%, `(` 7.02%, `{` 0.07% — **100.00%** — plus the quote forms of minified `@import"…"` and `@charset"…"`), and the line must actually OPEN a block, meaning it ends with `{` (30.57%, CSS written for humans) or holds two or more `{` (69.43%, minified) — **100.00%** together. Both additions are therefore free: real CSS coverage stays at 9,346 of 9,346, and the false-positive count on the 1,633-file corpus is **identical** with and without them. A TAB is deliberately NOT accepted as prelude whitespace even though CSS permits it: it never appears there in 9,346 real occurrences, while it IS a TSV delimiter. A quote is accepted, and safely for a structural reason rather than by luck — for a delimited file to put a quote immediately AFTER the token, the token would have to be unquoted while the next field is quoted, which no format emits; when a CSV does quote the field the token is PRECEDED by a quote, which the position check already rejects. Checking only "ends with a brace" was rejected because it covers 30.57% of real CSS, and a single brace opened and closed mid-line is the shape of prose or a CSV cell rather than a block. Closes [#495](https://github.com/awslabs/ferret-scan/issues/495).
- **socialmedia:** a bare `@token` that is language syntax no longer reports as a `TWITTER` handle at confidence 100. Measured over 1,633 real CSS and JavaScript files with `--limit 0` (the default 200-finding display cap silently truncates a measurement like this): **13,611 findings before, 10,225 after — 3,386 removed (24.9%)**, of which `@media` alone is 2,726 and `@keyframes` 587. Each rule requires TWO independent signals, because a first version used position alone and a recall hunt proved it suppressed real handles: a one-handle-per-line mentions export lost 5 of 6 handles (column 0 is not evidence of CSS), and a handle-keyed roster `{"@schneems": 42}` lost every key (key position is not evidence of JSON-LD). Both reached the sink — on the roster, the position-only version produced **no redacted file at all, at exit 0, with nothing on stderr**, so the caller keeps the cleartext and is told the file is clean. So the JSON rule now also requires a JSON-LD *reserved* keyword (a set closed by the spec, which cannot grow by vocabulary creep), and the CSS rule also requires a `{` later on the same line — measured at 99.17% of 7,068 at-rule occurrences in 1,881 real CSS files including minified single-line bundles, chosen over `(` (94.40%) and a quote (70.61%) because a mentions export writes `@media (12 mentions)` and a CSV writes `@media,"12"`. `he is "@jack" on twitter`, `{"owner": "@jack"}`, `our account is @media on x`, a bare `@media` on its own line and `"@schneems":` all report. A veto rather than a confidence penalty, for the reason `reserved_paths.go` already documents: the advisory path is worth 30 points, these score 100, and the cap absorbs the difference. This also corrects [#479](https://github.com/awslabs/ferret-scan/issues/479), which proposed raising the handle pattern's lower bound from `{1,15}` to `{4,15}`; that addresses none of these tokens, which are all four characters or more. Deliberately NOT done: extending the pre-existing vocabulary filter (`docPatterns`) with the 40 missing tag names. It has no position check, so each word suppresses that handle in every file type — and a recall hunt confirmed the cost is real, not hypothetical: `@yields` is a GitHub account credited in a package CHANGELOG in the same shape as 20 other real handles, and the extension silently removed it. The residual false positives (`@returns` 4,420, `@default` 595, `@linkcode` 536) belong to that family and are left alone on purpose.
- **ssn:** the concatenated-SSN path is now gated on the file's TYPE instead of on the path containing the substring `.docx`. The old gate was wrong in both directions, and which direction mattered was settled by measurement rather than by argument. **What the path is for:** two adjacent fields each holding a bare 9-digit number, read back with `--preprocess-only` — `.docx` two `<w:r>` runs give `449874100130075728` **glued**, while `.pptx` gives a space and `.xlsx` gives a tab. So Word run concatenation is the only extractor here that produces an 18-digit run from field adjacency; the issue's premise that "`.xlsx` extraction concatenates cells by construction" does not hold for this codebase. **Why the path was not removed and not ungated:** forcing the gate on gave 145 → 147 findings across 3,000 real text/code/doc files (22MB, +2 and both false), but **0 → 3,114** on a single 125KB log carrying 2,000 18-digit runs — an id pair or an epoch pair is ordinary in a log, and `couldBeSSN` on both halves is far too weak to carry that. So the rule stays, narrow, and only the looseness is fixed: `filepath.Ext` against `{.docx, .docm}`. `sheet.docx.csv` goes from **2 findings to 0**, while the log and the 3,000-file corpus report **identically to before** (0 and 145) — no widening, no recall loss. `.docm` is included because it is the same format and the same extractor ([#497](https://github.com/awslabs/ferret-scan/issues/497) admits it to the pipeline); `.xlsx`/`.pptx` are excluded because they measurably separate fields, and the legacy `.doc` because whether its OLE extraction glues has not been measured and a gate is the wrong place to guess. Closes [#460](https://github.com/awslabs/ferret-scan/issues/460).
- **cli, formatters, intellectualproperty:** a scan whose detection was **narrowed by config** now says so, in every channel a reader might have ([#293](https://github.com/awslabs/ferret-scan/issues/293) direction 3). #603 made the *provenance* visible — which config governed the run — and this is the complementary fact: **what that config switched off.** Measured on the parent commit, one copyright notice, `--checks INTELLECTUAL_PROPERTY`: with no config, 1 finding; with a discovered `.ferret-scan.yaml` disabling `copyright`, **0 findings at rc 0** with 109 bytes of stderr naming the config but describing only what it *could* do; and with the same file passed as **`--config`**, **0 findings at rc 0 and ZERO bytes of stderr**. That third row is why the provenance note could not cover this: #603 deliberately stays quiet for an explicit `--config` on the ground that the operator chose the file, but a CI job consuming `"results": []` from that run did not choose it and had no way to tell a clean scan from a narrowed one. Disclosed now on **stderr**, in **`stats.disabled_detection_types`** for `json`/`yaml`, and in **SARIF** as a `toolExecutionNotifications[]` entry under a new `ferret-scan/detection-disabled-by-config` descriptor at level `warning` — SARIF because it is the format most likely to be read by a machine with nobody watching stderr, which is exactly the reader at risk. Ungated for the reason TM-13 gives for the provenance note: it is a statement about what governed the scan, not progress output, and `IsPrecommitEnvironment()` is true from environment variables alone, so a gated disclosure takes no flag to suppress — verified silent under neither `--quiet` nor `PRE_COMMIT=1`. **Sourced from the configured validator, not from re-reading config**, and that distinction is load-bearing: `disabled_types` is honoured by the intellectual-property validator ONLY, so a config-derived disclosure would announce reduced coverage for any validator whose section happened to carry the key, and a disclosure naming a cause that did not occur sends the operator to fix something that works. Verified: the key under `email` stays silent, and so does an `intellectual_property` block when `--checks` excludes that validator, because nothing ran. **A second, opposite defect fixed alongside it:** an unrecognised sub-type name was silently inert — `Configure` lowercases and stores whatever it is given with no validation, so `disabled_types: [copyrite]` left copyright detection **running** at 1 finding, rc 0, with nothing said, while `warnUnknownConfigKeys` saw a correctly-spelled *key* and had no reason to look at its values. That now warns, names the five valid values, and is worded so it cannot be mistaken for the suppression message. Guarded by an AST walk over `validator.go` asserting that the disclosable list and the sub-types the validator actually consults are the same set in both directions — a regex cannot do it, because the four pattern names are looked up through a **variable** (`v.disabledTypes[ipType]`) and only appear as literals in the `ipPatterns` composite literal, so a sixth sub-type added there would be honoured by the validator and invisible to the disclosure: silently disablable detection, which is what #293 is about, reintroduced one sub-type at a time. Both disclosure orders are sorted and pinned by a 40-repeat determinism test, and every key is `omitempty`, so a scan with nothing disabled is byte-identical to before. Does **not** close #293 — the opt-in gating of a config found inside the scan target (direction 2) is a threat-model call reserved for the maintainer, and the `--stdin` path builds no statistics block so it gets the stderr line only.
- **driverslicense:** report a licence whose label is written the way JSON, REST payloads and ORM exports write it. `driversLicenseNumber: D1234567` reported **nothing** — no keyword matched, so the DL gate never opened, and because only reported findings reach the redactor the licence stayed in cleartext with nothing saying so. On a realistic JSON export carrying two licences the scan found **0 findings and wrote no redacted file at all**; it now reports both and redacts both. The cross-line window (a bare label alone on the line above its value) had the identical gap. **The mechanism, and it is not a bug in `kwmatch`:** a keyword's spaces may match zero separators, so a keyword finds the concatenated spelling of itself — but the concatenation must equal the WHOLE word. `drivers license` yields `driverslicense` and did find `driversLicense`; appending `Number` makes the word `driverslicensenumber`, which no two-word keyword can reach, and every DL keyword was at most two words. Six three-word forms were added (`drivers license number`, `drivers licence number`, `driver license number`, `driver licence number`, `driving license number`, `driver's license number`); measured, 0 findings became 1 for all five failing spellings, while the spaced, snake_case and apostrophe spellings are **unchanged at 85-95**. **The issue's own premise was refuted by measurement**, which is worth recording: [#438](https://github.com/awslabs/ferret-scan/issues/438) was filed against the APOSTROPHE in `driver's license`, but the apostrophe spellings already worked, the two failing spellings contain no apostrophe, and making the apostrophe optional in the shared matcher — applied and measured on the unchanged vocabulary — reported **0 findings still**, because the vocabulary had no three-word keyword to concatenate however the apostrophe is treated. So the shared matcher is deliberately untouched, and only the false claim in its doc comment is corrected: `keywordWord` stated the concatenation of `driver's license number` was `driverslicensenumber` when it is `driver'slicensenumber`, and that wrong example is what made the gap look already-closed. A test now pins both halves of the real asymmetry (an apostrophe is part of a word in `keywordWord`, a boundary in `isWordByte`) so neither can be changed alone. **Widening a positive keyword can only add findings, never silence one**, so this needed no suppressor review — the same edit to `negativeKeywords` would be governed by the opposite rule. Measured on 901 real files from the host (401 licence-dense documents, 500 JSON/JS): **0 gained, 0 lost**, and the like-for-like cost of six more keywords is **1.02x over 15 interleaved pairs**, inside the noise of the measurement. One known consequence, tracked separately: the concatenated spellings land at 65 MEDIUM rather than 95, because the function that counts keywords for SCORING uses the strict matcher while the one that opens the GATE uses the flexible one — redaction still covers the finding, but a report gated on `--confidence high` shows it as clean. Closes [#438](https://github.com/awslabs/ferret-scan/issues/438).
- **redaction:** a reported value is no longer redacted at the WRONG occurrence and left in cleartext. `tryExactMatch` and `tryFuzzyMatch` in `internal/redactors/position/correlator.go` resolved a match with a **document-wide** `strings.Index`, ignoring the `Line` they were handed, so they always returned the FIRST occurrence of the value whatever line it was reported on. Where a value occurs more than once that answer is wrong, and the wrong offset reached the redactor. Measured on a two-line file — `creditcard VISA 4532 0151 1283 0366` then `Call 0151 1283 0366 for support.` — the PHONE reported at **HIGH 100** on line 2 was resolved to offsets 21-35, which lie inside line 1, so **line 2 came back byte-identical to the input** with `Success: true` at rc 0 and no disclosure, on **all three strategies**. Only reported findings reach the redactor, so a value it skips is left in cleartext with nothing saying so.
  **The uniqueness penalty that exists to catch this was bypassed by exactly 0.0.** For a value occurring twice, `exactMatchConfidence(2)` = `0.95*(0.5+0.5/2)` = **0.7125**, below the 0.8 gate at `plaintext/redactor.go:229`, so the exact path was correctly REJECTED — but `calculateFuzzyMatchConfidence` returns `0.8*1.0` = **0.8** for an edit distance of 0 and the gate is `>=`, so the fuzzy path admitted the same offset the exact path had just refused. Both paths are now scoped to the reported line, rather than relying on a confidence gate to reject a wrong answer.
  **A second harm, same cause:** resolving the line-2 report onto line 1 rewrote the bytes the VISA replacement was about to rewrite, so the VISA then found text that no longer matched and its replacement was **silently skipped** — the log recorded `text_mismatch_warning` instead of `redaction_applied`, and line 1 read `4532 **** **** 0366`, which is the PHONE's mask landing in the wrong place rather than the card being redacted. Across 734 real redacted files the count of skipped replacements fell **36,234 -> 2,381**; note that not every mismatch is a defect, since a contained match legitimately mismatches once its enclosing match has masked those bytes.
  Measured across **1,009 real text files** producing 734 redacted outputs and 28,456 reported lines: lines left **completely untouched where a finding was reported** fell from **368 across 116 files** to **2 across 2 files**, and the 2 that remain are a separate defect ([#522](https://github.com/awslabs/ferret-scan/issues/522) — already-masked text re-detected as a secret and "redacted" asterisks-for-asterisks, where no value is at risk). Detection is **bit-identical**: 57,786 findings on both binaries, 0 lost, 0 gained. The scoped form is also consistently **faster** — 1.08x to 1.48x across 1,000-8,000 matches, never slower, because resolving document-wide took two whole passes per match and scoping takes one plus per-line work; the residual superlinear growth is pre-existing and not addressed here. A document-wide fallback is kept for a match whose recorded line does not contain its text (a bounded or consolidated match, or extractor line drift), so such a match is still located and still redacted exactly as before. Closes [#519](https://github.com/awslabs/ferret-scan/issues/519).
- **video:** scan a video container between 100MB and 500MB, which was refused before the extractor that supports it. Two ceilings already said 500MB — `meta-extract-videolib.MaxFileSize` and `preprocessors.DefaultResourceLimits().MaxVideoFileSize` — and **neither was reachable**, because every file met the flat 100MB gate first and was refused there, so the tool declined to scan files it was fully capable of scanning. Unlike [#355](https://github.com/awslabs/ferret-scan/issues/355) the refusal was correctly disclosed (`files_not_examined: 1`, exit 3 under `--fail-on-incomplete`), so this is a **recall loss, not a silent miss** — but nothing reported is nothing redacted, so the value still ends up in cleartext. Measured on a real 205MB `.mov` (a GarageBand lesson asset with metadata written by `exiftool`) against a 7MB cut of the **same file carrying the same metadata**, so size was the only difference between the two inputs: **7.3MB reported 2 findings including an SSN at HIGH, and 205.7MB reported 0**. Four more real files confirm the recovery end to end — macOS `Tahoe Day.mov` (162MB), two macOS aerial wallpapers (453MB, 445MB) and two GarageBand lesson assets (150MB, 205MB) all went from `files_processed: 0, files_not_examined: 1, exit 3` to `files_processed: 1, exit 0`. This host holds **630 videos in the 100–500MB band**, every one of them previously declined. Video is exempt because the file's size was never what bounded the work: the extractor parses `moov` and seeks past `mdat`, so memory is `O(min(|moov|, 32MB))` and independent of length — **measured peak RSS 29MB for a 453MB file, flat from 150MB to 453MB**, at 0.35–0.87s wall. The `moov` fraction across five real files is 0.184–0.222%, so a full 500MB file implies a ~1.1MB `moov` and the 32MB parse bound keeps ~28x margin; the 162MB case has its `moov` **last, at byte 169,820,847**, and is still reached, so admitting the file is not vacuous. The gate is now **one type-aware function** (`router.MaxSizeForPath`) that all gates derive from rather than a constant per gate, because two size gates disagreeing is exactly what [#355](https://github.com/awslabs/ferret-scan/issues/355) was: the refusal message names the limit that actually refused, so a 600MB video reads `max size: 500MB` and not the 100MB it already cleared. `classifySymlink` now derives the limit from the **resolved target** rather than taking it as a parameter — the caller cannot know what a link resolves to, so a symlinked 200MB video would otherwise have stayed refused while the same file named directly was scanned, which is the inconsistency [#326](https://github.com/awslabs/ferret-scan/issues/326) was filed for. Three deliberate exclusions, each recorded rather than left to look like an oversight: **audio is not exempt** (capped 100MB by three more gates downstream; measured on 150MB and 450MB files a raised ceiling yields zero additional findings, which is the allowance [#355](https://github.com/awslabs/ferret-scan/issues/355) *removed*), **`--stdin` is not** (no filename to take a type from beyond the caller-invented `--stdin-name`, and it refuses binary content anyway), and **web uploads are not** — that path *materializes* the bytes into a temp file before reading them, so the allowance would bound attacker-supplied bytes by an attacker-supplied filename; it refuses more than the CLI and discloses the refusal, and raising it needs a compensating control rather than a bigger number. Closes [#410](https://github.com/awslabs/ferret-scan/issues/410).
- **formatters (breaking, yaml keys):** `ScanStats` fields now carry `yaml` tags matching their `json` ones, so the yaml report spells them `total_files`, `files_processed` and `files_not_examined` instead of `totalfiles`, `filesprocessed` and `filesnotexamined`. `ScanStats` had only `json` tags, so `yaml.v3` fell back to the lower-cased Go field name: a consumer written against the documented JSON schema found nothing under `files_not_examined` while a differently-spelled key sat beside it reading zero — worse than the field being absent, because it looked present. The missing tag also dropped `omitempty`, so yaml emitted `files_not_examined: 0` where json omitted it; that is now consistent too.
- **images:** read PNG text chunks, and stop treating a missing EXIF block as an absence of metadata. A PNG keeps its descriptive text in `tEXt`/`zTXt`/`iTXt` chunks and normally has no EXIF at all, so a 210-byte PNG with an SSN in `tEXt`, a phone in `iTXt` and a card in a COMPRESSED `zTXt` reported **0 findings at exit 0** while exiftool read all three; it now reports SSN, PHONE and VISA. The compressed one is the case that shows why this needed a chunk reader rather than another byte scan — the value is not in the file's bytes at all. Separately and more widely, `ExtractExif` returned the moment `exif.Decode` failed, which made the four raw scans below it unreachable for ANY image without EXIF: a 426-byte JPEG carrying only an XMP packet reported 0 findings while the already-present `extractXMP`, called directly on the same bytes, returned the value. That code existed and simply never ran. A decode failure is now recorded rather than fatal, and the original error is still returned when nothing else found anything — so a genuinely empty or invalid file behaves exactly as before. Bounds, because a chunk length is a producer-chosen `uint32` and `zTXt` is deflated: the declared length is clamped to the bytes actually present, and recovered text is capped at 1MB per chunk and 4MB per image. Measured, a 509KB PNG can declare a `zTXt` that inflates to 512MB — 1029x, near zlib's ceiling. The JFIF comment scan is now confined to JPEG, which is a false-positive fix rather than a restriction: it matches the 2-byte marker `FF FE` and then TRUSTS the 2-byte length behind it, so a chance hit in compressed data yields a large payload rather than nothing. Measured on a 51,700-byte macOS icon it emitted 51KB of pixel data as a comment tag and the validators reported `TWITTER` at confidence **100** three times from handles present nowhere in the image. `extractIPTC` shares the 2-byte-marker shape and is deliberately NOT gated: gating it too was a first attempt that cost real recall — across a 4,000-file real-image sample it lost 41 TIFF findings, 40 being false positives worth losing and one being genuine (exiftool reports a photographer's name as By-line on an Xcode `.tiff` that this tool reported at PERSON_NAME 92). Unlike the JFIF scan, IPTC validates what it matches — the record type must be one of four values and the payload printable — so marker length alone was the wrong discriminator; what the scan does after matching is. Verified on a 4,000-file random sample of 28,619 real images under `/System`, `/Library` and `/Applications`: findings 462 -> 1,375, and **HIGH-band findings went DOWN, 120 -> 92** — the gate removes 35 pre-existing false positives (2-character `@xx` handles and IPv6-looking fragments read out of TIFF pixel data) while adding 4 real ones. The 35 lost findings are all false positives and **no real value was lost**. The new HIGH findings are genuine and reachable by nothing before: a live Apple employee address and `(c) 2010 Apple, Inc. Internal` in the 18,684-byte XMP packet of a PNG shipped inside Numbers.app. An earlier draft of this entry said findings were "all in the LOW band, none HIGH or MEDIUM"; that was an artefact of capping the corpus at 1,200 files, which excluded every file carrying a real XMP packet. Closes [#456](https://github.com/awslabs/ferret-scan/issues/456).
- **passport:** detect standard ICAO 9303 passport MRZ lines (e.g. `P<GBRSMITH<<JOHN<<…`). The detection regexes required a letter immediately after `P` (and the TD3 pattern required three), so a real `P<`-prefixed MRZ never matched and standalone MRZ lines were missed entirely. The fix validates the embedded 3-letter issuing-state code and treats a structurally-valid MRZ as self-evident context — guarded by a structural check so long uppercase tokens (API keys, hashes) that merely start with a country-code-shaped substring are not newly false-positived.
- **driverslicense:** a licence label earns the same confidence however it is spelled. The label boost (+75, taking a finding from the base of 20 to 95) was awarded by matching **eleven exact substrings** — `drivers license:`, `dl:`, `license number:` and eight more — and every one carries a literal space and colon, so the same label written any other way missed all of them and fell through to the generic keyword arm at +45/+55. Measured at HEAD, one label per line, identical value: `drivers license:` **95 HIGH**, `Drivers License:` 95, `drivers_license:` **75 MEDIUM**, `drivers-license:` 75, `driversLicense:` **65 MEDIUM**, `DriversLicense:` 65, `dlNumber:` 65 — **three bands for one label**, decided by the writing convention of whoever produced the file rather than by the evidence. camelCase and snake_case are the default key styles of JSON, REST payloads and ORM exports, so the two conventions that lost are the two a machine-generated export uses, and a consumer gated on HIGH saw the spaced form while missing the rest. All seven now report 95. **The mechanism in the issue was wrong and is corrected here:** #553 attributed the spread to `findKeywordsOnLine` using the strict matcher, but that function does not feed confidence at all — `AnalyzeContext` does, and it already used the label-flexible matcher. `drivers_license:` and `drivers license:` yield the *identical* keyword set (`[license, drivers license]`) and still scored 75 versus 95, which is what ruled the keyword count out. **The fix is an additional arm, not a replacement**, so no line that scored 95 can stop doing so: the boost is also earned when the text before the line's first `:`, `#` or `=` is a licence label, matched with `kwmatch.ContainsLabel` so every convention of it counts. That arm is deliberately **narrower** than the literals in one respect — the literals are a raw `strings.Contains` over the whole line, while this requires the **label position**, so `D1234567: issued under a drivers license` does not qualify (there the licence words follow the separator and are the value). It is bounded at 64 bytes, because otherwise a sentence ending in a colon would occupy the label position and defeat the separator requirement that excludes prose in the first place — verified: a 90-byte sentence mentioning a licence and ending in a colon stays at 75. Bare `license` is deliberately not one of the boost labels (it could be software, fishing or gun), and `Software license:`, `Business license:`, `Fishing license:`, `License:` and `"license": "MIT"` are all **unchanged**. Measured across 901 real files from the host (401 licence-dense documents, 500 JSON/JS): **0 findings gained, 0 lost, 0 confidence changes** — and the precondition is stated rather than implied, since neither corpus contains a DL label followed by a separator, so that zero proves no false positives and not that the new arm fires. The **column-header** path was already convention-insensitive (the same label as a CSV header scored 100 for all three spellings, before and after), so this was the inline label lagging behind it. Second, smaller half: `Context.PositiveKeywords` was built with the strict matcher and so was **empty** for a camelCase label — that list is consumed only by the formatters, the text report's "Supporting keywords:" line and SARIF's `positiveKeywords` property, so a reviewer was shown a finding with no stated supporting evidence even though the validator had matched a label to raise its confidence. The positive call site now uses a label-flexible `findLabelsOnLine`; **the negative call site deliberately keeps the strict matcher**, because widening a suppressor silences real values rather than finding more of them, and a test drives `ValidateContent` to assert which matcher the caller chose — asserting the two functions differ was not enough and let that mutation survive. The blast radius is bounded by a property worth knowing: the flexible matcher only widens **spaces**, so it is identical to the strict one for a single-word keyword; the difference is confined to 9 multi-word positives out of 17. Also corrected: three of the five rows in this validator's published confidence curve were wrong independently of this change — `DL:` is 95 not 90, bare `License:` is 65 not 40, and a bare licence number with no context is **not reported at all** rather than scoring 20, which the same section's design note already implied. Closes [#553](https://github.com/awslabs/ferret-scan/issues/553).
- **coverage:** a directory entry that is not a regular file is now counted and disclosed instead of being dropped. The walk had `if IsRegular() { … } else if ModeSymlink { … }` and **no else**, so a named pipe, socket or device node fell past both branches — out of `FilesToProcess`, out of `SkippedFiles`, and out of every counter, with nothing printed. Measured: a directory holding one `.txt` and one named pipe reported `total_files: 1`, `files_not_examined: 0` and exit **0**, which is **byte-for-byte the same accounting as the same directory without the pipe** — so the entry was indistinguishable from not existing, and `--fail-on-incomplete` also exited 0. Now `total_files: 2`, `files_not_examined: 1`, and `--fail-on-incomplete` exits **3**. This is the same defect the symlink branch was added to fix in [#326](https://github.com/awslabs/ferret-scan/issues/326), one branch over, and that branch's own comment describes it exactly. The entry is deliberately **not read** — reading a FIFO can block for the life of the process and opening a device node is not something a scanner should do — so the fix is to disclose the decision, not to act on the entry. A seventh cause, `not a regular file`, was added rather than reusing an existing one: `symlink not followed` would be a false heading because there is no link (the entry **is** the pipe), and `cannot read` would assert a failure that did not happen. The detail line names the kind — `not a regular file (named pipe)` — because the operator's next step differs: a pipe in a scanned tree is usually incidental, while a Windows junction or mount point means a whole subtree was not traversed. `router.DescribeFileMode` is reused for that rather than copied, so the walk and the router cannot describe the same object differently. The partition is exhaustive **by construction**: `os.FileMode.IsRegular()` is true iff no type bit is set, so an object type Go learns to report later reaches this branch and is named rather than dropped — which is also how a **Windows junction** is handled, since Go reports one as `ModeIrregular` and not as a directory (verified in `os/types_windows.go`; junctions are ordinary on Windows — `C:\Users\All Users`, volume mount points, OneDrive roots — so this branch is more reachable there than the FIFO case is on POSIX). The cause is mapped through all four parallel enums, because both mapping functions have a `default` arm that answers "cannot read": that is exactly how `symlink not followed` came to render as `cannot read` in every machine format while the text report disagreed. Note the CLI's `json`/`yaml` still omit the structured per-file `not_examined` list for **every** cause, which is unchanged here. Closes [#485](https://github.com/awslabs/ferret-scan/issues/485).
- **config:** remove `platform.<os>.config_dir`, which **cannot work by construction** ([#641](https://github.com/awslabs/ferret-scan/issues/641)). It was parsed, carried validation code, shipped in `examples/ferret-windows.yaml` and was documented in four places — and never consulted. Measured on one copyright notice with `--checks INTELLECTUAL_PROPERTY`, against a second config in another directory disabling the `copyright` sub-type: an empty user config dir gives **1** finding, `FERRET_CONFIG_DIR` pointing at that directory gives **0** (it works), and `platform.unix.config_dir` pointing at the same directory gives **1** — ignored entirely. **The reason is structural, not an oversight:** a config-directory override read *out of* the config file asks the file where the file lives, which is why `GetEffectiveConfigDir` — the function that existed to serve it — had **no caller anywhere in the tree**. `FERRET_CONFIG_DIR` meets the same need and works precisely because an environment variable is readable *before* the config is. **`temp_dir` is kept**, and its asymmetry with `config_dir` is deliberate: the temp directory is not needed in order to *find* the config, so an override read out of the config is coherent for it, and it is wired through `paths.tempDirOverrideValue`. Removing the field rather than leaving it parsed-and-unused is what makes the situation **visible** — a config carrying the key now reports `Warning: unknown config key "config_dir" — ignored (check for a typo)` where before it said nothing at all, and silently ignoring a key an operator deliberately set is the worse of the two failures. This is the same treatment, and the same reasoning, that `use_appdata`, `system_wide_install`, `create_shortcuts`, `add_to_path`, `long_path_support` and `use_xdg` already received in this struct; the comment that survived them claimed *"the directory overrides below are the two that have a meaning here"*, true of one of the two and now accurate. The four documents that told readers to set it now point at `FERRET_CONFIG_DIR`, including `docs/development/creating_validators.md`, which showed it under `validators: yourvalidator:` — never the right block. The repo's own `TestShippedConfigsHaveNoUnknownKeys` caught the shipped example when the field was first deleted without touching it, which is the guard working. **One claim dropped after failing to reproduce it:** I expected an invalid value to be *rejected* by the surviving `validateWindowsConfig`/`validateUnixConfig` blocks, making the key "validated and then ignored" — measured, `config_dir: "../../etc"` exits 0 with nothing on stderr, so that path is not reached on this route; the blocks are removed with the field and the claim is not made. **A separate pre-existing defect on the adjacent lines is left alone deliberately:** those same examples show `temp_dir: "%TEMP%\ferret-scan"`, and platform paths are used **verbatim** — `os.ExpandEnv` is called only in `resolveWindowsEnvVar`, for environment variables, and would not expand `%VAR%` syntax anyway — so the example would create a directory literally named `%TEMP%\ferret-scan`. That is the exact trap the #555 work recorded, surviving in four documents; it is a different key with a different fix, and folding it in here would hide it.
- **coverage disclosure:** the reason a file was not fully examined is now stated by whatever produced the record, instead of being recovered by every consumer from prose. Measured by feeding each producer's real string to the classifier that actually sees it, **8 of 14 came back with a cause other than the one the producer meant** — six from a classifier's default arm, which returns `coverage cut short` and so asserts a file was PARTLY scanned. A worker panic, a missing router and a `stat` failure on `ELOOP` are none of them partial scans. Four consequences fixed together. `internal/core` described a loss using the NAME OF THE FIELD it read the record out of, so a file whose body could not be parsed was reported as read-and-found-empty: measured on a valid OOXML package with no `word/document.xml`, `no document text extracted from …` becomes `cannot parse: …` (#432). The `.docx`/PDF error paths and the router's own refusals now carry their cause rather than being mis-classified (#412). `pkg/scan.Result` gains `NotExamined[]` with `{Path, Cause, Detail}`, where a caller previously had one bool and one prose line naming a single file — so a scan with one unreadable file and forty partly-scanned ones told it about one (#391). The web UI's `/scan` response gains `not_examined[]` with the same shape, having previously collapsed six causes into a bool and a sentence (#417). `Cause` crosses both public boundaries as a **string**, spelled identically to what the CLI prints, so a phrase carried from a browser or a library caller into a grep over CI logs matches; empty means no cause was stated and should be read as unknown. Both fields are omitted on a complete scan, so clean output is unchanged. The six user-facing spellings are untouched — they are asserted across the suite and documented for operators; what changed is which one a given file gets. A producer this work has not reached keeps the historical wording exactly, via a fallback that has its own test. Closes [#432](https://github.com/awslabs/ferret-scan/issues/432), [#412](https://github.com/awslabs/ferret-scan/issues/412), [#391](https://github.com/awslabs/ferret-scan/issues/391) and [#417](https://github.com/awslabs/ferret-scan/issues/417).
- **api (breaking, minor):** `redact.ValidCheckNames()` no longer advertises `SOCIAL_MEDIA` (18 → 17 names), and `redact.NewEngine(EngineOptions{Checks: []string{"SOCIAL_MEDIA"}})` now returns a `"no validators enabled"` error instead of a live engine. The SOCIAL_MEDIA validator ships no built-in patterns — its only pattern source is `validators.social_media.platform_patterns` in a config file, and `NewEngine` deliberately builds with a nil config — so it could never produce a finding on this in-memory path. A caller selecting it got a successful call, an empty finding list, and the input returned verbatim: a redaction library reporting success on cleartext, indistinguishable from clean input. `METADATA` already failed closed for the analogous reason (needs filesystem access); this makes the two consistent. Callers who need social-media detection should use `pkg/scan`, which loads project config. The CLI's `--checks SOCIAL_MEDIA` and config-file `checks:` values are unaffected — those come from `core.CheckNames()`. A new test drives a positive fixture through `Engine.Redact` for every advertised name and asserts both that a finding is produced and that the output changed, so the list cannot silently start lying again.

- **metadata:** a sensitivity marking carrying harmless decoration no longer scores HIGH. `Confidential - Draft`, `Confidential FY25`, `Confidential (Rev 3)` and — the dominant shape in practice — an organisation-prefixed label such as `Amazon Confidential` were reaching **100 HIGH**, indistinguishable from `Confidential - Project Nightjar acquisition`, which actually discloses something. Following #307, which demoted the *bare* marking, the remaining rule asked whether every token was a known marking, so any decoration read as content. It now removes the marking phrases and grades what remains by SHAPE — at most one ordinary word, a stem fused to a small number (`FY25`, `v2`), or a stem plus a small number (`Rev 3`) — so no vocabulary of decoration words is needed and an unrecognised shape keeps the full weight. Measured over 714 real Office/PDF documents: METADATA findings **HIGH 194 → 81, MEDIUM 1272 → 1385**, with **0 findings gained, 0 lost and 0 scores raised**; all 113 demoted rows are an org-prefixed or ALLCAP label, and none contains an email, a path or a digit run. Disclosures are untouched — a value naming a project, a person, an address or an account number still scores 100. A marking is demoted, never vetoed, and redaction is confidence-blind, so a demoted value is still masked in the redacted copy. Known limitation: a one-word remainder cannot be told from a status word, so `Confidential - Nightjar` is graded as decoration (zero occurrences in the 714 documents; still reported at MEDIUM, still redacted). ([#320](https://github.com/awslabs/ferret-scan/issues/320))
- **tests:** the quadratic-confirmation control no longer fails on a cold measurement. `TestConfirmationStillCatchesAGenuineQuadratic` exists to prove the confirmation step added by #546 still detects a real O(n^2) regression, and it was failing on **ubuntu and windows** while passing on macOS — reading **6.46x, 7.30x and 7.71x** against its own 8.0 floor, and reporting "the fixture is too small to be a meaningful control" for a fixture whose median is 14.3x-16.2x. **The fixture was never the problem; the measurement was.** The trigger reading is the first thing this package times, so on a cold or contended runner the BASE absorbs one-off cost that the 4x-larger `big` reading does not pay in proportion: measured, CI's base was 11.7-15.2ms against 2.9-4.7ms locally while `big` was only ~2.3x its local value, and that asymmetry alone collapses a 16x ratio to 7x. Allocation was ruled out rather than assumed — pre-sizing the output slice moves the ratio 15.79x -> 15.90x and the loop makes only 12 allocations. Two changes, and the second is the one that matters: a **discarded warm-up pair** before the trigger reading, and the single-sample `Fatalf` is **removed**. That fatal fired on ONE wall-clock pair, before the median was ever computed, in a file whose own comment says a single pair is not a statistic — so the control was strictly weaker than the guard it validates. The median assertion that remains is stronger and is what the guard actually judges. Verified in both directions: hoisting the rescan out of the loop (making the fixture linear) still fails the control at a **4.18x median**, and under deliberate CPU contention at load 4.78 the medians read 15.5x-16.0x — tighter than before the warm-up, which is the noise the warm-up removes. Pre-existing on main; it surfaced on [#565](https://github.com/awslabs/ferret-scan/pull/565) and [#567](https://github.com/awslabs/ferret-scan/pull/567), neither of which touches this file.
- **redaction audit:** `redacted_file_hash` in the audit log is now populated, so the log attests to the artifact that was actually written. `SetRedactedFileHash` existed and had **no callers**, so the field was empty in every audit log ever produced, for every redactor and every file type — the log recorded the input's digest and a list of replacements, but nothing tied it to the bytes a downstream consumer receives, which is the only reason a compliance reader opens it. Set in `CreateAuditLog` via the existing streaming `HashFile`, which is reached from `AddRedactionResult` only after the redactor has returned successfully, so the output is already on disk (verified by recomputing the digest with an independent sha256 over the written file, not by comparing `HashFile` to itself). Both hash fields are now `omitempty`: a redactor may legitimately decline to write an output — the Office redactor refuses a partial redaction rather than emitting a leaky file — and a declared-but-empty field cannot be told apart from a computed-empty one, whereas a sha256 is never legitimately empty, so absence now means exactly "no artifact to attest to". A refused redaction never reaches the audit log at all (`total_documents: 0`), so no misleading entry is written either. Closes [#401](https://github.com/awslabs/ferret-scan/issues/401).
- **office:** inflate each embedded part once per scan instead of twice, bound the embedded part COUNT at 4,096 per container, and correct `embedded.BudgetBytes`' comment, which claimed to be a whole-traversal budget while the code grants a fresh per-container allowance. Every part used to be written to a temp file twice — once to decide metadata membership, once for scanning — so a 2-part `.docx` produced 4 temp files; the parts are still inflated for the admission verdict (it decides `EmbeddedMediaCount` and the `EmbeddedMedia_N_*` indices, which validators scan) but no longer written to disk. Measured: 40 parts x 5 MB 390ms -> 290ms, 2,000 tiny parts 2110ms -> 1390ms, output byte-identical on 381 real Office documents carrying 2,675 embedded parts. Separately, neither existing cap bounded the part COUNT — an empty part charges nothing against the 50 MB per-part cap or the 200 MB byte budget — so a 25 MB `.docx` declaring 200,000 empty parts cost 184s and 1.18 GB RSS; with the cap, 4.1s and 156 MB. 4,096 is ~11x the largest part count in 420 real Office documents (361), and report output is byte-identical across all 420. Parts past the cap are DISCLOSED on their own line with their own cause, naming the container's true total, never dropped silently. Closes [#379](https://github.com/awslabs/ferret-scan/issues/379).
- **tests (in-tree scratch):** six tests no longer write scratch directories into the working tree, and four of them no longer pass when the extractor they depend on is absent. `internal/router` (4) and `internal/core` (2) built their `.docx` fixtures with `os.MkdirTemp(".", …)`, so a directory appeared and vanished inside `internal/` while other packages ran. Under `go test ./...` that raced the documentation guards, which walk `../internal`: `walk ../internal: open ../internal/router/structured-sections-3058054452: no such file or directory`. **Demonstrated deterministically rather than waited for** — churning that exact directory name while the guard runs fails it in **5 of 6 runs on `main` and 0 of 6 after the fix**; a narrower 12-run repetition of just the three packages reproduced it 0 times, which is why the churn harness was built instead of retrying. The failure lands on branches that touch neither package, so it reads as an unrelated flake. A killed test also left the directory behind: `kill -9` while it exists leaves `internal/router/determinism-fixture-2662203887/`, which `git status` reports as untracked and `git add -A` would commit. **The comments justifying the repo-relative path were describing deleted code.** All six cited an Office metadata extractor denylist on `/var`, `/tmp` and `/home` — where `t.TempDir()` resolves on every CI platform — and one propagated the belief by naming another as precedent. That denylist was removed in #238 because it broke `--file ~/report.docx` on Linux, and `validateFilePath` now refuses only a leading `..` and `://`. Measured before changing anything: a byte-identical `.docx` yields the same findings, `AUTHOR_INFO` included, from `t.TempDir()` and from a repo-relative directory, and `AUTHOR_INFO` can only come from the metadata extractor. **Restoring that denylist as a mutation exposed a second defect**: 6 of the 11 affected tests still passed, so they had been relying on the fixture location as an unenforced precondition. Four are fixed, each verified to fail under the mutation and pass at HEAD. `TestProcessFile_ContainerBodyPrecedesMetadata` asserted a body/metadata ordering behind a `t.Skipf` on single-section output, so it reported success for the exact regression it pins — the skip is deleted, because one section is now a defect rather than an environment. `TestProcessFile_ContainerOutputIsReproducible` gains a check that every iteration combined both preprocessors, since all three constructs #179 ordered live behind the metadata path and a single-section extraction is reproducible for free. `TestConfidenceIsIndependentOfUnrelatedFindings` asserts that the "withmeta" document really carried an unrelated finding, or there is nothing for the secret's confidence to be independent OF; it reads the scan's own result rather than a package global that every call overwrites, because a review found the first draft false-fired on a semantically neutral statement reorder. `TestDocxWithNoBodyPartIsFlagged` wires in **both** real producers: the warning-carrying success arm is unreachable when the only preprocessor errors, so the test was green with its own flagging mechanism deleted; its three-way switch is replaced with unconditional assertions that the route succeeded, a producer existed, and the warning names the missing body part. Two were deliberately left alone after adversarial review argued them down: `TestForgedHeaderDoesNotChangeTheDetectedTypeSet` and `TestForgedSectionHeaderCannotRemoveFindings` would only have gained guards already covered by siblings that do fail under the mutation. Finally, the one walk that actually broke — `evgProductionNames`, which reads `../cmd`, `../internal` and `../pkg` — now skips a vanished entry instead of failing the suite; its `len(out) < 5` floor still fails loudly if the walk stops finding anything, verified by pointing it at three missing roots. The other Go-source walk already tolerated `ENOENT`, and the three that read `../docs` are untouched because no scratch is created there. Closes [#577](https://github.com/awslabs/ferret-scan/issues/577).
- **encoding (legacy single-byte files):** a file in a legacy single-byte encoding — Windows-125x, ISO-8859-x — was never *classified* as one, so its bytes were never decoded: they stayed invalid UTF-8 and were then destroyed on **both** input channels. Scanning by path, `strings.ToValidUTF8(content, "")` **deleted** every invalid byte, and in a single-byte file that is every non-ASCII byte, so `Employee José García` was scanned, scored and written back as `Employee Jos Garca` ([#668](https://github.com/awslabs/ferret-scan/issues/668)). Piping the same bytes through `--stdin` took different code to the same loss: a bare `strings.ToValidUTF8(content, "\uFFFD")` turned all ten accented bytes of a test roster into replacement runes, under a comment claiming it matched "what plaintext_preprocessor does for files". Both channels then reported **2** findings where the file really holds 3 — `José García` cannot match `PERSON_NAME` once its accents are gone — so under the sink rule this was a detection gap that left a real name unredacted, not only a corruption of the output. `DetectTextEncoding` now returns an `EncodingLegacy8Bit` verdict and both channels decode through it **losslessly**: byte `b` decodes to `rune(b)`, any rune below U+0100 encodes back to that byte, a total bijection over all 256 values, and `--stdin` re-encodes on the way out so the redacted stream is byte-identical outside the spans that were redacted. Deliberately a Latin-1 identity mapping rather than true CP1252, because the goal is byte fidelity, not display fidelity — CP1252 leaves 0x81, 0x8D, 0x8F, 0x90 and 0x9D undefined, and decoding those to U+FFFD would lose exactly the bytes this change exists to preserve. A four-binary A/B established which half does the work: **the classification is the entire fix**, and substituting U+FFFD instead of deleting fixes nothing on its own — it converts ten lost bytes into ten replacement runes and still reports 2 findings. The substitution is kept as defence in depth for content no encoding claims, and since two of the three production `ToValidUTF8` sites already substituted, `TestNoProductionCodeDeletesInvalidUTF8` now holds all three to a non-empty replacement by walking the **AST** — a first regexp cut was satisfied by the comments that quote the defective call in order to explain it. Measured over 810 real text files, of which one is legacy-encoded: +2 findings, 0 lost, against a same-binary noise floor of 0; the decode path is linear at a flat 202-239 MB/s from 1 MB to 8 MB. **Migration note:** existing suppression rules for a legacy-encoded file stop matching and must be regenerated. A rule's hash covers a `context_hash` taken over the extracted line, and that line now holds the real bytes instead of the mangled ones — measured, main's rules for the test roster suppressed 0 of 3 findings under this build, including the two main itself had detected. ASCII files are unaffected: rules generated by the previous build still suppress all 4 findings of an ASCII fixture, so there is no hash churn for content that was never being corrupted.
- **pdf (reading order):** page content is no longer emitted **bottom-to-top**. The extractor sorted rows by *ascending* average Y while its own comment two lines above correctly stated that PDF Y increases from bottom to top — so wherever the library's Y was genuinely PDF-oriented, the page came out backwards. Measured against `pdftotext -layout` on 40 real PDFs: reading order was **inverted on 15** and correct on only 12, with the expected token missing entirely from 13. ([#666](https://github.com/awslabs/ferret-scan/issues/666))

  **This is recall, not formatting.** Several detections are cross-line — a label above its value (the passport and medicalid validators both rely on it), the before/after window that drives keyword proximity and therefore confidence, and table-header to data-row association. On an inverted page every one of those reads the document backwards, so a label *follows* its value, and the findings that survive look perfectly normal.

  **Flipping the comparator was measured and rejected**, as the issue predicted. Sorting descending, or not sorting at all, both moved the corpus from 15 inverted to 5 — repairing 15 documents and breaking 5 that had been correct — because a producer may emit a flipped CTM, so ascending Y is reading order for some pages and reverse order for others. Any single Y comparator is wrong for one population. The row reconstruction is therefore removed in favour of the library's own content-stream order, which was already the fallback for when `GetTextByRow` errored.

  **The removed code was worse on every axis it existed to improve.** Its stated purpose was "better spacing":

  | | row reconstruction | content-stream order |
  |---|---|---|
  | reading order correct | 12 of 40 | **32 of 40** |
  | reading order inverted | 15 of 40 | **3 of 40** |
  | expected token absent entirely | 13 of 40 | **5 of 40** |
  | word recall vs `pdftotext` | 88.1% | **94.2%** |
  | adjacent words glued together | 6.41% | **5.49%** |

  So it inverted order on 15 documents, dropped text outright on 13, and glued *more* words than the code it was preferred over — about 90 lines removed, including two helpers that had no tests, in a package that had **no test file at all**.

  **Effect on 335 real PDFs:** +1,966 distinct HIGH findings, and they are real — corporate and personal email addresses, names, phone numbers, street addresses and an AWS ARN that the inverted, truncated extraction never surfaced. Of the 729 findings that disappear, **567 are still present in the extracted text** (a scoring change from different surrounding context, not lost text) and of the 162 genuinely absent, **134 are absent from `pdftotext` too — the old code had invented them**: `moc.iamg@…` is `gmail.com` reversed, and `…@gmail.comSubject` is an address glued to the next word. That leaves **28** findings across 335 documents as the real regression surface, against 1,966 gained. Lost false positives include `OTP_SECRET` on `adequatelyfunded` and `applicablewithholding` — glued words the reconstruction created.

  **The gate** is the issue's own acceptance test, as committed fixtures: minimal one-page PDFs whose coordinate systems are explicit, one standard and one with a flipped CTM, asserting that a token at the top of the page is extracted before a token at the bottom **and** that the two coordinate systems give the same reading order. On the parent commit the standard case fails, the flipped case passes, and the orientation-independence assertion fails — which is precisely the two-population problem, demonstrated rather than argued. The fixtures position text with `Tm` rather than `Td` deliberately: with `Td` the library reports Y=0 for every element, both tokens collapse into one row, and a first version of this test passed on the unfixed extractor. The golden corpus contains **zero** PDFs, which is why nothing caught this.



- **release tooling:** `scripts/version-helper.sh` could not propose a version bump for any commit
  this repository actually produces: its greps matched only UNSCOPED conventional prefixes
  (`feat:`, `fix!`) while every commit here is scoped (`fix(scope):`). Measured consequence — with
  twelve commits between v2.5.0 and HEAD, one of them breaking-flagged, `make version-next` proposed
  the *current* tag; the release that followed was hand-cut as **v2.5.1 and shipped the
  breaking-flagged #721 (`fix(json, yaml, csv)!:`) under a patch bump**
  ([#704](https://github.com/awslabs/ferret-scan/issues/704) §7). Also fixed while testing it: a
  `BREAKING CHANGE:` **footer** never reached the bump decision at all, because the commit list was
  built with `--oneline` (subjects only). The type regexes now accept the scoped form, anchor on the
  leading short sha so a subject *quoting* `feat:` in prose does not count as one, and the commit
  list includes bodies so footers are seen — while the `status`/`release` displays stay
  subject-only. Gated by a ten-case matrix that builds a scratch git repository per case and runs
  the real script against it, covering both scoped breaking forms, the footer form, the quoted-in-prose
  trap, and the no-release cases.

- **cli (exit codes):** a named input path that **does not exist** now exits `1` before scanning,
  instead of `0` with an empty report ([#728](https://github.com/awslabs/ferret-scan/issues/728)).
  The README already documented `1` as "bad arguments … nothing usable was produced", and the
  discovery loop already classified the case as "a usage error, a typo" — then `continue`d, so a CI
  step with a misspelled path passed green having examined nothing. All inputs are validated up
  front and every missing one named in one message. Deliberately **unchanged**: an empty directory,
  a glob with no matches, and an all-excluded tree still exit `0` with `total_files: 0` (legitimate
  "scan whatever is there" steps); a path that exists but cannot be read is still lost *coverage*
  (exit `3` under `--fail-on-incomplete`); and a path escaping the working directory is still the
  traversal gate's to refuse, whether or not it exists. The README's exit table also claimed `2` for
  "no files to process" — true only under `--preprocess-only`; corrected.

- **socialmedia (performance):** the validator recompiled regexes **once per match**, allocating **~34 KB per finding** and roughly **1,730× the size of the input**. Measured on the shipped `config.yaml`, without the race detector, so this is the path a user is on: a **126 KB** input producing 6,400 matches allocated **207.8 MB** across **2,384,151 allocations** — 372 per match — with `regexp.compile` accounting for **522 MB of an 861 MB** profile (60%). Two shapes caused it: **43 inline `regexp.MustCompile` calls over only 16 distinct literal patterns**, inside the per-platform username validators (`validateTwitterSpecific`, `validateGitHubSpecific`, `validateLinkedInSpecific`, and eight more, all reached once per finding); and **5 uses of the package-level `regexp.MatchString(pattern, s)`, which compiles its pattern on every call** — the harder one to see, because the call site reads like a plain predicate, and after the first fix the *remaining* 333 MB of 667 MB was all reached through it. Every literal pattern is now compiled once at package init. **Result: 217.4 MB → 84.4 MB (−61%), 2,384,151 → 689,928 allocations (−71%), ~34 KB → ~13.2 KB per match, 1,730× → 674× the input, and 24% faster (287 ms → 218 ms).** **No behaviour change, proven rather than asserted:** 3,087 findings **byte-identical** across 40 fixtures built with deliberately awkward usernames (1 and 2 characters, 101 characters, `...`, `___`, all-digits, `UC…` channel IDs, and the placeholder forms `[USERNAME]`, `{user}`, `<name>`, `${env}`, `{{tpl}}`), and `UPDATE_GOLDEN=1` changes 0 files. This is also what made CI fragile, which is how it was found: under `-race` the same allocation amplifies **~22×**, so the complexity guard's socialmedia target fell from **6,930-8,142 MB to 3,241 MB** as a side effect. A regression guard parses the file with **`go/ast`** and fails on any compile inside a function body — line-scanning was tried first and a re-inlined compile **survived** it, because a bare `}` ending an inner `if` reset its "am I in a function" flag, and brace counting cannot work here either since the patterns themselves contain literal braces (`{22}`, `\{.*\}`) inside backticks. Four functions are exempted **by name with a stated reason** — one genuinely dynamic pattern built with `regexp.QuoteMeta`, and three configure-time compile helpers whose results are cached — and a stale exemption is itself a failure, so an exemption cannot outlive its justification. Closes [#606](https://github.com/awslabs/ferret-scan/issues/606).

- **pdf:** a PDF longer than 50 pages is no longer truncated **in silence** ([#626](https://github.com/awslabs/ferret-scan/issues/626)). The page budget stays at 50 — raising it is a cost decision that wants a measurement, and disclosure is correct at any value — but it now reaches every coverage channel instead of none. Measured on the parent commit, a 60-page PDF with an SSN on page 1 and six more on pages 55–60: **one finding, exit 0, `files_skipped: 0`, no `files_not_examined`, zero bytes of stderr.** Six cleartext SSNs neither reported nor, under the sink rule, redacted, with nothing anywhere saying the scan had stopped. Now: `files_not_examined: 1`, a stderr note naming the numbers (`only the first 50 of 60 pages ... the remaining 10 pages was NOT scanned`), and **exit code 3** under `--fail-on-incomplete` where it was 0. The cause is `CauseCutShort`, not `CauseNoText`, because it is defined for exactly this — *"a budget, size cap or timeout fired, so the file is PARTLY scanned"* — and the remedy differs: split the document or raise the budget, versus OCR an image-only PDF. **Truncation is tested before emptiness**, for the reason the SVG extractor already documents: a document whose first 50 pages carry no text layer is *both* truncated and empty, and testing emptiness first reports "the file parsed but held no document text" about a document that was cut short — a true disclosure under a false heading. The cap also stopped **overwriting** `PageCount`: `content.PageCount = maxPages` had destroyed the only record that the document was longer than what was read, so nothing — including the disclosure, which is why there wasn't one — could tell a 50-page document from the first 50 pages of a 200-page one. The real count stays in `PageCount` and the bound moves to `PagesScanned`. That change made a **latent path load-bearing**: `estimatePageNumber` distributes the *extracted text's* lines across a page count, so its denominator must be the pages that text spans, and while the two numbers were the same it was accidentally right — hence a `scannedPageSpan()` accessor rather than an inline conditional, so a second consumer of the extracted text cannot pick the wrong one of the two counts. Verified there is no other observable change: the same 60-page fixture reports the same 3 findings at the same lines under both binaries, and both report `PageCount: 60`. The source comment calling the literal "configurable" is also gone — it never was, with no flag, no config key and no override — and `docs/reference/quotas-and-limits.md` now lists the budget and explains why it is a **coverage** limit rather than only a performance one. **6 mutations, 6 caught**; two more were discarded as unsound rather than counted, one semantically null (`>=` and `>` both yield `min(PageCount, 50)`) and one a build error, and a seventh correctly survives because it is a benign rewording that keeps the numbers the assertion actually requires.

- **office (redaction):** a value that Word split across two adjacent formatting runs is no longer **written out in cleartext in silence** ([#627](https://github.com/awslabs/ferret-scan/issues/627)). Reproduced: a `.docx` holding `<w:t>Employee SSN: 449-87-</w:t>` then `<w:t>4100</w:t>` — the split Word makes routinely at a bold, rsid or proof-error boundary — reported **SSN at confidence 100**, then wrote a "redacted" copy at **exit 0 with an empty stderr** whose text `textutil` reads back as `Employee SSN: 449-87-4100`. The email in the same part **was** masked, which is the positive control: the redactor ran and simply could not remove the SSN. Now the write is refused and disclosed — `refusing to write split.docx: 1 reported value(s) still present in the document's own parts (types: SSN)`, naming the **type** and never the value, since the message reaches stderr and every machine format without `--show-match`. Exit 0 by default and **3** under `--fail-on-incomplete`, as for any other refusal. Confirmed for `.odt` spans as well; the unsplit control still redacts, and the golden corpus regenerates with **0 files changed**. **Why the fail-closed guard was blind to it:** `decodedPartText` writes a newline after each character-data node, for a sound reason its comment gives — a separator stops two adjacent runs concatenating into a value that is in neither of them. But the *scanner's* extractor strips tags with a regex and inserts nothing between runs, and xlsx joins `<t>` runs directly, so the value that concatenates across runs is **exactly** the value the scanner reports, and the separated view could never see it. There is now a second view of every part — character data only, concatenated — and the residue probe checks both. It cannot manufacture a false refusal: a value is only ever probed for by having been **reported**, and if it was reported then some extraction produced it. **The first attempt at this failed silently, and the reason is now pinned by a test.** `encoding/xml` delivers tokens in document order, so a `w:t` element carrying `xml:space="preserve"` contributes `preserve` *between* the two runs — a view built from every token reads `449-87-preserve4100` and still finds nothing. Attributes stay in the separated view, which is what covers them, and are excluded from the run-text view. That was only caught by probing `decodedPartText` directly; end-to-end the fix looked like a no-op and offered no reason why. **5 mutations, 4 caught**, the fifth correctly surviving because any non-empty separator keeps the runs apart, so the specific byte is not load-bearing. This does **not** redact the split value — doing that needs a span map across XML tokens, as `internal/redactors/rtf/spanredact.go` already does for RTF (#604) — and #627 stays open for it, along with four other findings in the same file: a part `encoding/xml` refuses to tokenize is skipped by both the rewrite and the guard, `zipWriter.Close()` errors are discarded, the extract loop drops unreadable zip parts with only a debug log, and `parentPartResidue` polices every `.xml` part while the rewrite covers only a fixed few.

- **pkg/scan:** `RedactText` no longer returns the input **unchanged** while reporting the value redacted ([#631](https://github.com/awslabs/ferret-scan/issues/631)). Measured with the plainest possible call — `ScanText(ctx, text, TextOptions{})` then `RedactText`, no config and no `Checks` — on one line holding six `Copyright (c) 2026 Acme Corporation … CONFIDENTIAL` notices: one INTELLECTUAL_PROPERTY finding at 98%, its reported `Text` a rendered summary ending `[+17 more matches on line]` that **does not occur in the document**, and `Count=1` with output **byte-identical to the input** for all three strategies — six values in cleartext, attested as redacted. A caller writing `if out.Count == len(res.Findings) { ship(out.Text) }` shipped the original. **The safety net was already on the path and could not fire:** `plaintext.RedactString` calls `redactors.RestoreBoundedMatchText`, whose gate needs both `Context.FullLine` and `Metadata[MatchTextTruncatedKey]`, and `apply.go` copied six fields from the public `Finding` with neither among them — so the match could not be located, was skipped at `continue`, and was counted anyway. `Context` is now carried across, and the truncation flag is **derived** rather than plumbed, because `Finding` carries no `Metadata` at all (`mapResult` discards it a layer earlier) and widening a public struct to pass one boolean is a compatibility cost for an internal detail. The condition is exactly where the restore is both needed and safe — the reported text is absent from the input while its own trimmed full line is present — so it cannot mis-fire on a locatable finding, which fails the first test. **`Count` is now the replacements actually made**, not the findings handed in: a match the redactor cannot locate never reaches `redactionMap`, so `Count < len(findings)` became a signal a caller can act on instead of a false attestation, and `Redacted.Count`'s doc comment now says so. **Scope, stated plainly:** the bounded-consolidation leak is closed (six of six masked, all three strategies), the `SOCIAL_MEDIA_CLUSTER` case is **reduced but not closed** — the member on the restorable line is now masked and one handle survives — and for clusters `Count` still cannot reveal the remainder, because one mapping genuinely occurred. `consolidated.go:77-80` already explains why a single `FullLine` cannot rescue a cluster whose members span several lines; carrying the members needs a public-API decision, which #631 keeps open. Not a pinned decision either way: `pkg/scan` contained no occurrence of `cluster`, `bounded`, `consolidat` or `truncat` in code, comments or tests, and `TestRedactText_FindingNotInText` deliberately asserted nothing about `Count`. **5 mutations, 4 caught**, the fifth correctly surviving because `isBoundedMatch` already requires a non-empty `FullLine` and an unlocatable restored value is skipped harmlessly, so the extra precondition is defensive rather than load-bearing — and two earlier attempts at those mutations were discarded as build errors rather than counted as survivals. The must-not-fire direction is covered too: a locatable finding must keep its surrounding prose, since a mis-fired restore would mask the whole line, which is data loss even though it is not a leak.

- **sarif:** `artifactLocation.uri` is now built with an **empty authority and a percent-encoded path**, fixing three separate conformance defects in one expression ([#633](https://github.com/awslabs/ferret-scan/issues/633)). `"file://" + cleanPath` was correct on POSIX **only by accident** — the path's own leading slash supplied the third one. Fed to `net/url.Parse`, what it actually produced: a Windows path `C:/Users/a/report.txt` became `file://C:/Users/a/report.txt`, parsing to **host=`"C:"`** with the drive letter **gone from the path**, so no consumer resolves the file; `/tmp/a#b.txt` became `file:///tmp/a#b.txt`, whose path parses as **`/tmp/a`** — the `#` starts a fragment and the filename is truncated, so a consumer resolves a *different* file with nothing to indicate it, and `#` is legal in a POSIX filename; and `/tmp/100% done.txt` produced a URI that **does not parse at all** (`invalid URL escape "% d"`), so a strict consumer rejects the artifact location outright. Both specifications are explicit: **SARIF 2.1.0 §3.10.2** says that for a path which is not network-accessible the producer *"SHOULD NOT include the host name"* and that on omitting the authority the URI *"SHOULD start with `file:///`"* — its own example is `file:///C:/src` — while **§3.10.1** requires the value to be *"a string in the format specified by the standard [RFC3986]"*, which an unencoded space or percent violates. **RFC 8089 §2** states that `file:///c:/path/to/file` is *"already supported by the `path-absolute` rule"*, **Appendix D.2** that *"the drive letter (e.g., "c:") is typically mapped into the first path segment"*, and **Appendix B** calls the empty-authority form *"the most common format in use today"*. The construction now goes through `url.URL.String`, so the escaping rules live in the standard library rather than becoming a hand-written character set, and it is verified to **round-trip**: for every case the parsed path equals the original filename exactly. **Only malformed output changes.** Relative paths never reach the line — they take the `%SRCROOT%` `uriBaseId` branch — and an ordinary absolute POSIX path is byte-identical (`file:///tmp/report.txt` either way), asserted against the old expression rather than claimed, with the golden corpus agreeing at **0 files changed** despite containing `file://` artifact locations. Verified that no other site in the tree concatenates `"file://"`, so `gitlab-sast` does not share the pattern. **4 mutations, 4 caught** (dropping the path rooting, adding a host, the opaque `file:/path` form, and reverting to concatenation), plus a test that pins the *old* behaviour in runnable form using `t.Skipf` rather than `t.Errorf` — it documents a defect rather than asserting a requirement, so a future standard-library change should not read as a regression here. **Worth recording about how this was found:** an earlier audit raised it and both of its verifiers **failed to reproduce it**, because on a POSIX developer machine the expression genuinely is correct. A Windows-only formatting defect is invisible to any amount of local end-to-end testing; the cheap proof is a unit test on the mapping function, which is what this ships.

- **office (container parts):** **eleven** container parts that hold text a person typed were read by
  nothing, so their values were reported by no validator and — under the sink rule, where only reported
  findings reach the redactor — written to the "redacted" copy in cleartext at exit 0 with an empty
  stderr. Verified by planting a detectable value in each part of real LibreOffice-produced containers.
  ([#680](https://github.com/awslabs/ferret-scan/issues/680))

  Six were the parts [#680](https://github.com/awslabs/ferret-scan/issues/680) named: PowerPoint review
  comments (`ppt/comments/modernComment_*.xml`), `ppt/tags/`, `ppt/presentation.xml`, `xl/tables/`
  column headings, and chart titles in `xl/charts/` and `word/charts/`. `ppt/presentation.xml` is the
  instructive one — it was always *resolved*, since every slide is found through its relationships, so
  it sat in the package map while no pass ever extracted its own text. Resolved and scanned are
  different things.

  **The other five were found by the new guard, not by the issue.** Classifying every XML part name
  observed across 399 real `.docx`/`.xlsx`/`.pptx` left 23 unclassified, and five of those hold authored
  text: `word/people.xml`, `ppt/authors.xml` and `ppt/commentAuthors.xml` carry comment authors'
  **display names** (present in 47, 13 and 26 containers), the Word and PowerPoint `diagrams/data*.xml`
  parts carry SmartArt — an org chart is a diagram full of names — and `word/glossary/document.xml`
  carries saved building blocks. Reading them reports **+152 real personal names** on that corpus that
  the tool previously missed entirely, +140 of them in the HIGH band. The tool already reported authors
  out of `docProps`, so missing them here was an inconsistency as well as a leak.

  **The gate is that no part may be unclassified.** Coverage had been decided by an allowlist of the
  parts somebody had thought of, and nothing asserted the list was complete — which is why this class
  has now been fixed seven times, each fix guaranteeing the next. Every part is now *read*, or
  *deliberately skipped with a recorded reason*; a part that is neither fails
  `TestEveryKnownOOXMLPartIsClassified`, which walks a committed inventory of the 90 part-name families
  observed in the wild. When a new Office release adds a part, someone has to decide about it instead of
  it being silently unread. The inventory holds schema conventions only — digit runs normalised — so it
  carries no content or file names from any document.

  **Reading everything was tried first, and measured, and rejected.** It cost **+3,348 findings
  (+47.7%), +680 HIGH**, dominated by template parts rather than content: `ppt/slideLayouts/*` alone
  re-reported a deck's copyright boilerplate once per layout, up to 26 times, plus layout ids as `PHONE`;
  `xl/externalLinks/*` gave `Hong Kong` and `Middle East` as `PERSON_NAME` at confidence 92-100. That is
  the `customXml` result ([#679](https://github.com/awslabs/ferret-scan/issues/679): 403 findings, false
  positives throughout) at eight times the scale. Each such part is now an exclusion carrying the number
  that put it there.

  **Two false-positive sources were found and closed by measurement during this change, not after it.**
  Taking all character data pulled in chart *numeric caches* — a 17-digit cached datum as `VIN` at
  confidence 90, 10-digit values as `PHONE`, 9-digit as `SSN` — so extraction now takes only DrawingML
  `<a:t>` runs and label-bearing attributes, never arbitrary character data. And the attribute allowlist
  is keyed on **(element, attribute)** rather than attribute name, because `val` is OOXML's universal
  scalar attribute: keyed on the name alone it matched `<c:axId val="1829252287"/>` and reported 24 chart
  axis identifiers as `PHONE`/`SSN`. Notably this refutes the reason #680 gave for reading chart parts at all
  — "`word/chartN.xml` held `PERSON_NAME` and `VIN` on the real corpus" — because both of those were
  themselves cache false positives; the row stands on chart titles, which are authored text.
  `p15:presenceInfo/@userId` is excluded for the same reason: a name in one container, a numeric
  internal id in 18, and 21 `SSN` false positives.

  Corpus accounting, because the first pass got it wrong: of 452 candidate containers, 17 could not be
  read at all and the tool reported a further 36 as `files_not_examined`. Those 53 were being counted as
  zero-finding files, inflating every percentage. All figures here are over the **399** the scanner
  reports it examined in full, with `files_not_examined == 0` asserted per file — the tool had been
  disclosing this on stderr all along ("NOT FULLY EXAMINED: 1 of 1 file"), and the measurement script
  was discarding stderr.

  Final measurement: **+152 findings, every one `PERSON_NAME`**, with the LOW band unchanged at 3,031 and no new `PHONE`, `SSN`, `VIN` or `DATE_OF_BIRTH`. `customXml/item*.xml`
  remains excluded and still has no precision story.

  The per-part redaction contract gains **12 rows**, one per newly-read part, each asserting both
  directions — the value is REPORTED, and it is absent from every member of the redacted output read
  decompressed. All 14 pre-existing rows pass on the parent commit and exactly the 12 new ones fail
  there, which is the signature of a tool fix rather than a fixture change. And the golden corpus, which
  had no case whose subject was which parts are read — the structural reason "0 golden files changed"
  was the result for a change that altered extraction on hundreds of real documents — gains one, whose
  snapshot holds a chart title, a comment author and SmartArt text while the chart's numeric cache stays
  absent.

- **ipaddress (`--confidence`):** a LibreOffice document's own producer signature was reported as
  `IP_ADDRESS` at **75 — inside MEDIUM**, the band reviewers filter to. The signature is
  `LibreOffice/26.8.0.3$MacOSX_AARCH64 LibreOffice_project/bce0998a…`, and its four-part version is
  structurally identical to a dotted quad. It is **unconditional**: measured on all six formats
  LibreOffice writes — `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp` — 10 of 10 containers reported
  it, and in a document with no PII that was **half of all findings**. The producer ceiling for a
  product-token version is now 55, inside LOW.
  ([#681](https://github.com/awslabs/ferret-scan/issues/681))

  One label covers more than the issue says: the office metadata block emits `Application:` for
  **three** container families — OOXML `docProps/app.xml <Application>`, ODF `meta.xml
  <meta:generator>` and legacy OLE `SummaryInformation/AppName` — so the same finding appeared in
  `.doc`/`.xls`/`.ppt` too. The rule here is keyed on the value's shape rather than on the label, so it
  covers all of them without naming any. Conversely **OpenOffice is not affected**, contrary to the
  issue's "LibreOffice/OpenOffice": its signature is `OpenOffice.org/3.4.1$Unix`, and a three-part
  version is not a dotted quad — measured at zero findings.

  **It also made measurement baselines vacuous, which is how it cost real time.** During
  [#670](https://github.com/awslabs/ferret-scan/issues/670) verification a probe read "the same 2
  findings as the unplanted base file" as a meaningful zero-delta baseline; those two findings were this
  one plus the `APPLICATION_INFO` from the same element, so the baseline was measuring nothing and
  nearly hid a genuine leak.

  **A ceiling, not the veto the issue proposed — because neither half of "veto a dotted quad in a
  producer metadata field" is available here.** The field is not knowable: a metadata value reaches the
  validator as an ordinary line of document text, and measured, a value in `docProps/app.xml` and the
  identical text written as a **body paragraph** produce byte-identical findings, both with
  `validation_path: document`. So "in a metadata field" would really mean "on a line starting with a
  label", which a document's own body can write — the direction the `secrets` validator explicitly
  rejects, because a negative list of identifier field names lets an author suppress a real value by
  relabelling, and the reason `ipaddress` deliberately has no "header contradicts" arm. And a veto would
  remove the value from the report, which under the sink rule is the one thing that stops it being
  redacted. So the predicate is the RFC 9110 product-token shape already tested by
  `isProductVersionAt` — bytes adjacent to the value, unreachable by relabelling — and the consequence
  is a ceiling inside LOW. 55 is the number four other validators already use for "the surroundings
  contradict the value" (`secrets`, `ssn`, `email`, `socialmedia`).

  **Measured for recall rather than assumed.** A fresh sweep of **26,010** files under `/Applications`,
  `/Library` and `/System/Library` found 11 occurrences of this shape and 4 distinct values, **every one
  a software version** — `IslandUpdater/150.1.96.29` and `/151.1.97.29`, `Chrome/102.0.0.0`,
  `Framework.framework/Versions/153.1.100.18`. Zero genuine addresses. Across **623 real documents**
  (399 Office containers + 224 PDFs) the change loses and gains **no findings at all** — a ceiling moves
  a confidence, never a count, so the value is still reported and still redacted — the **HIGH band is
  unchanged** in both populations, and exactly **3 findings move 75 → 55**. A port or CIDR suffix still
  outranks the ceiling, because such a suffix is welded to the value: `Gateway/52.94.236.248:8080` stays
  HIGH. The URL-authority shape cannot match at all, since in `https://52.94.236.248` the byte before
  the quad is another `/` rather than a letter.

  **The honest residual:** a genuine address written immediately after a name and a slash with no port —
  `Server/52.94.236.248` — moves from 75 to 55. That shape occurred in neither sweep, and it is a
  demotion, so it costs a confidence band rather than the value.

  Not fixed here, and filed separately: the same provenance values reach **100 HIGH with no ceiling at
  all** when the product name happens to contain a validator's positive keyword — `Application: Acme
  Server Manager 26.8.0.3` → `IP_ADDRESS` 100, and the same escape exists in `ssn`, `creditcard`,
  `phone`, `vin` and `intellectualproperty`. That is not fixable value-intrinsically (`Acme Server
  Manager 26.8.0.3` is indistinguishable from `Server 10.0.0.1 is down`), so it needs the metadata-field
  context that no content validator currently has.

- **sarif, gitlab-sast, docs (`checks.md`):** **49 of 64** detection types had no description, so every
  report about them said only *"<TYPE> Detected / Sensitive data of type <TYPE> was detected in the
  scanned content"* — the entire explanation a reviewer gets in a code-scanning UI. Now **0 of 64**.
  ([#662](https://github.com/awslabs/ferret-scan/issues/662))

  Recounted at HEAD first, because both of the issue's headline numbers were wrong: it says 24
  documented and 40 undocumented; the real split was **15** with a `SARIFShort` and **49** without, and
  **37 types had nothing in any field**. 45 of 64 had no GitLab check description, 49 no remediation,
  56 no display name. Every figure here is from the registry, and `core.TypesWithoutDescription()` now
  reports it so the gate and the documentation cannot drift into two hand-counts.

  **The gap was systematic, not 49 separate omissions, and the registry proves it: 10 of its 37 keys
  are not detection types at all.** `SECRETS`, `METADATA`, `SOCIAL_MEDIA`, `SOCIAL_MEDIA_CLUSTER`,
  `API_KEY`, `CLOUD_RESOURCE_ID`, `GPS`, `PII_PERSON`, `PII_LOCATION` and `PII_ORGANIZATION` are
  validator-level family names that no finding ever carries. The map is keyed by the **sub-type** a
  validator emits, but it was **populated at validator level** — so carefully written copy sat on keys
  nothing looks up, while the sub-types that actually reach a report looked up nothing. `CREDIT_CARD`
  had copy and a sensitivity weight of 10; `VISA` had neither.

  **So the fix is inheritance, not 49 bespoke strings.** Writing prose per type is the per-instance fix
  and cannot stay complete — sub-types are minted by validators, so the next one arrives with no copy
  and nothing notices, which is how this reached 49. `core.DescribeType` resolves a sub-type to its
  family **field by field**, because the registry's key sets differ per consumer by design: a type can
  have its own SARIF copy while inheriting a GitLab remediation, and taking the parent wholesale on the
  first empty field would overwrite copy the type does define. The pattern was already here —
  `sarifCloudDesc` is one shared descriptor reused across every cloud sub-type — and this generalises
  it. **49 of 64 types now resolve their description through a family.**

  Six families had no descriptor anywhere and got one written: `BANK_ACCOUNT`, `MEDICAL_ID`,
  `PHYSICAL_ADDRESS`, `OTP`, plus `DATE_OF_BIRTH` and `DRIVERS_LICENSE`, which have no family. These are
  the types where the generic string was worst: a routing number with an account number is enough to
  move money and the report did not say so; an MFA **seed** is a permanent second factor, so the remedy
  is to re-enrol the account rather than delete the line; an NPI identifies a practitioner and is
  published in a public registry, while an MRN identifies a patient — the report could not tell a
  reviewer which of those they were looking at. Weights are set against the scale already in use
  (`CREDIT_CARD` 10, `SECRETS` 9, `CLOUD_RESOURCE_ID` 7, `EMAIL` 5, `METADATA` 3) rather than invented,
  and a test pins the ordering that matters: a credential outranks an address.

  **`typeDescriptors` is untouched.** Its contract says *"Do NOT collapse the empty fields into shared
  values"* and `typemeta_mirror_test.go` asserts it is a byte-for-byte mirror of the legacy formatter
  maps — that mirror is what proves the migration lost nothing, so resolution happens in a new accessor
  instead, and the registry wins any field it defines. Supplementary copy can only ever **fill** a gap,
  which a test asserts directly.

  The knock-on is the visible half: **`docs/checks.md` grows from 26KB to 43KB**, generated from the
  same registry, so filling a description improves the SARIF rule, the GitLab vulnerability entry and
  the documentation page in one edit. `SARIFSensitivityWeight` coverage also goes to 64 of 64, which
  matters because 49 types were previously ranked at the default 5.0 — including every card brand,
  whose family carries 10, and every token type, whose family carries 9.

  **The gate's allowlist is empty, deliberately.** `TestEveryKnownTypeHasADescription` fails for any type
  with no copy, and `typesAwaitingDescription` exists so that a future type that genuinely cannot be
  described is recorded in one visible place that can only shrink — rather than the guard being deleted,
  which is what happens to a test that blocks unrelated work. A stale exemption fails too. Five more
  guards hold the mechanism: inheritance must carry at least 30 types (so nobody can satisfy the gate by
  pasting 64 strings), every family named must be able to supply copy, inheritance must stay a single
  hop, the registry must win every field it defines, and an unknown type must still resolve to nothing
  so its consumer falls back as documented. Two compiling mutations — emptying the family map, and
  dropping the six new descriptors — fail the gate with 47 and 18 undescribed types respectively.

- **suppressions, redaction:** a finding suppressed by a rule was **still redacted**. The report said
  nothing was found while the output file had been rewritten in the suppressed spans:

  ```
  report:   results: []                    suppressed: 2
  artifact: Employee SSN: [SSN-REDACTED]   <- rewritten despite being suppressed
  ```

  Suppressing a finding now excludes it from redaction as well as from the report; **unsuppress it to
  have the value rewritten**. ([#697](https://github.com/awslabs/ferret-scan/issues/697))

  **The two channels disagreed, and `--stdin` was already right.** `cmd/stdin.go` filters before
  redacting, so on identical input with identical rules the stdin path left the values intact and the
  file path rewrote them. That is what makes this a consistency fix rather than a fresh behaviour
  decision: the file path was brought to the channel that already did the agreed thing. The
  disagreement was invisible by reading, because each path looks correct on its own.

  The cause is an ordering one. Redaction happens **inside the worker pool**, deliberately, so the
  extracted content is not derived a second time — and suppression was applied afterwards, in `cmd`, so
  the redactor received every match. `JobConfig.SuppressionFilter` now carries the predicate into the
  pool. A **func value** rather than the suppression manager: `internal/parallel` has no business
  importing `internal/suppressions`, and a predicate is the whole of what redaction needs. Nil means
  "nothing is suppressed", so every embedder that does not set it keeps its current behaviour.

  **What it costs, and why it is disclosed.** A suppressed value now stays in the redacted copy in
  cleartext. That is the intent — the user said the finding was not a problem — but under the sink rule
  it means a rule that is wrong, or that has outlived its reason, is invisible in the report while the
  value is still in a file they might forward. So a redaction run that skipped anything for this reason
  says so on stderr with the count and names the remedy. Deliberately **stderr rather than the
  structured output**: this is not a gap in what the tool did, it is the user's own decision being
  honoured, and a new `stats` key would change the output schema for every consumer.
  `--show-suppressed` already lists the individual findings.

  Five assertions, and the two controls are the load-bearing ones. Both-suppressed keeps both values;
  **nothing-suppressed** must rewrite both — without which a build that redacted nothing at all would
  pass the first case perfectly; and the **mixed** case pins the shape a blanket implementation gets
  wrong in either direction: the suppressed SSN survives while the unsuppressed card is still rewritten,
  so one suppression cannot become a silent hole in the whole file. A fourth asserts the two channels
  agree, and a fifth pins the disclosure — including that it does **not** fire when there is nothing to
  disclose, since a note that always appears is a note nobody reads.

  One measurement trap worth recording, because the first attempt at the cross-channel test fell into
  it: a rule's identity includes the source **basename**, so suppressions generated from a file scan do
  not match stdin findings at all. Comparing the channels with one shared rule file measures nothing —
  the rules simply fail to apply and both sides look unsuppressed. Each channel's rules are generated
  from that channel.

- **suppressions (expiry):** a generated rule expired **one week** after it was created, always, and
  there was no way to ask for anything else. Because `IsSuppressed` skips an expired rule with a bare
  `continue`, a committed baseline simply stopped working seven days later with nothing to indicate it.
  Generated rules no longer expire; expiry is opt-in via `--suppression-expires <duration>`.
  ([#696](https://github.com/awslabs/ferret-scan/issues/696))

  Measured on this repository's own `.ferret-scan-suppressions.yaml`: **all 245 rules** — 92 of them
  `enabled: true` and hand-reviewed — carried `expires_at: 2026-05-28`, so the file had been inert for
  about **four months** while its own header said contributors and CI shared it as a baseline. Nothing
  in any run said so, and `suppressed` read 0 whichever suppression file was passed.

  A suppression is a decision someone made deliberately, so it should last until someone changes it.
  The default was removed at all three creation sites — `AddSuppression`, the batch
  `--generate-suppressions` path, and the web-UI undo path — and an explicit `expires_at` written by
  hand still wins. Removing a default must not remove a capability, so `--suppression-expires` keeps
  expiry available for a team that wants suppressions to lapse and be revisited.

  **And skipping an expired rule is no longer silent.** A run in which a rule *would* have suppressed a
  finding but had lapsed now warns with the count and the oldest expiry date. The count is taken at the
  moment of **matching** rather than by walking the file, because that is the number an operator can act
  on: "3 findings are in your report that your own rules were meant to suppress" is actionable, where
  "the file contains 245 expired rules" does not say whether any of them mattered.

  Two implementation details worth recording. The counter is **atomic** and its date is guarded by its
  **own** mutex rather than `indexMu` — `IsSuppressed` holds `indexMu` read-locked across the match loop
  and the counter is incremented from inside it, so reusing that lock would deadlock on the write side,
  which would present as a hung CI job rather than a failure. And the redaction filter added for
  [#697](https://github.com/awslabs/ferret-scan/issues/697) calls `IsSuppressed` from worker goroutines,
  so the concurrency is real rather than hypothetical; a test drives 8 goroutines × 50 matches under
  `-race` and requires the count to be exact, since a lost increment would silently under-report.

  The committed baseline is **deliberately not regenerated here**. A regeneration is not the 245 rules
  the file holds: measured, `--generate-suppressions` over `internal/validators` alone produces **3,489**
  rules and over the whole repository **9,658** (135,214 lines). The existing 245 was a curated subset,
  and re-deriving it is a judgement about which findings in this codebase are acceptable — not something
  to land alongside a mechanism change. The file stays as it is; with this change, regenerating it will
  at least produce rules that do not lapse.

  **The option is settable in config, and it no longer speaks only Go durations.** The first version was
  a bare `time.Duration`, and Go's duration syntax has no `d` and no `w` — so `720h` was the only way to
  say 30 days, and `30d`, `4w`, `30` and `2026-12-31` were all `parse error`. That is the wrong
  vocabulary for a review interval measured in weeks. One parser, `suppressions.ParseExpirySpec`, now
  reads every form and is shared by the flag and the config key so they cannot disagree:

  | what you write | means |
  |---|---|
  | `never` (or omitted, or `0`) | no expiry — the default |
  | `30` | 30 days |
  | `30d` / `4w` | 30 days / 4 weeks |
  | `720h` / `90m` | any Go duration |
  | `2026-12-31` | an absolute date — every rule from that run lapses the same day |

  A bare number means **days** deliberately: nobody sets a suppression to lapse in 30 seconds, and
  reading it that way would silently expire every rule in the run. An absolute date is accepted because
  "expire these before the next audit" is not expressible as a duration — every rule should lapse on the
  same day, not N days after whenever the run happened. Anything unparseable is refused with the list of
  forms rather than turned into some lifetime nobody asked for. `d` is 24h and `w` is 168h, wall-clock
  rather than calendar, which is stated in the code and the docs rather than hidden — an hour of DST
  drift does not matter to a review interval, and calendar arithmetic would mean carrying a timezone in
  a file shared across machines.

  Config: `suppressions.expires_in`, a profile's `suppression_expires_in`, or `--suppression-expires`,
  resolving in that order with the flag winning — the same shape `generate_suppressions` already uses.
  Both shipped example configs carry the key, annotated, and both ship `never`: the examples are copied
  as a starting point, so any other default would hand the one-week-inert-baseline defect to everyone
  who copies one.

  **The alignment is a guard, not an edit.** Five assertions hold the four surfaces together — the
  parser, the flag's help line, both example configs, and each documentation page separately — because a
  reader lands on one page and "it is documented somewhere" is not the same as "the page you are reading
  is correct". The documented forms are asserted against `ParseExpirySpec` itself, so the test cannot
  pass by agreeing with a stale list, and precedence must be stated in the order it actually resolves:
  silence there reads as "these are equivalent", and a reader who sets the config key and watches the
  flag win concludes the config key is broken.

  That guard earned itself immediately: **the flag was registered and absent from `--help`**, so it was
  undiscoverable. `internal/help/help.go` is hand-written prose, which is exactly the drift
  `documented_flags_test.go` records ("40 flags are registered and 37 appear in the help text"), and
  widening the parser without widening the help would have produced #686's defect in reverse — a
  capability nobody can find rather than one that does not exist.

  Five assertions, and the third is the floor: a generated rule carries no expiry; opting in produces
  one of the requested length and zero still means none; **a rule with no expiry still suppresses** —
  without which "removed the expiry" could have meant "broke matching"; an expired rule is counted and
  dated, with an older expiry moving the reported date backwards; and the counting is race-free.
  Restoring the one-week default fails the first two with the exact dates.

- **cloudresources, driverslicense:** two more sites took a byte offset from a `strings.ToLower` copy
  and applied it to the **original** string — the class that has already produced four shipped bugs
  (#658's two panics, #660's two silent misreads). `strings.ToLower` is not length-preserving: 25 runes
  shrink and 2 grow, so a length-changing rune before the match shifts every subsequent offset. Both now
  use `internal/bytefold`, which preserves byte positions.
  ([#659](https://github.com/awslabs/ferret-scan/issues/659))

  **`extractAzureResourceType` corrupted or lost its answer.** Measured on an Azure resource path with a
  single length-changing rune before `/providers/`:

  | `resourcePath` | returned |
  |---|---|
  | ASCII | `Microsoft.Compute/virtualMachines` ✓ |
  | one `K` (U+212A) | `s/Microsoft.Compute` — shifted two bytes |
  | one `İ` (U+0130) | `""` — **the resource type is lost** |
  | forty `İ` | `"\xb0İİİİ…/providers"` — mojibake carrying an **invalid UTF-8 byte** |

  **`markerModifiesLabel` returned the wrong answer.** Its offset was handed to
  `markerOpensAsideAfter`, which indexes the original line, so the aside window landed elsewhere: on
  `Driver License<rune> D1234567 (test record)` the bytes inspected were `"7 (see note)"` — a digit of
  the value — with one `İ`, and `"\xb0İİİİİ "` with forty. Measured with the fold reverted, the verdict
  flips **true → false** for U+0130, U+023A, U+023E and U+1E9E. True means "an aside marks this as a
  test value, suppress it"; false means it is reported — the same silent shape as #660.

  **Reachability through the CLI is not demonstrated for either site, and that is stated rather than
  glossed.** An Azure resource ID whose subscription segment holds one of these runes yields **zero**
  findings on both builds — the upstream matcher rejects it before the helper is reached, since such a
  segment is not a valid GUID. And the driver's-licence line is suppressed on both builds, because
  `strongSuppressKeywords` fires on "test" anywhere on the line "regardless of how strong" the positive
  signal is, independently of this offset path. So both are wrong **answers from their functions**
  rather than measured changes in what the tool reports. The fix stands on two other things: the
  functions being correct, and the class — an offset applied to a string it was not computed from is a
  defect whatever happens to mask it today, and two of the four earlier instances were panics that took
  a whole file to 0 findings. This is the same position #659 records for the video extractor:
  "confirmed mechanism, reachability UNTESTED".

  **The class is now gated by an AST guard, not a grep.** Any `strings.Index`/`LastIndex`/`IndexAny`/
  `IndexByte`/`IndexRune` whose **haystack** is a `strings.ToLower`/`ToUpper` call fails
  `TestNoProductionCodeIndexesAToLoweredCopy`. The AST matters twice over: three previous regexp guards
  in this repository matched their own explanatory comments, including a comment quoting the defective
  call in order to explain it — and a grep cannot tell `strings.ToLower(x) == y` (fine, no offsets) from
  `strings.Index(strings.ToLower(x), y)` (the defect), which the tree distinguishes exactly. It walks
  246 production files and 18,625 call expressions, with floors on both counts so a walk that finds
  nothing cannot read as a clean tree, and the root is located by climbing to `go.mod` rather than
  `filepath.Abs("..")` — a previous guard resolved its root that way, landed one level short, and
  checked one site instead of three while reporting success.

  Seven controls accompany it: the two real shapes, `LastIndex`, `ToUpper`, and three that must **not**
  fire — a folded *needle* alone, a comparison, and `strings.Contains`, none of which uses an offset.
  Reverting the two fixes makes the guard name both sites by file and line.

  Behaviour is pinned separately, because a guard on the *shape* cannot tell whether the replacement is
  correct. Both tests sweep **every** rune below U+3000 whose lowercase differs in byte length, at one
  and at forty repetitions, and both carry a non-vacuity floor requiring that set to be non-empty. The
  driverslicense test asserts **invariance** rather than a fixed verdict — what the aside rule decides is
  its own business; what must not happen is the answer depending on a rune the rule is not about — and it
  requires its two line shapes to produce **different** verdicts, so it cannot pass on a rule that always
  returns one value.

  Note the earlier item of #659 needs no change: the video extractor was already converted to
  `bytefold`, and its own comment records that the correction is what made the adjacent guard bite.

- **tests (detector):** the line-memo complexity guard now measures on the CPU clock with a fixture large enough to resolve, ending a macos-latest flake that made unrelated PRs look red. `TestAssignLineColumnsMemoIsLoadBearing` failed at **2.90x against its 2.5 bound on CORRECT code**, with `base=1.690ms` — a single wall-clock reading below `perfguard.MinMeasurableCPU`, so mostly scheduling noise. Its own comment had predicted this and named the remedy: *"either this fixture grows until it clears the clock, or the pair moves onto `internal/perfguard.Measure`"* — and the answer is **both**, where doing only the second would have looked like a fix while changing nothing. At the old size the base CPU reading is **242µs**, under the floor, so `Measure` falls back to the wall clock on every platform and the statistic is still the contended one that flaked: measured on darwin/arm64, 4,000 matches → 242µs (wall), 16,000 → 1.000ms (wall), 48,000 → 3.400ms (cpu), **96,000 → 9.025ms (cpu)**. 96,000 is the first size with real *margin* above the floor rather than the first to cross it. `Measure` supplies the three things whose absence caused the failure: a CPU clock rather than wall (contention steals wall time without changing cycle count), a ratio of **minimums** over two pairs rather than one sample, and the tick gate, which declines to divide a base the clock cannot resolve instead of reporting noise as a regression. **The regression is still caught, verified by forcing the memo hit false in `ResolveLineSpans`: correct code reads 0.99x–1.05x and the defect reads 8.18x**, so the unchanged 2.5 bound now sits 2.38x below the worst correct reading and 3.27x above the regressed one — both wider than before and both over the repo's 1.5x convention. Correct-code cost is 0.48s; the 42s regressed run is only ever paid when the defect is present. Fixtures are built **outside** the timed region, one per timed call, because `AssignLineColumns` mutates its argument — reusing a slice would time an already-assigned set on the second pair, and building inside the closure would charge each reading for a construction cost differing between base and big by exactly the thing being measured, the line length. The column validation moved out of the timed path and now runs on **every** fixture rather than one, because an assignment that silently stopped happening is fast and would report a beautifully flat ratio.


### 🔨 Internal

- **policy: no cross-tool compliance checks in this repository.** The ASH integration guard
  (`cmd/ash_integration_contract_test.go`, twelve tests vendoring another tool's flag list, exit-code
  set, version window and bundled-config keys) and the ASH version-window release gate in
  `release.yml` are **removed**. Whether a downstream tool's integration still works is that tool's
  test suite's job; carrying its contract here meant every release and every checklist answered for
  constants we do not own — including a gate that would have blocked our releases until a third
  party updated its pin. What stays is everything in that file that was **ferret-scan's own
  contract** wearing borrowed framing, rewritten ferret-native in `cmd/cli_contract_test.go`:
  findings exit 0 on the ordinary path (with `--pre-commit-mode` pinned opt-in), SARIF `results` an
  array never `null` with a `ruleId` on every result, `--format` beating a config file's `format:`,
  `--show-match` as the **only** value-revealing flag (probed against `--explain`, with
  `--show-match` as the positive control), the `FERRET_PRECOMMIT=0` opt-out covering all five
  environment signals (#353), and `--exclude` failing loudly on a malformed pattern and reporting a
  zero-hit one (#729). Six tests, every non-vacuity check preserved.

- **perfguard:** the evidence [#649](https://github.com/awslabs/ferret-scan/issues/649) says is the
  only thing that can settle it is now collected on every CI run, instead of being reconstructed by
  arithmetic from a ratio after the fact. `perfguard.Growth` carries the raw per-pair readings and
  exposes the **base/big spread** (max/min across pairs) — the statistic that distinguishes "this
  runner is slow" (both sides scale; the ratio is fine) from "this runner is unstable" (one side
  scatters; the ratio is an artefact of which sample the minimum picked). macos-latest's 6.40x linear
  reading was the second kind: two base readings 1.7x apart under big readings that agreed within 3%.
  A new instrument test runs the two thin-margin controls and the genuine quadratic at **2 and 4
  pairs** and logs spreads, raw readings, and the same-run **quad/linear quotient** (scale-invariant
  by construction — a uniformly slow runner cancels out of it). Its name matches the existing CI
  report step's `-run` pattern, so the numbers appear on all three runners every push with no
  workflow change. Log-only with non-vacuity fatals — #620, #643 and #648 all came from tuning these
  bounds against local measurements, and this is the refusal to do it a fourth time: the decision
  between "more pairs" and "relative bound" gets made on runner evidence.

- **A guard on the ASH integration contract, which nothing in this repository referenced before** ([#702](https://github.com/awslabs/ferret-scan/issues/702))
  - AWS Labs' `automated-security-helper` (ASH) ships a first-party plugin that runs this binary as a
    subprocess and parses its SARIF. Nothing here referenced ASH, so every CLI-surface change shipped
    with no signal that a downstream consumer parses it. ASH's own source records what that cost:
    `pip install ferret-scan` picked up a build whose new `API_KEY_OR_SECRET` detector matched
    `session: Optional[Session]` in generated Pydantic schemas at HIGH confidence, and **every open ASH
    PR went red with no source change**. Its `spec/` log records four more rounds of chasing us — the
    version window, the check inventory (20 → 19 checks, `KEYWORD_MATCH` dropped), empty results
    changing from `null` to `[]`, and narrowing its accepted exit codes from `{0,1,3}` to `{0,3}`.
  - Adds `cmd/ash_integration_contract_test.go`: twelve tests pinning only what ASH actually observes —
    the flag surface, exit codes, and the SARIF fields it parses. The contract is **vendored as
    constants taken from ASH's plugin source rather than its prose**, because the two disagree: the doc
    names three hardcoded flags and leaves four spellings unstated, while the code emits **23**.
  - **Found a live break, reproduced on merged `main`.** Pre-commit detection fires from the
    environment alone (`PRE_COMMIT`, `_PRE_COMMIT_RUNNING`, `PRE_COMMIT_HOME`, `PRE_COMMIT_HOOK`,
    `GIT_HOOK_TYPE`). With ASH's flag set byte-identical and only the environment changing, the exit
    code goes **0 → 1** — outside ASH's success set, so ASH reports the scanner as FAILED rather than
    reporting findings — and the result set shrinks from `AWS_ACCESS_KEY, VISA` to `VISA`, because
    detection also switches the active profile. `PRE_COMMIT_HOME` is the likely one to bite:
    `pre-commit` sets it, so any CI image or shell with pre-commit installed carries it into an
    unrelated ASH run.
  - The remedy is one line on ASH's side, `FERRET_PRECOMMIT=0`, which measurably restores exit 0 and
    the full result set for all five signals. Because that remedy is invisible from ASH's side, a
    dedicated test ties the opt-out to every one of the five signals it has to cover: if it stopped
    covering one, ASH would keep setting the variable, keep believing it was protected, and silently
    report failed scans again.
  - **A disclosure boundary, pinned.** ASH aggregates our SARIF into a report commonly archived as a
    CI artifact for a whole organisation, and it warns operators about `--show-match` **only** — not
    about `--explain`, which it also emits. Measured: `--explain` reveals no matched values and
    `--show-match` reveals all three test values, so ASH's warning is on the right flag and only that
    flag. A test now holds that line, using `--show-match` as its positive control so a run that
    stopped detecting cannot read as "no leak".
  - Also pinned: `--format sarif` beating a contending config `format:`; `results` being an empty
    ARRAY and never `null` on a clean file; a non-empty `ruleId` on every result (ASH's suppressions
    key on `(path, rule_id)`, so a rename silently voids them); exit 0 on a scan that **found**
    data; and the set of config keys this binary reports as unknown — ASH's bundled config already has
    four inert ones, and since we only warn while ASH passes `--quiet`, a renamed key makes a user's
    setting stop working with no error anywhere.
  - The version check reads the **git tag**, not the built binary. Its first form ran the binary's
    `--version` and skipped on the dev default — which made it skip **100% of runs**, because the test
    builds with a plain `go build` and no `-ldflags`, so `internal/version.Version` is always
    `0.0.0-development`. A guard that can never fire is worse than no guard, since its comment stands
    in for coverage that does not exist. The tag is the real source of truth: releases are cut by
    pushing `v*` and goreleaser derives the version from it. Verified in both directions — it passes on
    `v2.4.5` and fails on a throwaway local `v2.5.0` tag naming the exact consequence.
  - **Stated limitation rather than papered over: this cannot gate a release as CI stands.**
    `go-test.yml` checks out with the default depth and fetches **no tags**, and does not run on tag
    pushes; `release.yml` checks out with `fetch-depth: 0` but runs goreleaser with **no test job and
    no `needs:` on tests**. So nothing test-shaped can block a tag today. Making this effective needs a
    workflow change, tracked separately.
  - Test-only. No production code changed and no output moves.

- **Metadata key census over the real validator set, correcting the numbers #621 was reasoning from** ([#621](https://github.com/awslabs/ferret-scan/issues/621))
  - The existing bucket-cliff guard bounds a finding's metadata key count against the point where a
    Go map allocates a second bucket. It drives a synthetic probe validator that emits exactly ONE
    metadata key, and its own comment says that is deliberate — "so the budgets below measure the
    RETENTION mechanism and not that validator's own vocabulary". That is right for the byte budgets
    and fatal for the cliff, because **the cliff is vocabulary**: the count is precisely what the
    fixture pins.
  - Measured over the golden corpus with the real validator set: **every one of the 108 findings
    carries 9 to 31 metadata keys. Not one is at 8.** The cliff that guard is named for was crossed by
    100% of real findings before it was written, and it passes.
  - Adds `TestMetadataKeyCensusOverTheRealValidatorSet`, which drives the real validators and locks a
    per-type census of the widest finding's key count and key names as a golden file. A new metadata
    key from any validator or from the document bridge now changes that file and has to be justified
    in review. Verified against a key added in a **validator**: the probe-based guard still reports
    `ok`, the census fails and names the band crossing (`AWS_ACCESS_KEY keys=14 band=1` →
    `keys=15 band=2`, a measured +576 B per finding).
  - Corrects the claim that trimming metadata "saves only 6%". That figure was measured on the
    8-key probe, where removing four keys crosses no band and recovers only the value bytes. On the
    real population, dropping the four document-level keys takes **821 → 498 B per finding, 39.3%** —
    which reverses #621's conclusion that the hoist was not worth doing.
  - Checks the hardcoded cliff constant against the running toolchain instead of trusting it. Go 1.24
    replaced the map implementation wholesale with Swiss tables, and a constant describing runtime
    internals goes silently wrong across such a change; the bands are now measured (9, 15 and 29 keys
    on go1.27.1) and a mismatch names the constant. The probe uses the **minimum** of three samples,
    because at one sample it reported a phantom band at 2 keys — heap-measurement noise is one-sided.
  - Byte figures are deliberately kept out of the golden and out of every assertion: they come from
    the allocator, and this repo has been burned by thresholds calibrated on one machine (#509, #546).
    The golden holds counts and key names only, which are exact on every platform.
  - Renames the probe-based guard to `TestBridgeMetadataContributionStaysBelowTheBucketCliff` so its
    population is stated in its name rather than implied, and it is no longer read as a bound on real
    findings. Both guards are kept: they cover different populations.

- **tests (medicalid):** commit the adversarial corpus for [#533](https://github.com/awslabs/ferret-scan/issues/533) as a permanent **precision baseline**, ahead of any rule that would need it. Test-only, zero behaviour change, green at HEAD. #533 asks that an OMOP CDM export's `person_id` be admitted as an MRN, and it is a real leak — an OMOP `person` export reports **0** MEDICAL_ID findings, `--enable-redaction` writes no file at all, and the exit code is 0, so the patient key stays cleartext, while the **same synthetic value** in an Epic Clarity layout reports at **90**. `TestOMOPGenericIdentifierColumnsStayUnadmitted` already records why the obvious fix is refused (`person_id` is a generic surrogate key; admitting the name would make every `person_id` column in every schema medical context) and names the only viable direction: a **table-level** signal keyed on sibling columns. **That rule was implemented once and rejected on measurement, not on review** — it passed every acceptance case the issue lists, then fired at **HIGH/90 on 17 of 17** constructed non-clinical schemas, and under `--enable-redaction` would have **rewritten** those files where the baseline wrote nothing. This commits those 19 schemas — education/LMS, ML feature store, ontology, hotel, support tickets, actuarial, childcare, game telemetry, XBRL, ecology, HR, library, retail, transit, agriculture, sports, survey, plus a marker-free table and a same-line prose case — each asserting the current silence, so a later design cannot quietly turn any of them into a finding. **The baseline is proven to bite rather than merely present:** simulating the rejected design (one OMOP-ish sibling marker admits `person_id`, matched as a substring) turns **16 of the 19 red while flipping the OMOP case to a finding** — the exact shape that passed its own acceptance list. `childcare attendance` is in the set specifically because `care_site` as a substring matches `daycare_site_id`. Two companions make it non-vacuous: an Epic Clarity control using the same value must keep reporting, since 19 assertions that something reports *nothing* would pass equally well against a broken validator; and `TestTheOMOPGapIsStillOpen` asserts the current wrong behaviour so a fix **must** invert it deliberately, in the same change that keeps the corpus green — the pairing the rejected attempt lacked. The traps are recorded in the file for whoever takes the redesign: require a **count** of clinical markers rather than the presence of one, match on **word boundaries**, verify each vocabulary entry can match a real header at all (`observation_fact` is an i2b2 *table* name and can never appear as a column), and read `tabular.NormalizeHeader` to learn what header spellings the predicate is actually compared against.

- **ci, tests:** the complexity guards no longer run under the race detector, which was **OOM-killing `ubuntu-latest`**. That job was terminated by `SIGTERM` — *"The runner has received a shutdown signal"* — six times, always mid-suite at 244-306s, never on windows or macos, and **with no test reporting `FAIL`**. Six hypotheses were eliminated by measurement before the cause was found (test-suite OOM, `-race` compile OOM, disk exhaustion, concurrency cancellation, a configured timeout, and the redundant cache step — that last one removed here anyway, and the SIGTERM then happened with its `tar` failure absent, refuting the 4-of-4 correlation it had). The cause was invisible locally for two reasons worth recording: every measurement was taken on **darwin/arm64** while `-race` is ThreadSanitizer, whose footprint differs on **linux/amd64**; and `/usr/bin/time -l` reports **one process's** peak rather than the sum across concurrent test binaries, so it reported 3.3 GB against a 16 GB runner and looked safe. Sampling the runner itself settled it in one run: `goldencorpus.test` grew **1.2 GB → 14.4 GB in 45 seconds**, exhausting 16 GB of RAM and all 3 GB of swap. **The chain, each link measured:** the `socialmedia` validator allocates **~30 KB per match**; `-race` multiplies that **~22×** to ~663 KB; its big reading produces 4,800 matches (**3,032 MB**); and the guard holds `2*pairs` readings with GC disabled. Its fixture cannot shrink — both sizes must stay above `maxClusterMatches` (1000) or they measure different code paths, and its non-vacuity floor needs 1,100 matches. **The fix is to stop running a single-goroutine CPU-ratio measurement under a data-race detector.** It can find nothing there, and it costs ~**70×** memory (**101 MB against 6.9-8.1 GB**, measured on this guard) *and* accuracy, since it compresses the very ratios being compared — which is why this file carried `raceCeilingMultiplier` and why [#509](https://github.com/awslabs/ferret-scan/issues/509) had to retune a threshold. So the guards skip under `-race` and a dedicated CI step runs them without it: all **18** targets still assert, and the package's peak under `-race` falls to **326 MB**. That removes the *reason* for those race adjustments rather than compensating for them again. Two alternatives were tested and rejected rather than assumed: `runtime.GC()` and `debug.FreeOSMemory()` between readings (Go returns memory to the OS lazily, so RSS did not drop — 6.1-7.6 GB, no better), and `GOMEMLIMIT` (bounds the live heap, not RSS, and RSS is what the OOM killer sees — 7.5 GB → 6.1 GB at a 2 GiB limit). **`socialmedia`'s ~30 KB per match is a real inefficiency in its own right** and is filed separately: a user scanning a file of profile URLs pays it with no race detector to blame.

- **ci:** drop the redundant Go module cache step, which failed on every run that got a cache hit, and print the complexity guard's measured ratios on each runner. `actions/setup-go` already caches **both** paths a manual step would name — `~/go/pkg/mod` and `~/.cache/go-build`, keyed on `go.sum` — and it does so by default, so the separate `actions/cache` over the same paths did not merely duplicate the work: setup-go extracted first, the second restore tried to write the same files, and `tar` exited 2. Measured from an ubuntu-latest log — `setup-go: Cache hit … ~678 MB … restored successfully`, then `cache: … ~677 MB` followed by many `/usr/bin/tar: …: Cannot open: File exists` and `Failed to restore: "/usr/bin/tar" failed with exit code 2`. So every cache-hit run **re-downloaded ~677 MB and then failed to unpack it**. It also correlated with the runs that died: all **3** ubuntu jobs killed by `SIGTERM` at ~245s carried this failure, against **1 of 5** that passed — suggestive, and deliberately **not** claimed as the cause, since removing a step that always fails is right on its own terms. Separately, a `continue-on-error` step now runs the complexity guard with `-v` so its ratios are visible: `go test` hides `t.Logf` output for a PASSING package (as it does `fmt.Println` — both measured), which is why the 8.0 threshold had been resting on one machine's numbers with no per-platform data to check it against. It is anchored after **Build** rather than after the test step, because the granularity step added alongside it anchors there and two insertions at the same point conflict — measured with a real merge, not guessed.

- **email:** an address whose top-level domain is not in the IANA root zone no longer outscores a real one. `a@b.notatld`, `log@app.log`, `backup@db.sql`, `data@set.parquet`, `report@2024-01-15.csv` and `archive@2024.tar` all reported at **HIGH 90**, while `jane@example.com` reported at **LOW 40** — a meaningless suffix beat a plausible address by 50 points. Reported by an external contributor scanning coding-agent tool output, where `user@1.service` and `report@2024-01-15.csv` broke `systemctl` and file operations ([#587](https://github.com/awslabs/ferret-scan/issues/587)). **Three separate defects, and the first one made the other two unfixable.** (1) The TLD list carried the comment *"Complete IANA TLD list - updated December 2024"* and held **684 entries against IANA's 1,438** — 48% complete, missing **767** real TLDs including every one of the **151** internationalised (`xn--`) domains, an entire category never curated, plus `.amazon`, `.google`, `.aws` and `.phd`. Those four are the exact TLDs named in `CalculateConfidence`'s own comment as the reason a `-100` penalty for an unrecognised TLD had to be removed: it was suppressing real email. It also held **13 entries that are not TLDs at all**, which admitted fakes. So "unrecognised TLD" was almost meaningless and no penalty resting on it could be trusted in either direction. Replaced with the generated root zone, provenance and refresh command recorded in the file. (2) The penalty was **-10** from a base of 100, leaving every `word@word.ext` at 90. Now a **confidence ceiling** instead, which is the mechanism `dual_path_bridge.clampToCeiling` provides and whose contract is the reason it is right here: *"a demoted finding is still reported and still redacted"*. **Nothing is suppressed**, so the property that motivated removing the `-100` is preserved. (3) The 684-entry map was a composite literal **inside** `hasValidTLD`, so it was allocated and populated on **every email candidate**; hoisted to a package var, **3.45s → 2.67s on 20,000 emails, 23% faster**, identical findings. **The ceiling is 55 (LOW), and it was 75 (MEDIUM) until measurement overturned that.** The MEDIUM reasoning was that the caught population would be a mix of filenames and real addresses on recently delegated TLDs — but **0 of 248** ccTLDs were missing, **151 of 151** IDNs were, the absent gTLDs are the decade-old 2013-16 brand round, and no pre-2007 TLD was missing. The gap was curation, not staleness, so LOW is the honest band. **That is conditional on staleness being detectable**, which is why `make check-tlds` and a weekly workflow are part of this change: the script follows `scripts/go-version.sh`'s contract exactly — verify against the registry when the network is there, **warn and exit 0** when it is not, because a check that hard-fails offline gets switched off — and the workflow opens a single tracking issue on drift rather than filing one every Monday. Real addresses gain from the list fix too: `x@corp.amazon`, `y@team.google`, `z@eng.aws` and `a@b.phd` went from 90 to **HIGH 100**, having been penalised for being real. Five mutations pin the tests and two caught defects in them first — the demote test originally asserted only the CHECK and not the ceiling, so deleting the metadata assignment left it green, and a bad mutation of my own read as a passing test until it actually dropped the IDN entries. `confidenceCeilingKey` is declared locally rather than imported from `internal/validators`, matching `secrets`, `ipaddress` and `ssn`, because a test in that package imports this one and the import is a cycle. **0 golden files changed.** Filed from this work: [#588](https://github.com/awslabs/ferret-scan/issues/588) — the same defect class pointed at MISSES rather than false positives, where 48 of 249 ICAO country codes mean a Kenyan passport scores 10 points below an identical American one. Closes [#587](https://github.com/awslabs/ferret-scan/issues/587).

- **tests (complexity guard):** the growth-ratio guard now measures CPU time with GC disabled and compares the MINIMUM of a few readings, because the wall-clock statistic it replaces had stopped ordering quadratic above linear. Measured under 28 external busy-loop processes on 14 CPUs with `-race`: a genuine O(n²) validator read **9.94x while a single-pass one read 10.20x** — not merely overlapping populations but **inverted**, and at 10.20x the linear reading is above the 8.0 threshold, which is [#546](https://github.com/awslabs/ferret-scan/issues/546) exactly: the guard failing on correct code. No threshold can fix a statistic whose ordering is wrong. **Three candidate fixes were measured and rejected first**, one of them the approach [#579](https://github.com/awslabs/ferret-scan/issues/579) itself proposed: fitting an exponent over ≥3 sizes degrades in lockstep with the ratio (1.970 idle → 1.656 loaded), because the perturbation is not the constant additive offset that model assumes; enlarging the base reading made it **worse**, not better (12000 reps gave the lowest median of the three sizes tried, 8.73x, since a longer measurement spans more contention); and normalising the quadratic against the linear synthetic in the same run gave a separation of **0.98x**. `runtime/metrics` CPU classes were tried too and are unusable here — 9 of 9 zero-delta on the linear arm, and 2.18x where ~16x was expected, because they are scheduler-sampled rather than accumulated per call. **Two independent causes, both removed.** Contention inflates the short base term proportionally more than the long one, dragging the ratio DOWN toward passing; CPU time is immune because `getrusage(RUSAGE_SELF)` excludes other processes, and `go test` runs each package as its own process. GC is real CPU work that scales with heap, so it survives the change of clock: an **allocating** linear validator read 10.04x with GC on and **3.95x** with it off, and since production validators allocate a `Match` per finding and cannot avoid it, GC is disabled for the measurement rather than the fixtures being rewritten. The estimator is a ratio of **minimums** rather than a median, because contamination is strictly one-signed — it only ever adds — so the minimum cannot overshoot the true cost and converges fast: the minimum base reading was 3.727ms under load against 3.703ms idle, a 0.6% difference. That also removes the explicit warm-up pair, since a cold reading is the maximum rather than the minimum. **A false-negative hole is closed as a side effect:** the old design took one reading and re-measured only if it exceeded the threshold, so a genuine quadratic whose single reading was contaminated down to 7.17x never entered confirmation and passed. Every target is now measured the same way every time. **The threshold stays at 8.0**, but on a new basis — all 18 targets read **3.81x-4.60x** against a genuine quadratic at 13.85x-16.15x, so it sits 1.74x above the worst correct reading and 1.75x below the regression, symmetric margin where the previous statistic had none. Verified on production code, not just synthetics: defeating dob's line-global keyword hoist makes the guard fail at **12.66x** with per-pair samples [12.64x 12.78x], against 4.56x unmutated. The three controls are rewritten for the new estimator, and the one that injected a hardcoded 9.68x as a stand-in for a contended reading is replaced — it tested the arithmetic of the statistic, not its behaviour under the condition that breaks it. In its place, `TestNothingInThisPackageRunsInParallel` enforces the one assumption process-wide CPU accounting depends on, which is that nothing else in this process burns CPU during a measurement: 28 busy **goroutines** (as opposed to processes) inflated a base reading 4.374ms → 39.559ms and turned a 4.07x scan into 11.62x, so a stray `t.Parallel()` in this package would silently produce false O(n²) reports. Its needle is assembled from fragments so it does not match its own source, after a first version flagged its own error message. Cost: the guard goes from 22.4s to 45.8s under `-race`; 3 pairs instead of 2 would buy 0.06x on the worst reading for another 24s, which is why it is 2. CPU time is read through stdlib only — `getrusage` on unix, `GetProcessTimes` on Windows — needing no new dependency, and falls back to wall clock with the clock named in the log if a platform's CPU resolution is too coarse to divide, so a coarse clock cannot silently switch the assertion off. Closes [#579](https://github.com/awslabs/ferret-scan/issues/579).

- **detector:** new `Match.SourceKind` field (zero-value `SourceKindFile`) classifies match origin. `SARIF` and `gitlab-sast` formatters skip path-normalization (`%SRCROOT%`, basename rewriting) for matches with `SourceKindVirtual`. JSON serialization is omit-when-empty so existing consumers see no change.
- **parallel:** extracted shared `parallel.RunValidators(ctx, validators, content, strategy)` helper from the worker pool. Worker pool now passes a retry-backed strategy; in-memory callers pass nil for direct invocation. Same dual-path / metadata-skip behaviour preserved.
- **tests:** two complexity guards no longer fail on a slow CI runner while the code is linear. `TestCreateBasicLineMappingsIsLinear` failed on macos-latest at a 12.3x wall-clock ratio against a 12.0x limit (base=7.44ms), while its own absolute ceiling passed with a 22x margin; the ratio is now measured in **allocated bytes**, which is the same defect without a clock — the regression re-splits the whole text per line, so it is O(n²) in bytes, measured 4.6x linear against 26.4x regressed, and byte-identical under `GOMAXPROCS=1`. `TestAssignLineColumnsComplexityDistinctAndRepeated` failed on windows-latest at 307ms against a 250ms ceiling — the only sub-second wall-clock ceiling in the repo, where every other complexity guard allows 2-20s — while its scale-free growth ratio correctly read 5.7x; the ratio is now the discriminator at 9x (evenly splitting a worst-observed 5.9x from a measured 13.6x) and the ceiling is the file's existing 4s catastrophe net. Both fixes were mutation-verified against the restored regression. Closes [#504](https://github.com/awslabs/ferret-scan/issues/504).
- **position correlation:** delete a correlation method that could never be returned. `CorrelationContextual` and its scorer were dead in two independent ways, and both were re-proved before deleting anything. **The arithmetic:** `calculateContextualMatchConfidence` has an analytic maximum of exactly **0.75** — measured as the max over 20,001 inputs including the best case of identical contexts — against a gate of **0.8**, and the gate is immovable because `SetConfidenceThreshold` has **zero call sites** (the same-named methods on the plaintext, office and image redactors set their own fields, not the correlator's). **The reachability:** proved by execution rather than grep. A temporary counter and panic probe in `CorrelatePosition`, with a positive control at function entry, recorded **6,655 correlations across the full test suite and a 17-file-type corpus x 3 redaction strategies, with 0 branch entries** — and the positive control fired on all 6,655, so the zero is a measurement rather than an unwired probe. Forcing entry confirms why: with fuzzy disabled the scorer returns 0.6825 against the 0.8 gate, and the only state the default configuration can enter the branch in is "target absent from the document", where `findBestContextualMatch` returns nil because it requires at least one verbatim occurrence. **Deleted rather than re-gated**, because lowering a gate changes behaviour while removing unreachable code does not. 148 lines go: the enum value, its `String()` case, the branch, `tryContextualMatch`, `calculateContextualMatchConfidence`, the `ContextMatch` type, `findBestContextualMatch`, `findAllOccurrences`, `extractExtractedContext` and a now-unused import. The fuzzy branch is deliberately untouched and is now pinned by test — deleting it is the mutation that matters most, and it fails four assertions. **Zero behaviour change, proven rather than asserted:** across 17 file types, findings JSON is byte-identical on all 51 comparisons once the nondeterministic `duration_seconds` is normalised (the normaliser sanity-checked against a same-binary self-diff), redacted bytes are identical 17/17 for both `simple` and `format_preserving`, and for `synthetic` — where two runs of the SAME binary differ on 16 of 17 files, and 3 differ in length, so neither bytes nor length is a valid oracle — the redaction audit log was compared instead: **474 redaction decisions, 0 mismatches**, including the per-site `confidence` field the deleted branch would have influenced. A leak audit recursing into zip members found identical sets of surviving values before and after, with a per-file positive control asserted present so an all-clean report could not come from an empty file. Golden and the scorecorpus baseline are both untouched, which is the check that would have caught a behaviour change. Also corrected: the `PositionCorrelation.Method` doc comment listed `contextual` as a value it can hold and omitted `heuristic`, the value it actually falls back to. Closes [#383](https://github.com/awslabs/ferret-scan/issues/383).
- **build (go 1.27.1):** move every Go pin to **1.27.1** and fix the check that let one of them drift unnoticed. `.go-version` is the single source of truth and `make sync-go-version` propagates it, so the mechanical part is `echo 1.27.1 > .go-version` plus the tool: `go.mod` to `go 1.27`, `.gitlab-ci.yml` to `GO_VERSION=1.27.1` / `golang:1.27.1-alpine`, and the Dockerfile builder to `golang:1.27.1-alpine@sha256:3f6d04dc…`, whose digest the tool resolved from the registry and which was cross-checked independently against `public.ecr.aws` before trusting it — a hand-typed digest is a build that either fails to pull or pulls something unintended. **The check was validating a comment.** `check_dockerfile` greps the whole file for a `golang:<ver>-alpine` tag and takes the first match, and the header comment contains one (`crane digest …/golang:<ver>-alpine`). So the `FROM` line had drifted to **1.27.0 while `.go-version`, `go.mod` and `.gitlab-ci.yml` all still said 1.26.7**, and `check-go-version` printed a green tick for it — measured, and confirmed with a control: planting a 1.28.0 `FROM` line makes the old checker report `✅ Dockerfile tag: 1.27.1-alpine`, because that is what the comment says. Both the tag and digest greps are now anchored to `^FROM`, which is the only line that determines what gets built, and the planted drift is correctly rejected. Same defect class as the documented-flag work: a guard that reads the wrong thing reports on the wrong thing. Also refreshed: six documents that named a stale version as the current one, including `GO_VERSION_MANAGEMENT.md` (1.26.6 — already behind before this change) and the Windows install and cross-compile guides; the Dockerfile's CVE rationale is rewritten as history rather than as a claim about the current pin, since each step in it was a security fix worth keeping. Verified on 1.27.1: `go build`, `go vet` and the full suite all clean, and `check-go-version` green across every pin with the digest confirmed against the registry. **Deliberately not touched:** `docs/deployment/GITLAB_CI_SETUP.md` claims a `test:go-1.24` / `1.25` / `1.26` matrix, and measurement shows **all 10 job names it lists are absent** from `.gitlab-ci.yml` while **all 8 real jobs go unmentioned** — refreshing those version numbers would only make the fiction more current, so it is filed as [#575](https://github.com/awslabs/ferret-scan/issues/575) instead.

<a name="v1.7.0"></a>

- **changelog:** `[Unreleased]` had swallowed 27 releases because nothing cut it at release time, and
  the only tool that ever tried (git-chglog, removed in #646) REGENERATED the file from commit
  subjects — destroying the hand-written measurements it exists to carry
  ([#647](https://github.com/awslabs/ferret-scan/issues/647)). Releases now promote instead:
  `.github/workflows/changelog-promote.yml` fires on `release: published` (after goreleaser, so the
  tag never points at a post-hoc edit and the release tree is never dirtied), runs
  `scripts/promote-changelog.sh`, and pushes the rename + a fresh empty `[Unreleased]` to `main`.
  The script's guarantees are tested against the real script on fixture changelogs: **byte
  preservation** (removing the two inserted lines reproduces the original exactly — the strong form,
  not "the bullets are still there somewhere"), idempotence on a re-published release, no-op on an
  empty section, and a hard failure on a missing `[Unreleased]` anchor rather than a guess. The
  27 already-folded releases are deliberately NOT backfilled — nothing maps a bullet to its tag, and
  a half-accurate backfill reads as authoritative; a pointer to the GitHub release notes stands in
  their place, per the issue's own recommendation.

## [v1.7.0] - 2026-05-08

### 🚀 Features

- **web:** drag-and-drop folders onto the upload zone — the browser walks the folder client-side via `webkitGetAsEntry`, applies any configured `--exclude` patterns during the walk, and uploads each file with its relative path so findings display as `myrepo/src/foo.go`. Single-file drops and the native picker still work; PR #52 also unifies "Choose Files" / "Choose Folder" into matching styled buttons and uses `showDirectoryPicker` where available so excluded dirs (`.git`, `node_modules`, `__pycache__`) are skipped before the browser prompts.
- **web:** wire `--config`, `--suppression-file`, and `--exclude` through web mode so the server uses the same configuration as the CLI instead of always reading `~/.ferret-scan/suppressions.yaml`. New `/config-info` endpoint surfaces configured exclude patterns to the front-end.
- **suppressions:** append `# pragma: allowlist secret` to `hash:` lines in the suppression YAML so the file itself doesn't trigger secret-scanner false positives. Idempotent on re-save.
- **web:** suppression expiration bulk operations — Make Permanent / Renew 30 Days actions on selected rules, backed by `POST /suppressions/bulk-update-expiration`.

### ⚡ Performance

- **suppressions:** `IsSuppressed` is now O(1) via a hash index rebuilt on load and on every save. Per-call microbench (no-op match against a non-matching rule set):

    | rules  | before     | after    | speedup |
    |-------:|-----------:|---------:|--------:|
    | 100    |   870 ns   |  620 ns  |   1.4×  |
    | 1,000  | 2,984 ns   |  631 ns  |   4.7×  |
    | 10,000 | 23,236 ns  |  640 ns  |  36×    |
    | 50,000 | 113,155 ns |  619 ns  | 183×    |

- **web:** cache `SuppressionManager` on the `WebServer` with mtime-based reload — eliminates the per-request YAML re-parse that previously dominated `/scan` and `/suppressions` latency. With a 5,000-rule (45k-line) suppression file across 50 sequential requests:
  - `/scan`: 68.7 ms → 28.5 ms per request (**2.4×**)
  - `/suppressions`: 67.3 ms → 29.6 ms per request (**2.3×**)

- **validators:** hoist hot-path regex compilations to package level. Per-call microbench:

    | function                      | before     | after     | speedup | allocs   |
    |-------------------------------|-----------:|----------:|--------:|---------:|
    | `containsEnhancedPhoneNumber` | 8,293 ns   | 1,057 ns  |   7.8×  | 200 → 0  |
    | `extractEmail`                | 1,653 ns   |   378 ns  |   4.4×  |  37 → 0  |
    | `containsEnhancedGPSData`     |   432 ns   |   184 ns  |   2.4×  |   8 → 0  |
    | `isVersionNumber`             | 1,562 ns   |    86 ns  |  18×    |  62 → 1  |
    | `calculateCopyrightConfidence`| 1,376 ns   |   199 ns  |   6.9×  |  35 → 0  |

  Multi-line PEM regexes (SSH/cert/PGP) in the secrets validator and the year pattern in the intellectual-property validator are now compiled once at package init instead of recompiled per call.

- **parallel:** unbounded goroutine spawn in `ResourceMonitor.notifyCallbacks` replaced with synchronous invocation; callbacks that need async work spawn their own goroutine.

### 🐛 Bug Fixes

- **suppressions:** the web flow's hash mismatch — `getString` defaulted missing finding fields to `"Unknown"`, so `mockMatch.Context.AfterText` became the literal string `"Unknown"` when re-creating from a JSON body that omitted empty fields. Returns `""` now, so suppress-then-rescan in the web UI correctly suppresses the finding.
- **web:** suppressions inside `core.ScanFile` ran against the random temp filename, then matches were renamed to the upload's display name *after*. Suppressions now apply after the rename, so cross-mode rules (CLI rule applied to web scan and vice versa) match consistently.
- **parallel:** fix goroutine leak in `AdaptiveProcessor.adaptiveScalingLoop` — `Stop()` only stopped the ticker; the loop kept blocking on a channel that would never close. Now gated on a `done` chan closed via `sync.Once`. Also fixes a pre-existing data race in `Stop()` between the scaling loop's `adjustWorkerCount` (which swaps the worker pool) and the teardown's pool stop, via `sync.WaitGroup`.
- **suppressions:** parse errors on a malformed YAML file no longer silently produce an empty rule set — a stderr warning now names the file and the underlying error so users notice that their rules aren't being applied. Missing-file remains silent (the legitimate first-run case).
- **suppressions:** `RWMutex` around the new hash index makes `IsSuppressed` safe for concurrent use; previously the manager had no synchronization around shared state.
- **resilience:** `RetryWithBackoff` now treats `MaxInterval=0` as "no cap" instead of clamping every delay to zero, fixing a long-standing flake in `TestRetryWithBackoff_ContextCancellation`. Test rewritten to be deterministic.
- **preprocessors:** `readTextFile` now opens the file once instead of twice — closes the TOCTOU window between the size check and the read.

### 📦 Code Refactoring

- **web:** dedup 12 near-identical suppression HTTP handlers into a shared `suppressionEndpoint` wrapper plus typed `suppressionRequest` struct. `internal/web/server.go` shrank from 1,350 to 1,183 LOC (−167, −12%).
- **web:** delete unused `normalizePathForWeb` (strict subset of the live `sanitizeFilenameForDisplay`; zero callers since the initial commit).
- **parallel:** simplify `WorkerPool.Submit` — the `default` arm fell into an inner `select` identical to the outer one and had no behavioral effect.

### ✅ Tests

- new cross-platform GitHub Actions workflow `.github/workflows/go-test.yml` runs `go test -race -count=1 ./...` on `ubuntu-latest`, `macos-latest`, and `windows-latest`. Previously the repo had no Go unit-test workflow at all (only a secret-scanning workflow and a build-binary workflow). `tests/integration` is excluded from the test step (Windows-only files have separate pre-existing bugs); `vet` and `build` still cover them.
- restore `tests/helpers` package (was imported by `tests/integration/windows_*_test.go` but never committed).
- new tests: multi-line PEM detection covering 8 PEM types end-to-end, concurrent `IsSuppressed` under `-race`, `AdaptiveProcessor.Stop` goroutine-exit verification.
- track two validator test files (`internal/validators/email/validator_test.go`, `internal/validators/intellectualproperty/validator_test.go`, ~850 LOC combined) that the prior `*_test.go` ignore rule had been silently dropping from version control.
- `make test` targets repointed from the non-existent `./tests/unit/...` to `./internal/...`.

### 🛠 Build System

- bump GitHub Actions to versions running on Node 24 across all workflows: `actions/checkout@v6`, `actions/setup-go@v6`, `actions/cache@v5`, `actions/setup-python@v6`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `actions/github-script@v9`. GitHub is removing Node 20 from runners on 2026-09-16.
- remove `*_test.go` and `tests/` patterns from `.gitignore` — they had been silently dropping every Go test file from version control; existing tests survived only via `git add -f`.

### Pull Requests

- Merge pull request [#52](https://github.com/awslabs/ferret-scan/pull/52) from awslabs/feature/web-enhancements
- Merge pull request [#51](https://github.com/awslabs/ferret-scan/pull/51) from awslabs/dev/web-server-caching
- Merge pull request [#50](https://github.com/awslabs/ferret-scan/pull/50) from awslabs/dev/perf-and-cleanup
- Merge pull request [#48](https://github.com/awslabs/ferret-scan/pull/48) from awslabs/dev/web-folder-scan-and-suppression-fixes

<a name="v1.5.2"></a>
## [v1.5.2] - 2026-02-18

### 🐛 Bug Fixes

- **pdf:** recover from PDF library panics on corrupted files — `zlib: invalid header`
  errors in `ledongthuc/pdf` now return a graceful error instead of crashing the scan.
  Two-layer fix: `ExtractText()` catches panics via defer/recover, and the file router
  goroutines also wrap preprocessor calls in a recover as a safety net.

<a name="v1.5.1"></a>
## [v1.5.1] - 2026-02-18

### 🐛 Bug Fixes

- **pre-commit:** fix hook failing with "Executable not found" after pre-built binaries
  were removed from the repository. Switched from `language:script` to `language:python`
  so pre-commit automatically installs ferret-scan from PyPI into an isolated virtualenv.
  Also bumped hook rev from v1.3.29 to v1.5.0 and added `pyproject.toml` stub.

<a name="v1.5.0"></a>
## [v1.5.0] - 2026-02-18

### 🐛 Bug Fixes

- **redaction:** fix synthetic strategy silently skipping SECRETS, PASSPORT, SOCIAL_MEDIA, and INTELLECTUAL_PROPERTY — added type-aware generators for all four types
- **redaction:** fix synthetic person name generation producing random character strings — now draws from embedded name databases (~5200 first names, ~2100 last names)
- **redaction:** fix PDF and Office redactors using their own duplicate replacement logic instead of the shared implementation

### 📦 Code Refactoring

- **redaction:** extract ~600 lines of duplicated replacement generation code into shared package `internal/redactors/replacement` — each redactor's `generateReplacement()` is now a one-liner
- reduce duplication across scanner, suppress count fix, exponential retry backoff, 47 new tests

### 🚀 Features

- **person-name:** expand name database coverage with 53 unambiguous names from South Asian, West African, Eastern European, Middle Eastern, Japanese, and Italian backgrounds

### 📚 Documentation

- add `docs/user-guides/README-Redaction.md` — comprehensive guide covering all three strategies, validator×strategy support table, document type support, synthetic token formats, and config reference

### 🛠 Build System

- remove pre-built platform binaries from repository and git history (repo size: ~200MB → 2.2MB)
- simplify `.gitignore` to ignore entire `bin/` directory
- remove platform dispatcher shell script — `make build` outputs directly to `bin/ferret-scan`
- fix git-chglog `repository_url` pointing to internal CodeCommit instead of GitHub

### Pull Requests

- Merge pull request [#38](https://github.com/awslabs/ferret-scan/issues/38) from awslabs/refactor/code-quality-improvements
- Merge pull request [#37](https://github.com/awslabs/ferret-scan/issues/37) from awslabs/dev/fabio-dev

<a name="v1.4.0"></a>
## [v1.4.0] - 2026-01-13

### 🚀 Features

- add `--exclude` flag for file and directory exclusion with glob pattern support

### Pull Requests

- Merge pull request [#36](https://github.com/awslabs/ferret-scan/issues/36) from awslabs/dev/fabio-dev

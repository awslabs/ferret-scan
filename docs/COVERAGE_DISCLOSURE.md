# Coverage disclosure: files that were not examined

A file the scanner could not read is **not** a file with no findings. This document
records where each output format says so, and the one place it cannot.

## Why this exists

Only reported facts reach the consumer. If a scan cannot open a file and says nothing
about it, a pipeline parsing the output concludes the file is clean — and it may hold
anything. That is the same class of harm as a missed detection, arriving by a
different route.

Measured on a directory holding one findings-bearing `.txt`, one unreadable file and
one `.docx` whose body could not be extracted, the in-band signal on **stdout** was:

| format | before | now |
|---|---|---|
| `text` | in-band summary footer | unchanged |
| `json` | `stats.files_not_examined` | unchanged |
| `yaml` | `filesnotexamined` | unchanged |
| `csv` | **nothing** | stderr only (see below) |
| `junit` | **nothing** | `<testsuite name="not-examined">` |
| `sarif` | **nothing** | `runs[].invocations[].toolExecutionNotifications[]` |
| `gitlab-sast` | **nothing** | `scan.messages[]` |

The human-readable report was always produced for the machine formats — it went to
**stderr**, which pipelines routinely discard.

### The library and the web UI

Two consumers derived their own, poorer view of the same taxonomy, so the same scan was described
differently depending on where you read it:

| consumer | before | now |
|---|---|---|
| `pkg/scan` | `Incomplete bool` + one prose line | `Result.NotExamined[]` with `{Path, Cause, Detail}` ([#391](https://github.com/awslabs/ferret-scan/issues/391)); `ScanText` fills it too, naming its label ([#770](https://github.com/awslabs/ferret-scan/issues/770)) |
| `pkg/scan` caller ctx | ignored | `ScanText`/`ScanFile`: a ctx done at entry returns `(nil, ctx.Err())`; one that fires mid-scan returns the partial `Result` (`Incomplete`, `NotExamined` "coverage cut short") **and** an error wrapping `ctx.Err()`. A guard inside the engine (a size cap) keeps `(Result{Incomplete}, nil)` ([#770](https://github.com/awslabs/ferret-scan/issues/770)) |
| `pkg/scan.RedactFile` / `RedactFileContext` | `err == nil`; a not-examined file was copied out as the "clean" passthrough | an error wrapping `scan.ErrIncomplete`, with `RedactFileResult.Coverage` (`Incomplete`, `IncompleteReason`, `NotExamined`) alongside; no passthrough copy, and a partial copy only when the partial scan masked something, as `--file` writes it ([#770](https://github.com/awslabs/ferret-scan/issues/770)) |
| `pkg/redact.Engine.Redact` | `err == nil`, the input returned with what was found (often nothing) masked | an error wrapping `redact.ErrIncomplete` and the cause, with the partial `Result` (`Incomplete`, `IncompleteReason`, and both on `AuditRecord`) alongside ([#770](https://github.com/awslabs/ferret-scan/issues/770)) |
| `--stdin --enable-redaction` (the gateway) | stderr warning only; exit `0` under `--fail-on-incomplete`; nothing at all in pre-commit mode | exit `3` under the flag as for `--file`; the warning, or in pre-commit mode a one-line notice ([#770](https://github.com/awslabs/ferret-scan/issues/770)) |
| web UI `/scan` | `incomplete` + `incomplete_reason` | `not_examined[]` with `{path, cause, detail}` ([#417](https://github.com/awslabs/ferret-scan/issues/417)); the scan runs under the request's context, so a client that disconnects cuts it short ([#770](https://github.com/awslabs/ferret-scan/issues/770)) |

For every library sink the rule is the CLI's: **check the error before using the output.** A cut-short
result is returned for logging and retry, never as redacted output. The partial text or copy masks only
what was found before the cut, and a value the scan did not reach is in it in clear.

`Cause` is one of the six strings in the table below, spelled **identically** to what the CLI prints, so
a phrase carried from the browser or a library caller into a grep over CI logs matches. It is empty when
no producer stated a cause, which a consumer should present as unknown rather than guessing one — the
prose classifier it would otherwise fall back to defaults to `coverage cut short`, which claims a file
was partly scanned when it may not have been read at all.

Both fields are omitted when a scan is complete, so a clean scan's output is unchanged.

Why they diverged in the first place: a coverage-loss record carried only prose, and each consumer
recovered the cause by pattern-matching English. Measured against the real producer strings, **8 of 14**
came back with a cause other than the one the producer meant — six of them from a classifier's default
arm. The producer now states the cause ([#432](https://github.com/awslabs/ferret-scan/issues/432),
[#412](https://github.com/awslabs/ferret-scan/issues/412)) and the classifiers remain only as a fallback
for records that carry none.

## The eight causes

The heading said "six" while the table listed seven; two causes were added to the code
after it was written. It now agrees with the rows below, which is the point of documenting
a closed list at all.

| cause | meaning | were findings possible? |
|---|---|---|
| `cannot read` | permissions, vanished path, I/O error | nothing about the file is known |
| `cannot parse` | bytes do not match the declared type | no text was recovered |
| `no body text (metadata still scanned)` | opened and parsed, no body text found | **yes** — metadata was scanned and may already have produced findings |
| `coverage cut short` | a budget, size cap or timeout fired | **yes** — the file is partly scanned |
| `symlink not followed` | a link that dangles, loops, names a directory or device, or resolves outside the scanned tree | the target was never read; scan it directly |
| `file too large to scan` | over the size limit, so never opened — and of a type the tool WOULD have processed | no |
| `not a regular file` | the directory entry is a named pipe, socket or device node, or on Windows a junction, mount point or other non-symlink reparse point | the entry was never opened; it is not readable content |
| `path refused as traversal` | the path, once cleaned, still climbs above the directory it is relative to — or a walked entry resolved outside the tree being scanned | the path was never opened; name it absolutely to scan it |

The third and fourth never claim the file was unread. A `.docx` with an empty body but
PII in its author field appears both as findings *and* in this list, and saying its
contents were never read would contradict the same report.

`symlink not followed` (#326), `file too large to scan` (#324) and `not a regular file`
(#485) were added to the code after this table was written and are documented here
retroactively; all three are deliberately distinct from `cannot read`, which would assert
a failure that did not happen — for most of those files the bytes could have been read and
the tool declined.

`not a regular file` is also distinct from `symlink not followed`, and the distinction is
not pedantic: there is no link involved, the entry itself IS the pipe or device. Reporting
it as a symlink would be a true disclosure under a false heading. Before #485 such an entry
reached no counter at all — a directory holding one ordinary file and one named pipe
reported `total_files: 1` and exit 0, byte-for-byte the same accounting as the same
directory without the pipe, and `--fail-on-incomplete` also exited 0.

An **unprocessable** type is not one of the eight causes and does not appear in the
not-examined report. It is a genuine skip: no finding was ever possible from it, so listing
it among causes that mean "we may have missed something here" would be reporting a
non-event.

It IS named, though — just not here. A count alone is not a disclosure, because the output
is byte-identical whether the skipped files are build detritus or documents the operator
cares about. So the scan summary groups them by type:

```
Files: 29 scanned, 14 skipped (.test × 13, .DS_Store × 1) | Findings: 203 (20 high, ...)
```

and `json`/`yaml` carry the same data structurally as `skipped_types`, a field deliberately
distinct from the not-examined list so a consumer cannot confuse "declined, nothing was
possible" with "may have missed something". The human histogram is capped at six types with
the remainder disclosed as `and N more types`; the structured value is never capped.

Grouped by **extension** rather than by reason because the reason does not discriminate —
every one of those 14 returns the single reason `Unsupported file type`, so a reason
histogram has one bucket. Note the histogram describes the FILES, not the rule: the skip
decision is content-aware, and a one-byte file named `f.test` is scanned while a 20MB Mach-O
of the same name is not.

### What `path refused as traversal` covers, and what it no longer refuses

A filename containing `..` is **not** a traversal. `report..final.txt`, a date range
`2024..2025.csv`, and anything from a tool that writes `name..ext` are ordinary names, and
all of them are scanned. Eight gates in `cmd` used to ask `strings.Contains(path, "..")` —
a substring test where a path-segment test was meant — and every one of those names was
dropped. Measured before [#562](https://github.com/awslabs/ferret-scan/issues/562), on two
byte-identical files in one directory each holding one SSN:

```text
--file <dir>/normal.txt              1 finding    exit 0
--file <dir>/report..final.txt       0 findings   exit 0   "No files to process"
  ... --fail-on-incomplete           0 findings   exit 0
--format json --file <dir>           total_files 1, files_processed 1, files_skipped 0
```

The last row is why this cause exists. The dropped file was absent from the numerator *and
from the denominator*, so the printed numbers were self-consistent and a consumer reading
`files_skipped: 0` concluded coverage was complete. Only reported findings reach the
redactor, so the second file's SSN stayed in cleartext at a success exit code.

The gate is now a segment test: a path is refused only when `filepath.Clean` cannot resolve
its `..` away, meaning it climbs above the directory it is relative to. `../../etc/passwd`
is still refused. `/home/alice/../../etc/hosts` is accepted, because it cleans to
`/etc/hosts` — a path the caller could have named directly, and this gate fronts neither a
sandbox nor a document root. An absolute path outside the working directory is accepted, as
it always was: `--file /etc/hosts` works, and refusing it would be a new way to lose
coverage silently. See `cmd/path_traversal.go` for the full argument.

What remains refused is now **disclosed**. The refusal used to increment the skip counter
and print nothing — deliberately, on the grounds that it was "security-related", which has
it backwards: a refusal nobody can see cannot be audited and reads exactly like a clean
scan. It now appears in this report, in `total_files`, in `files_not_examined`, and under
`--fail-on-incomplete` in the exit code (3).

An `--output` path is a different question and is still refused outright with exit 1 rather
than disclosed: refusing where the tool WRITES loses no coverage, and the refusal is already
loud. Its substring test was narrowed the same way, so `--output report..final.json` works
while `--output ../escape.json` is still rejected.

### What `coverage cut short` covers inside a container

A container is partly scanned when one of its parts could not be examined, and the
container's own text was read normally. Seven cases reach this cause:

| case | what the operator sees |
|---|---|
| an embedded part over the 50 MB embedded cap | `embedded part "attachment.docx" was not examined: declares N bytes, over the 52428800-byte embedded cap` |
| an embedded part whose bytes could not be extracted | `embedded part "broken.jpg" was not examined: flate: corrupt input before offset 1` |
| an embedded container past the nesting bound (3) | `embedded item "attachment.docx" was not examined: embedded container nesting limit reached` |
| **a container already AT the nesting bound, before its parts are read** | `embedded parts of "attachment.docx" were not examined: container nesting limit (3) reached` |
| embedded parts past the 4096-part count cap | `195904 embedded part(s) beyond the 4096-part limit were not examined (container declares 200000)` |
| the 200 MB **per-container** byte budget | `embedded part "big.bin" was not examined: would exceed the 209715200-byte total embedded extraction budget for this document` |
| the 200 MB **whole-traversal** byte budget (#474) | `embedded part "big.bin" was not examined: would exceed the 209715200-byte embedded extraction budget for this file and everything nested inside it` |

The two byte budgets are worded differently on purpose. "This document holds too much" and "this
document plus everything nested inside it holds too much" send an operator to different places: the
first points at one container, the second at a fan-out or a nest. Both wrap
`embedded.ErrBudgetExhausted`, so a caller branching on the sentinel sees them alike.

Identical disclosures are **collapsed with a count** — `... (x60)` — rather than repeated. A
whole-traversal budget means many sibling containers can each refuse a part for the same reason;
before collapsing, one fan-out fixture produced a single 12,000-character warning line that was the
same 200 characters sixty times over. The count is the part an operator acts on, so it is kept rather
than truncated, and first-appearance order is preserved because this string reaches every output
format.

The count cap reports **one line for the whole overflow**, not one per part, and states the
container's true total so the number is actionable — a count without the total cannot tell you
whether to raise the cap or to distrust the document. It is deliberately a separate line from the
per-part refusals above, because "never attempted" and "failed to read" send an operator to look
in different places.

The first two used to be **silent** (#374): the part was skipped, the container reported
`No matches found` at exit 0, and `--fail-on-incomplete` also exited 0 — while the same
inner document under the cap reported its SSN at HIGH 100. All three are now `coverage cut
short` rather than `no body text`, because the container's body text *was* read: claiming
otherwise describes a failure that did not happen.

A part that reached the router and **failed to be processed** was silent for the same reason
(#404) — the success arm had no `else`, so the part fell off the loop with nothing recorded.
Measured on a real `.docx` carrying one corrupt embedded part: byte-for-byte the same report as a
document carrying *no* embedded part at all, exit 0, exit 0 again under `--fail-on-incomplete`, and
not one byte of disclosure. It is now `embedded item "attach.docx" was not examined: it could not be
processed`, which raises `--fail-on-incomplete` to 3.

That message deliberately does **not** quote the underlying error. The real text is
`all preprocessors failed for file: /var/folders/.../office_embedded_4107861223.docx` — a temp path,
which breaks the payload-free rule this document describes, and whose random suffix would put a
fresh value into stderr and every machine format on every run. The nesting-bound line above can
quote its sentinel only because that sentinel's own message is already base-named.

An embedded part of a type nothing can read stays silent on purpose. A line on stderr for
every decorative `.emf` in every slide deck trains operators to ignore the warnings that
matter.

### What `coverage cut short` covers in a PDF's document information

A PDF's Title, Author, Subject, Keywords, Creator and Producer come from the trailer's Info
dictionary and the catalog's XMP packet, read through a PDF parser. Three cases keep some of them
from being read, and each says so:

| case | what the operator sees |
|---|---|
| an encrypted file whose Info strings could not be decrypted (AES-256, a 40-bit or 64-bit RC4 key, or a file the parser does not open) | `pdf metadata may be incomplete: the file is encrypted and its document information could not be decrypted` |
| an XMP packet that exists but could not be decoded | `pdf metadata may be incomplete: the XMP metadata stream could not be decoded` |
| an XMP packet over the size or value limit | `pdf metadata may be incomplete: the XMP metadata packet is larger than the 2097152 bytes read, so only the first 2097152 were parsed` or `... holds more values than the 4096 read, so only the first 4096 were reported` |

Before #1157 the first case reported the file's ciphertext as an `AUTHOR_INFO` finding, followed by a
second finding whose text was `[Encrypted or malformed data]`, and exited 0 under
`--fail-on-incomplete`. Neither string is in the file, so neither could be located or redacted. An
encrypted file the parser does open (an empty user password with AES-128 or 128-bit RC4) is decrypted
and reported normally.

The text extractor may speak about the same file; the two statements are joined with `; ` and the
file is classified `coverage cut short` whenever either segment is not a no-text statement. The
disclosure is payload-free: it names no value from the file.

### What `coverage cut short` covers in a PDF's pictures

A picture a PDF stores as an image XObject with `/Filter /DCTDecode` and no other filter is a JPEG
file byte for byte, and it is read as an embedded part, as `word/media/image1.jpg` is in a `.docx`
(#1197). Its findings are attributed `file.pdf -> page1-Im1.jpg`: the page it is first drawn on and
the resource names that lead to it (`page3-Fm1-Im0.jpg` for a picture a form draws). The limits are
the Office reader's: 50 MB per picture, 4,096 pictures, the 200 MB budget for the file and the
200 MB budget for the file and everything nested inside it. A picture a limit keeps out is named only
when it holds an Exif, XMP or IPTC block, the blocks the image reader reports from; a picture
without one loses nothing that would have been reported, and a note on every scanned PDF that a
limit cut would be noise.

| case | what the operator sees |
|---|---|
| a picture over the 50 MB embedded cap | `pdf picture "page1-Im1.jpg" was not examined: it holds an Exif, XMP or IPTC block and is N bytes, over the 52428800-byte embedded cap` |
| a picture past either 200 MB budget | `pdf picture "page1-Im1.jpg" was not examined: it holds an Exif, XMP or IPTC block and would exceed the 209715200-byte ...` (the two wordings of the container table above) |
| pictures past the 4,096-picture limit | `N pdf picture(s) holding an Exif, XMP or IPTC block beyond the 4096-picture limit were not examined (file holds M pictures)` |
| a PDF already at the nesting bound (3) | `N pdf picture(s) holding an Exif, XMP or IPTC block were not examined: container nesting limit (3) reached` |
| a file whose image objects the parser cannot walk, holding such a block in its bytes | `pdf pictures were not examined: the file's image objects could not be read, and it holds an Exif, XMP or IPTC block` |

Not read, and not noted: a JPEG behind a second filter (`[/FlateDecode /DCTDecode]`), a JPEG 2000
stream (`/JPXDecode`), an inline image (`BI ... ID ... EI` in a content stream) and every other
raster form. Their bytes are not a picture file the image reader takes. A picture drawn only by an
annotation, a pattern or a page thumbnail is not reached by the walk, which follows each page's
resources and the forms they draw.

There is no PDF redactor, so `--enable-redaction` on a PDF writes no copy and names it under
`VALUES LEFT IN CLEARTEXT` with the cause `no redactor for this file type`, as for any PDF finding.
The count beside it includes the findings of its pictures, so a PDF whose only findings are in its
pictures is named in that section, and `--fail-on-incomplete` exits 3. A picture's finding names its
PDF by base name only, so two refused PDFs of one name in two folders each count the other's too.

### What `coverage cut short` covers in a video container

Video metadata sits in the `moov` box, which the standards permit anywhere in the file and which
ffmpeg and typical cameras write **last**. The box walk reads only headers and metadata boxes, so a
`moov` at the end of a 99 MB recording is read like one at the start. Six cases stop it early, and
each says so:

| case | what the operator sees |
|---|---|
| no `moov` box in the file | `video metadata may be incomplete: no moov box was found in the file` |
| a box declaring more bytes than the file holds | `video metadata may be incomplete: the "mdat" box at offset N declares more bytes than the file holds, so it was read only to the file's real end` |
| a box smaller than its own header, or an unfollowable structure | `video metadata may be incomplete: the box structure could not be followed past offset N (...)` |
| a `moov` past the 32 MB parse limit | `video metadata may be incomplete: the moov box is N bytes and only the first 33554432 were parsed` |
| a `moov` that could not be read or parsed in full | `video metadata may be incomplete: the moov box at offset N could not be read in full (...)` |
| more than 1,048,576 top-level boxes | `video metadata may be incomplete: the box walk stopped after 1048576 top-level boxes` |

All six were **silent** before #398, and so was the much larger case they sit alongside: the walk
used to stop once it had passed a 10 MB *file offset*, counting the media bytes it skipped without
reading. A camera-default recording over roughly 10 MB therefore reported no metadata at all, at
exit 0, with nothing under `files_not_examined` — and `--fail-on-incomplete` exited 0 too. The same
file with its `moov` moved to the front reported an SSN at HIGH 100.

These are `coverage cut short` rather than `no body text` for the same reason as the container cases
above: some of the file genuinely was read. An over-declared `moov` is clamped to the file's real end
and still yields whatever values are present, so a disclosure here does not mean nothing was found.

A well-formed video never produces any of these lines.

### What `coverage cut short` covers in a HEIC, HEIF or AVIF image

A HEIF file keeps its Exif block and its XMP packet as *items*: the `meta` box lists them in `iinf`,
and `iloc` says where their bytes are. The reader follows that table and nothing else, because the image
data is compressed HEVC or AV1 and a byte scan over it finds noise. Whatever the table does not let it
read, it says. The wording carries offsets and counts and never a value from the file.

| case | what the operator sees |
|---|---|
| a `meta` box declaring more bytes than the file holds | `image metadata may be incomplete: the meta box at offset N declares more bytes than the file holds` |
| a `meta` box over the 4 MiB parse limit | `image metadata may be incomplete: the meta box is N bytes and only the first 4194304 were parsed` |
| no `meta` box reachable (a box over the file, a box smaller than its header, more than 256 top-level boxes) | `image metadata may be incomplete: the box at offset N declares more bytes than the file holds, and no meta box precedes it` |
| an item table that declares more items than it holds, holds more than 4,096, or uses an `iloc` or `infe` version or field width this reader does not implement | `image metadata may be incomplete: the iinf box declares N items but holds M` |
| an Exif or XMP item with no extents, length zero, an extent past the end of the file, more than 64 extents, stored outside the file or by construction method 2 | `image metadata may be incomplete: the Exif item lies past the end of the file` |
| an Exif item over 1 MiB, a TIFF header offset outside the item, an IFD structure that loops, runs past the item or declares more values than it holds, or a TIFF block the decoder refuses | `image metadata may be incomplete: the Exif item's TIFF header offset lies outside the item` |
| more than one Exif item, or more than eight XMP items | `image metadata may be incomplete: the file holds N Exif items and only the first was read` |
| an XMP item over 2 MiB, or one with more than 4,096 values | `image metadata may be incomplete: the XMP item is N bytes and only the first 2097152 were parsed` |

Only the first reason is reported. They are `coverage cut short`: the file was opened and whatever the
table could still reach was read, so a note here does not mean nothing was found.

A HEIF file with no Exif item and no XMP item is **fully examined**: it is processed, reports nothing and
carries no note. A `.heic` whose bytes are not a HEIF container and not any other image signature is handled
as a `.jpg` with the same bytes is: it fails as an image with no metadata.

No redactor is registered for these types, so `--enable-redaction` on a HEIC writes **no copy** and names the
file under `VALUES LEFT IN CLEARTEXT` with the cause `no redactor for this file type`; `--fail-on-incomplete`
then exits 3. (The generated `docs/redaction-support.md` lists the types the redactor registry declares
unimplemented; it does not list these three, which the registry does not name.)

## Per-format details

### gitlab-sast — `scan.messages[]`

A first-class schema field, not an extension. Level is `warn`, whose schema
description is this case exactly: *"a potentially recoverable problem, or a partial
error"*.

```json
"scan": {
  "status": "success",
  "messages": [
    { "level": "warn", "value": "NOT FULLY EXAMINED: 2 file(s) — findings may be missing" },
    { "level": "warn", "value": "NOT EXAMINED (cannot read): /scan/noperm.txt — permission denied" }
  ]
}
```

`status` stays `success`: the scan *succeeded*, its coverage was partial. The enum is
only `success|failure`, so `failure` would claim the analyzer broke. Unexamined files
are never injected into `vulnerabilities[]` — that would put fabricated findings on a
security dashboard.

### sarif — `invocations[].toolExecutionNotifications[]`

The spec's description of this array *is* the semantics: "runtime conditions detected
by the tool during the analysis". Level is `warning` (SARIF's enum is
`none/note/warning/error`).

```json
"invocations": [{
  "executionSuccessful": true,
  "toolExecutionNotifications": [
    { "descriptor": { "id": "ferret-scan/not-examined" },
      "level": "warning",
      "message": { "text": "NOT EXAMINED (cannot read): /scan/noperm.txt — permission denied" } }
  ]
}]
```

> **Note the enums differ.** GitLab uses `warn`; SARIF uses `warning`. Each is invalid
> in the other's schema, and an invalid report is rejected in full — losing every
> finding. They are not interchangeable.

`executionSuccessful` is always `true` for the same reason GitLab's status is
`success`.

**Known limitation:** GitHub's code-scanning UI does not display
`toolExecutionNotifications`, so this disclosure is machine-readable only. The
alternative — emitting unexamined files as `results` — would create dismissable
"alerts" for files that were never read, i.e. fabricated findings. A quiet valid
statement was preferred over a visible false one.

### junit — a separate `not-examined` suite

```xml
<testsuite name="not-examined" tests="2" failures="0" errors="0">
  <testcase name="noperm.txt" classname="not-examined">
    <skipped message="NOT EXAMINED (cannot read): /scan/noperm.txt — permission denied">...</skipped>
  </testcase>
  <system-out>NOT FULLY EXAMINED: 2 file(s) — findings may be missing</system-out>
</testsuite>
```

A separate suite, so the `security-scan` suite's `tests=` attribute keeps meaning
"files examined".

**Valence follows `--fail-on-incomplete`:**

| | element | build verdict |
|---|---|---|
| default | `<skipped>` | unchanged — a disclosure alone never turns a green build red |
| `--fail-on-incomplete` | `<error>` | fails, agreeing with exit code 3 |

Unexamined files are never `<failure>`: a failure means something was found wrong *in*
the file, and reporting "cannot read" that way fabricates a finding.

### csv — stderr only, by design

`csv` keeps this disclosure **out of band**, on stderr, for the same reason the
`--limit` note does: the format is a fixed row grammar with no metadata channel.
Every in-band option corrupts something.

- A leading `# NOT EXAMINED` comment makes Go's `encoding/csv` reject the document on
  field count, and Python's `DictReader` adopt the comment as the only fieldname — so
  every real row parses as garbage.
- A synthetic row with `Type=NOT_EXAMINED` is indistinguishable from a finding to
  every consumer.

**Residual gap, stated plainly:** a `--output report.csv` artifact read away from the
terminal *cannot* tell you coverage was incomplete. If you need machine-readable
coverage data, use `json`, `yaml`, `sarif` or `gitlab-sast`.

## A different kind of gap: detection narrowed by config

Everything above is about **files**. There is one coverage fact that is not per-file at all:
configuration can switch specific detection sub-types off, so a whole class of finding cannot be
produced for **any** file. Today that is `validators.intellectual_property.disabled_types` and the
`--disable-ip-types` flag.

It is disclosed separately from the not-examined channel, and deliberately so: the not-examined
causes each name a path, and this one has no path to name. Reporting it as a `NotExaminedFile` would
have needed a fabricated path, and a true disclosure under a false heading is only half a fix.

| where | what |
|---|---|
| stderr | `Note: config disabled N <CHECK> detection sub-type(s) for this scan: ...` |
| `json`, `yaml` | `stats.disabled_detection_types`, keyed by check name, values sorted |
| `sarif` | `invocations[].toolExecutionNotifications[]`, descriptor `ferret-scan/detection-disabled-by-config`, level `warning` |
| `junit` | `<property name="ferret-scan.disabled_detection_types" value="CHECK:sub-type,...">` in the `security-scan` suite's `<properties>` |
| `gitlab-sast` | a `scan.messages[]` entry at level `warn`: `ferret-scan: config disabled N <CHECK> detection sub-type(s) ...` |
| `text` | the `Scope:` line at the end of the report: `...; disabled sub-types: CHECK:sub-type` |
| `csv` | nothing in band: stderr only |

A disabled sub-type makes the run **narrowed**, so every format but csv also carries the run's
scope, described in the next section.

Three properties worth knowing:

- **Ungated.** Not silenced by `--quiet`, by non-interactive output or by pre-commit mode, for the
  reason the config-provenance note is not: `IsPrecommitEnvironment()` is true from environment
  variables alone, so a gated disclosure takes no flag to suppress. See TM-13.
- **Sourced from the validator, not from config.** Only the intellectual-property validator honours
  `disabled_types`; the key is inert elsewhere. A config-derived disclosure would announce reduced
  coverage that did not happen.
- **An unrecognised sub-type is a separate warning**, because it is the opposite failure: the
  operator asked for detection to stop and it did not.

`--stdin` carries the same disclosure ([#904](https://github.com/awslabs/ferret-scan/issues/904)):
its json and yaml reports have the `stats` block, `stats.disabled_detection_types` included, and
junit, sarif, gitlab-sast and text carry it as they do for `--file`. The stderr line is withheld when
`--enable-redaction` is set with no `--output`, because stderr then carries the findings document;
that document's `stats.disabled_detection_types` is the disclosure, and `--output <file>` puts the
line back on stderr.

## A narrowed run says what it ran

A run is **narrowed** when a check did not run (`--checks`, `defaults.checks`, a profile, the
pre-commit profile), a confidence band is hidden (`--confidence`), or a detection sub-type was
disabled. A narrowed report with no findings is not a clean full scan, so each format names the
run's scope ([#904](https://github.com/awslabs/ferret-scan/issues/904)):

| format | where |
|---|---|
| `json`, `yaml` | a `scan` object beside `stats`: `checks_run`, `checks_not_run`, `checks_not_applicable` (`METADATA` on `--stdin`), `confidence_levels`, `profile` when one is active, `config.source`, `suppressions.rules_enabled` and `tool` |
| `junit` | `<properties>` first in the `security-scan` suite (`ferret-scan.checks_run`, `ferret-scan.checks_not_run`, ...) |
| `sarif` | `ferretScan*` keys in `run.properties`, and, when checks did not run, one `warning` notification on the `ferret-scan/detection-disabled-by-config` descriptor naming them |
| `gitlab-sast` | `scan.messages[]`: `warn` for checks that did not run and for disabled sub-types, `info` for a hidden confidence band and for the config (below) |
| `text` | one `Scope:` line at the end of the report, for example `Scope: ran 1 of 19 checks (SSN)`, then the `Config:` line (below) |
| `csv` | nothing: a csv report of a narrowed run reads like one of a full run |

A run that ran in full, with no config discovered in the working directory, writes none of this, so
its output is unchanged in every format. The csv
residual is pinned by `TestEveryFormatButCSVRendersANarrowedScope`
(`internal/formatters/scope_formats_test.go`): a csv that starts rendering the scope fails it until
this page says so.

### Which config governed the run (config provenance)

A config committed in the scanned tree governs the scan that reviews it (TM-13), so the report names
it. This is a fourth disclosure facet beside not-examined files, unredacted values and narrowing
([#1007](https://github.com/awslabs/ferret-scan/issues/1007)). It is **decoupled from narrowing**: a
config found in the working directory is named even when it narrowed nothing, and that run then gets
the `scan` block above although nothing in it is narrowed. "Discovered" means exactly what the stderr
note `using project config ... found in the working directory` means, the `working-directory` source.
The built-in configuration, an explicit `--config` and the user config directory are the operator's
own, so on a run that narrowed nothing they add nothing. On a narrowed run the source is named
whatever it is, except `built-in`. The file's base name only, and only when it is one of the names
discovery looks for; a path would leak the checkout layout ([#715](https://github.com/awslabs/ferret-scan/issues/715)).

| format | where |
|---|---|
| `json`, `yaml` | `scan.config.source` and `scan.config.name` |
| `junit` | `ferret-scan.config_source`, `ferret-scan.config_name` in the `security-scan` suite's `<properties>` |
| `sarif` | `run.properties.ferretScanConfigSource`, `ferretScanConfigName` |
| `gitlab-sast` | a `scan.messages[]` entry at level `info`: `ferret-scan: .ferret-scan.yaml (found in the working directory) governed this scan.` |
| `text` | a `Config:` line at the end of the report, after any `Scope:` line: `Config: .ferret-scan.yaml (found in the working directory)` |
| `csv` | nothing in band: stderr only, as for the other facets |

Pinned by `TestEveryFormatButCSVNamesADiscoveredConfigOnANonNarrowedRun` and
`TestProvenanceTextAndGitLabWording` (`internal/formatters/scope_formats_test.go`).

## Caps

Machine formats enumerate at most **50** entries and then state the total, so
truncation is never silent:

```
NOT FULLY EXAMINED: 312 file(s) — findings may be missing; 50 listed here, 262 omitted
```

The cap exists because an unbounded list is a denial of service against the consumer
— a tree with thousands of unreadable files would push a SARIF upload toward GitHub's
size-rejection limit, losing the whole report and defeating the point.

## Exit codes

The disclosure is independent of the exit code. Coverage gaps exit `0` by default; add
`--fail-on-incomplete` to exit `3`. That flag is also what switches the JUnit valence,
so one decision governs every channel.

## Testing

`internal/formatters/notexamined_disclosure_test.go` covers all four formats in one
file, because the property is cross-cutting: the regression to catch is *adding a
format without the disclosure*.

**The golden corpus cannot gate this.** Its harness builds `FormatterOptions` without
`Stats` or `NotExamined`, so every golden passes whether the feature works or not. A
green golden run is not evidence here.

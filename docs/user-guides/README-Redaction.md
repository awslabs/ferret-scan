# Redaction Guide

[← Back to Documentation Index](../README.md)

Ferret-scan can redact sensitive data in two modes:

- **File mode**: writes clean copies of files to an output directory while leaving originals untouched.
- **Streaming mode** (`--stdin --enable-redaction`): pipes redacted content through stdout in real time. See the [Stdin Guide](README-Stdin.md) for the streaming gateway pattern (lambda, CI, shell pipelines).

## Quick Start

```bash
# Redact with default strategy (format_preserving)
ferret-scan --enable-redaction --recursive /path/to/scan

# Choose a strategy
ferret-scan --enable-redaction --redaction-strategy synthetic /path/to/scan

# Save redacted files to a specific directory
ferret-scan --enable-redaction --redaction-output-dir ./clean-copy /path/to/scan

# Save a compliance audit log
ferret-scan --enable-redaction --redaction-audit-log ./audit.json /path/to/scan

# Streaming redaction via stdin (no temp file needed)
cat sensitive.log | ferret-scan --stdin --enable-redaction > clean.log
```

## Strategies

Three strategies are available via `--redaction-strategy`, spelled exactly `simple`,
`format_preserving` or `synthetic`. Any other value -- a different case (`SIMPLE`), a
typo (`simpel`), surrounding spaces, a hyphen for the underscore, or a list -- exits 1
before anything is scanned or written, with a message naming the value, the three names
and where the value came from (the flag, a profile, or a config file, marked
"auto-discovered" when no `--config` was given). The same rule applies to
`redaction.strategy` in a config file and to a profile's `redaction.strategy`. Nothing is
folded to a valid name: before v2.5.5 every unrecognised spelling silently became
`format_preserving` at exit 0, so a run that asked for `SIMPLE` wrote masked values
(`***-**-8901`) where `simple` writes placeholders (`[SSN-REDACTED]`), and folding now
would change what such a run writes without a word.

### `simple` (highest security)

Replaces sensitive data with a bracketed placeholder. Nothing from the original value is preserved.

```
4916338506082832  →  [CREDIT-CARD-REDACTED]
372-84-1951       →  [SSN-REDACTED]
john@acme.com     →  [EMAIL-REDACTED]
AKIAIOSFODNN7...  →  [AWS_ACCESS_KEY-REDACTED]
```

Use this when the document will be shared externally or when downstream systems don't need to parse the field.

Audio, video and legacy Office files are rewritten in place at the same byte length (see the notes
under [Document Type Support](#document-type-support)), so a placeholder does not fit there:
`simple` writes a same-length `*` mask of the value instead, and keeps nothing of it
(`4916338506082832 → ****************`). Up to v2.5.5 those formats wrote the
`format_preserving` rendering under `simple`, last four digits and email domain included.

### `format_preserving` (default)

Masks the sensitive portion while keeping separators, length, and structure intact. Useful when downstream systems validate format.

```
4916338506082832  →  ************2832   (last 4 visible; BIN masked)
372-84-1951       →  ***-**-1951        (last 4 digits visible)
john@acme.com     →  j***@acme.com      (first char + domain visible)
312-867-4201      →  ***-***-4201       (last 4 visible)
192.168.14.52     →  192.168.*.*        (first two octets visible)
```

### `synthetic`

Replaces sensitive data with realistic-looking but entirely fake values of the same type. Useful for test data generation or when documents need to remain parseable.

```
4916338506082832  →  4916207338150467   (issuer prefix kept, Luhn check deliberately wrong)
372-84-1951       →  000-61-4899        (invalid area code, same format)
john@acme.com     →  lgde@example.com
Michael Torres    →  Regan Dubois       (from the name database)
Torres, Michael   →  Dubois, Regan      (the same person, written the same way)
AKIAIOSFODNN7...  →  AKIAHXC4HGD897XZ  (same AKIA prefix)
ghp_16C7e42F...   →  ghp_ab3pMN5XQuRE  (same ghp_ prefix)
```

**One value, one fake, for the whole run.** Every occurrence of a value gets the same replacement, in
every file and every format of one run: an SSN written four times in a `.txt`, again in a `.csv` and in
a `.docx` header is one fake SSN everywhere, so a join on the redacted data finds the rows it found on
the original. Two different values never share a fake. Spellings the format treats as the same value
share one, each written in its own shape: `234-56-0001`, `234 56 0001` and `234560001` keep their
separators; `(312) 555-0142`, `312.555.0142` and `+1 312 555 0142` are one line; an email address is
one address in any letter case; `Michael Torres`, `MICHAEL TORRES` and `Torres, Michael` are one person
(a title such as `Dr.` is kept and is not part of the name). A second run draws new fakes. `--stdin`, a
`pkg/scan` call and each `pkg/redact` request are a run of their own: a library caller never shares
fakes with another caller. A run that would need more distinct fakes of one type than the generator
can produce (single-word names have 5,301; a value of one or two characters with no generator of its
own, 62 or 3,844) refuses the file that needs the next one, rather than reuse a fake or write a
placeholder: the refusal is reported like any other (`files_not_redacted`, exit 3 with
`--fail-on-incomplete`). The generic `INTELLECTUAL_PROPERTY` notices described below are the one
replacement two values may share. Up to v2.5.5 every occurrence was drawn independently, so one SSN
became four different SSNs; and an email address with a local part shorter than four characters now
gets a four-character one.

## Validator × Strategy Support

| Validator | `simple` | `format_preserving` | `synthetic` |
|-----------|:--------:|:-------------------:|:-----------:|
| CREDIT_CARD | ✅ | ✅ Last 4 visible | ✅ Issuer prefix kept, Luhn-invalid |
| SSN | ✅ | ✅ Last 4 visible | ✅ Invalid area code |
| EMAIL | ✅ | ✅ First char + domain | ✅ Random user@example.com |
| PHONE | ✅ | ✅ Last 4 visible | ✅ Same format, 555 exchange |
| PERSON_NAME | ✅ | ✅ Asterisk mask | ✅ Real name from database |
| IP_ADDRESS | ✅ | ✅ First two octets | ✅ Private range (RFC 1918) |
| SECRETS | ✅ | ✅ Asterisk mask | ✅ Format-matching fake token |
| PASSPORT | ✅ | ✅ Asterisk mask | ✅ Same country format |
| SOCIAL_MEDIA | ✅ | ✅ Asterisk mask | ✅ Fake profile URL |
| INTELLECTUAL_PROPERTY | ✅ | ✅ Asterisk mask | ✅ Fake copyright/patent/trademark |
| CLOUD_RESOURCES | ✅ | ✅ Generic mask | ✅ Length-matched random token (no provider-specific format) |

A row covers every type its validator reports. EMAIL is 24 types (`EMAIL`, a provider type such
as `GMAIL` or `OUTLOOK`, or a sector type such as `GOVERNMENT`), and every one of them is redacted
as an email: `simple` writes `[EMAIL-REDACTED]`, never the provider or sector. SOCIAL_MEDIA is one
type per platform (`LINKEDIN`, `GITHUB`, …): `simple` writes `[SOCIAL-MEDIA-REDACTED]`, and
`synthetic` a fake profile URL on the same host (LinkedIn, X/Twitter, GitHub, Facebook, Instagram,
YouTube, TikTok, Reddit) or a fake `@handle`. An address at `github.com` is an email and a GitHub
profile is a profile, although both are reported as `GITHUB`. A platform added in your own config
reports its own name as the type and is not covered by this row. SECRETS keeps the credential kind in
its `simple` marker (`[GITHUB_TOKEN-REDACTED]`). Up to v2.5.5 only `EMAIL`, `GMAIL` and `BUSINESS`
took the email row: the other 21 email types wrote a provider-named placeholder, an all-`*` mask
with no domain, or a random string with no `@`.

CREDIT_CARD's row is for a card number. Its two other types are redacted whole: a card track
(`CARD_TRACK_DATA`) becomes `[CARD_TRACK_DATA-REDACTED]` under `simple`, all `*` under
`format_preserving` (the cardholder name included), and a fake track of the same shape whose PAN fails
the Luhn check under `synthetic`; a labelled security code (`CARD_SECURITY_CODE`) becomes
`[CARD_SECURITY_CODE-REDACTED]`, all `*` with its label, or a random string.

The table is per validator. Per format, audio, video and legacy Office (`.doc` `.xls` `.ppt`) take
`simple` as a same-length `*` mask and refuse `synthetic` (no output, `files_not_redacted`, exit 3
with `--fail-on-incomplete`); see the notes under [Document Type Support](#document-type-support).

## Document Type Support

| File Type | Extensions | Redaction Method |
|-----------|-----------|-----------------|
| Plain text | **any file whose bytes are text** — `.txt` `.log` `.csv` `.json` `.yaml` `.md` `.xml` `.sql` `.html` `.tsv` `.env` `.tfvars` `.properties`, `Dockerfile`, `Makefile`, … | Direct string replacement |
| Word | `.docx` | XML element replacement inside ZIP |
| Excel | `.xlsx` | Shared strings + cell values inside ZIP |
| PowerPoint | `.pptx` | Text elements inside ZIP |
| Legacy Office | `.doc` `.xls` `.ppt` | Same-length in-place overwrite of stream bytes |
| OpenDocument | `.odt` `.ods` `.odp` and the `.ott` `.ots` `.otp` templates | `content.xml` / `meta.xml` / `styles.xml` element replacement inside ZIP; `mimetype` is rewritten first and uncompressed (ODF 1.2 §3.3) |
| Images | `.jpg` `.jpeg` `.png` | EXIF metadata removal only, by decode + re-encode; images over 64M pixels are refused |
| Other images | `.tiff` `.gif` `.bmp` `.webp` | ⚠️ Not redactable — **no output file is written** and the run says so |
| Audio | `.mp3` `.wav` `.m4a` `.flac` | Same-length in-place overwrite of tag metadata |
| Video | `.mp4` `.m4v` `.mov` `.3gp` `.3g2` | Same-length in-place overwrite of tag metadata; GPS payload zeroed |
| PDF | `.pdf` | ⚠️ Not redactable — **no output file is written** and the run says so |

> **Note on embedded parts**: an OOXML container may carry other documents, images, audio or
> legacy Office files under `word/media/` or `word/embeddings/`. Each is dispatched to the
> redactor for its own type and written back at the same entry name, and the container is
> **refused** — no output file — if any part that could hold a reported value cannot be shown
> free of it. Two shapes reach that refusal, and they are different:
>
> - the part **still contains** a reported value after its redactor ran, or no redactor claims
>   its type (an embedded `.pdf`, which is never redactable);
> - the part **could not be inspected at all**. A part named `.docx`/`.xlsx`/`.pptx` stores its
>   text compressed, so establishing that a value is absent requires opening the archive. When
>   the bytes are not a readable archive — a truncated or corrupt attachment — that cannot be
>   done, and "nothing found" would mean only "we could not look"
>   ([#517](https://github.com/awslabs/ferret-scan/issues/517)). Such a part is handed to a
>   redactor anyway rather than skipped, exactly as an embedded PDF is, and the container is
>   refused if the redactor cannot rewrite it.
>
> A part that IS readable and holds none of the reported values is deliberately left untouched
> and does not block the container: every redactor here is lossy — the image redactor decodes
> and re-encodes, dropping metadata — so running one over a part that was never implicated
> would degrade content for no reason.
>
> **Note on plain text**: selection follows the same content sniff the scanner uses, so
> whatever ferret-scan is willing to read as text it is willing to write back as text —
> extension or no extension. A `.env` holding a live credential is redacted exactly like
> a `.txt`.
>
> **Note on images**: Only EXIF metadata (GPS, camera info, timestamps) is removed. Text embedded
> in image pixels is not redacted. Only **JPEG and PNG** have an implementation: a `.tiff` `.gif`
> `.bmp` or `.webp` file with findings produces **no redacted copy**, and the run reports
> `redaction incomplete … the original values remain in cleartext`, naming the file. An earlier
> version of this table listed all six extensions as redacted, which was wrong in the dangerous
> direction — it implied a stripped copy where none is written.
>
> Stripping EXIF from a JPEG or PNG works by decoding the pixels and re-encoding them, so peak
> memory follows the image's **declared** width × height rather than its size on disk. Images over
> **64M pixels** (2^26 — above every camera sold, including a 61MP full-frame sensor) are therefore
> refused with the same disclosed warning, because a 4MB file can declare 400M pixels and a large
> enough declaration would otherwise exhaust memory. One consequence worth knowing: because the
> pixels are re-encoded, a redacted JPEG is **not** byte-identical to the original outside its
> metadata.
>
> **Note on PDFs**: PDF redaction is on the roadmap. Until then a PDF with findings
> produces **no redacted copy at all** — not an unchanged copy — and the run reports
> `redaction incomplete … the original values remain in cleartext`, naming the file. An
> earlier version of this table said the file was "copied unchanged", which was worse than
> wrong: it implied an output file exists at the sanitized path.
>
> A finding in a picture the PDF stores (attributed `file.pdf -> page1-Im1.jpg`,
> [#1197](https://github.com/awslabs/ferret-scan/issues/1197)) is left in cleartext the same way,
> but it is not counted under `VALUES LEFT IN CLEARTEXT`, which counts the findings attributed to
> the file itself. A PDF whose only findings are in its pictures is therefore named on stderr and
> not in that section, and `--fail-on-incomplete` does not raise its exit code to `3`.
>
> **Note on the exit code for a refusal**: by default a run that leaves values in cleartext
> still exits `0`, with the refusal disclosed on the console and in the structured output.
> **`--fail-on-incomplete` turns it into exit `3`.** Measured on a PDF with one finding:
>
> | run | exit |
> |---|---|
> | `--enable-redaction` | `0` |
> | `--enable-redaction --fail-on-incomplete` | **`3`** |
> | `--fail-on-incomplete` with no redaction (same PDF) | `0` |
> | `--enable-redaction --fail-on-incomplete` on a `.txt` that redacts fine | `0` |
>
> The third row is the one that shows where the `3` comes from: it is the **refusal**, not
> scan coverage. So gate CI on `--fail-on-incomplete` rather than on grepping stderr.
> `cmd/unredacted_exit_code_test.go` (`TestUnredactedFileEscalatesOnlyWithTheFlag`) pins this.
>
> An earlier version of this note said the flag did **not** cover a redaction refusal, and
> claimed that had been measured. It is wrong, and it was the more damaging direction to be
> wrong in: it sent an operator to grep a log line instead of using the exit code that
> already works.
>
> **Note on audio and video**: only the tag metadata is redacted — a comment, artist,
> title, copyright, camera make and model, software, or GPS position. The audio or video
> stream itself is never read or modified, so nothing in the recording's *content* is
> redacted. Replacements are exactly as long as the value they replace, so no chunk,
> frame, atom size or sample offset has to be recomputed and the file stays playable.
> Two consequences follow. `synthetic` is **refused** for these formats, because a
> generated value's length is unrelated to the original: a file with findings gets **no
> output**, the run names it under `redaction incomplete` with the strategies it does
> take, and `--fail-on-incomplete` makes that exit `3`. A file with nothing to redact is
> not refused. `format_preserving` writes the same rendering as a `.docx`, and `simple` a
> same-length `*` mask, because its placeholder does not fit. (Up to v2.5.5 `synthetic`
> was accepted and written as a mask, and `simple` as `format_preserving`, at exit 0.)
> And the redactor **refuses** rather than writing a partly handled file: if a reported
> value cannot be located in the tag bytes, no output is written and the run discloses it.
>
> **Note on XMP in MP4/M4A/MOV**: a metadata editor typically writes the same tag into **two**
> homes — the QuickTime/iTunes atoms under `moov/udta`, and an XMP packet. Both are redacted.
> Measured on a real `.m4a` stripped and then given a single tag: `Artist`, `Title` and `Author`
> each land in both homes, while `Comment` lands only in `udta`. Because the redactor refuses when
> any reported value remains, a file carrying one of the first three used to be refused outright
> ([#452](https://github.com/awslabs/ferret-scan/issues/452)) — the `udta` copy was overwritten and
> the XMP copy was not.
>
> The XMP packet is matched on the Adobe **user type** of its `uuid` box, not on the box type: `uuid`
> is the container format's extension point and also carries vendor and protection payloads, which a
> redactor must not rewrite. Across 800 real ISO-BMFF files, 24 carried a top-level XMP `uuid` box
> and 14 carried an `XMP_` atom under `moov/udta` instead; the latter is covered already, because
> `udta` is treated as one region.
>
> **Note on GPS in video**: a position is stored as binary fixed-point or as an ISO 6709
> string (`+36.3506-082.6985+447.403/`), and reports render it as decimal degrees — so the
> value never appears in the file as the text that was reported. Those payloads are
> therefore zeroed structurally rather than string-matched, which is also why a redacted
> clip reads as having no location rather than as having a masked one.
>
> **Note on legacy Office (`.doc` `.xls` `.ppt`)**: these are OLE compound files, not
> ZIPs. Redaction overwrites the matched bytes with a replacement of exactly the same
> byte length, so no stream changes size and every sector offset, chain and length
> prefix in the container stays valid — nothing has to be recomputed because nothing
> moves. Two consequences follow. `synthetic` is **refused** for these formats, as for
> audio and video, because a generated value's length is unrelated to the original: a
> `.doc`/`.xls`/`.ppt` with findings gets **no output**, the run names it under
> `redaction incomplete` with the strategies it does take, and `--fail-on-incomplete`
> makes that exit `3`; one embedded in a `.docx`/`.xlsx`/`.pptx` is refused with its
> container. A file with nothing to redact is not refused. (Up to v2.5.5 a top-level file
> was written under `synthetic` with a same-length `*` mask at exit 0.) `format_preserving`
> writes the same rendering as a `.docx`, and `simple` a same-length `*` mask, because
> its placeholder does not fit. And detection of body text is approximate
> (see the Office metadata preprocessor README), so redaction of `.doc` body text is
> only as complete as detection was — document **properties** are exact.
>
> That includes **multi-valued** properties. A workbook keeps its sheet-name list, and a
> deck its slide titles, in a vector-valued property, and those were reported by nothing
> at all until #267: the property-set reader mis-reads a vector's type word, so the value
> arrived as the literal `0`. Measured on 19 real `.doc`/`.xls`/`.ppt` files, 14 of them
> carry such a property and 40 elements now decode — sheet names, slide titles, theme and
> font names. A value inside one is redactable like any other, because an element is stored
> behind its own length prefix and a same-length overwrite never touches it.

## What "redacted" guarantees

**Every standalone occurrence of a reported value is removed, and so is every occurrence of a value of 8 or more bytes that starts or ends a longer token — not just the one the finding points at.**

That distinction is not academic. Redaction locates a match at its reported POSITION, and the detector
deduplicates occurrences, so a value present many times may be reported far fewer times. Measured on 480
real files before this guarantee existed: **143 reported values survived inside 29 files the tool reported
as successfully redacted**, among them 44 recovery codes and 5 OTP secrets. One name occurred 137 times
and 4 copies remained.

Three rules bound it:

- **A value of 8 or more bytes is also removed where it starts or ends a longer token.** If a name is
  reported and the file also holds that name followed by more letters, or a member ID followed by `_`
  and a suffix, those copies are masked too: a long value at the edge of a token is still that value.
  Measured on two public corpus files before this rule, every value left in the copy was of that kind
  (33 values, 174 occurrences, none standalone).
- **A value inside a longer token is left alone.** If `BEEF1234567` is reported as a member ID and the
  document also contains `0xDEADBEEF12345678`, the hex constant is *not* rewritten — letters or digits
  abut the value on both sides, so those bytes are part of a different token, and editing them would
  corrupt a document the tool was asked to redact rather than to edit. A value of 4 to 7 bytes is
  removed only where no letter, digit or `_` abuts it at all, because a short string at the edge of an
  unrelated token is the common case.
- **Values shorter than 4 bytes are removed only at their reported position.** A two- or three-character
  string occurs incidentally throughout ordinary prose, so removing it everywhere does more harm than the
  leak it closes.

Narrow text, UTF-16LE, UTF-16BE and XML *named* entity spellings (`O&apos;Connor`) all count as the same
value. Numeric character references (`&#56;`) are not yet recognised.

**Findings that share bytes are written once, over all of them.** Two findings on one line whose spans
overlap form a group, and the group is replaced in a single write covering the union of their bytes — in
`.txt`/`--stdin`/`pkg/scan`/`pkg/redact`, Office and legacy `.doc`/`.xls`/`.ppt` alike. Before this, the
first write destroyed the text the second needed, so the second was skipped and part of it stayed in
cleartext (`Residence: 77 August [PERSON-NAME-REDACTED] ID 83702`, exit 0). The rendering of a group:

| Group | Written as |
|---|---|
| One finding contains the others (a name inside a street address) | the widest finding's replacement, unchanged — except that no original letter or digit inside a contained SECRETS finding is kept |
| The same bytes reported twice (`PASSPORT` and `SSN` on one 9-digit number) | the label of the highest-confidence finding, keeping a character `format_preserving` would copy (the last four digits, an email's first character) only if *every* finding on those bytes would keep it: `*********`, never `*****0001` |
| Findings that cross (`77 August Lane` and `Lane, Boise`) | the union in one write: a full `*` mask under `format_preserving` (or that type's rendering, if every finding has one type), the highest-confidence finding's placeholder under `simple`: `Residence: [US_STREET_ADDRESS-REDACTED] ID 83702` |

`synthetic` uses the representative's generator, and falls back to its `simple` placeholder when the
generated value would carry a byte another finding hides. Which label is shown is the highest-confidence
finding's, then the type name's alphabetical order: a property of the group, never of input order or of
how many other findings the file holds. Legacy Office keeps its same-length rule: crossing findings of
different types are masked whole. Findings that only *touch* (`4532-0151-1283-0366212-555-0142`) are not a
group, and each keeps its own replacement. A group that cannot be located refuses the file rather than
writing part of it, and the audit log records one entry per group with every member's type in
`member_types`.

The rule decides how redaction RENDERS overlapping findings. Which of two findings on the same bytes is
reported, and at what confidence, is unchanged and still open (see THREAT_MODEL.md, cross-validator
vetoes).

**The output is verified before it is written.** Both dispatch points — whole files, and embedded parts
inside a container — read back what the redactor actually wrote and refuse it if a reported value is still
there, rather than trusting the redactor's own success flag. The `--stdin` streaming gateway does the same
before anything reaches stdout, because there is no file left on disk to inspect afterwards. The check
compares WHOLE values: a value that was partly rewritten — the remains of an overlapping finding, before
the group rule above — no longer matches, so this check cannot see it. That is why overlapping findings are
written as one group instead of being left to it.

A refusal is disclosed on the console and the output is removed, so a file that looks redacted and is not
cannot be picked up by something downstream. See the note above on exit codes: a refusal does **not**
change the exit code today.

### A value split across formatting runs is refused, not silently written

Word, Excel and LibreOffice split a paragraph into **runs** whenever formatting, spell-check state or a
revision id changes, and the split can fall in the middle of a value:

```xml
<w:r><w:t xml:space="preserve">Employee SSN: 449-87-</w:t></w:r>
<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">4100</w:t></w:r>
```

The scanner reads the runs as one string and reports the SSN, but the rewrite works within a single XML
text node, so it cannot remove a value that spans two. **That value is not redacted.** What the tool
does about it is refuse to write the file and say so:

```console
$ ferret-scan --file split.docx --enable-redaction --redaction-output-dir out
WARNING: redaction incomplete — 1 of 1 file(s) have findings but no redacted copy was written;
the original values remain in cleartext:
  split.docx: refusing to write split.docx: 1 reported value(s) still present in the document's
  own parts (types: SSN)
```

The message names the **type**, never the value: it reaches stderr and every machine format without
`--show-match`, so listing the residue would publish the data the refusal exists to protect.

Before this, the same document produced a written "redacted" copy with the SSN still in it, at exit 0
with an empty stderr — the value was reported at confidence 100 and shipped in cleartext. Exit codes
follow the same rule as any other refusal: **0 by default, 3 with `--fail-on-incomplete`**.

The remedy for now is to remove the run split (retype the value so it carries one format) or to handle
the document outside the tool. Redacting across a run boundary needs a source span map, as the RTF
redactor already has; that work is tracked in
[#627](https://github.com/awslabs/ferret-scan/issues/627).

## Synthetic Strategy — Token Details

The `synthetic` strategy is type-aware for secrets:

| Secret Type | Synthetic Output |
|-------------|-----------------|
| AWS Access Key | `AKIA` + 16 random uppercase chars |
| GitHub Token | Preserves prefix (`ghp_`, `ghs_`, etc.) + 36 random chars |
| Google Cloud API Key | `AIza` + 35 random chars |
| Stripe Key | Preserves `sk_test_`/`pk_test_` prefix |
| GitLab Token | `glpat-` + 20 random chars |
| Slack Token | Preserves `xoxb-`/`xoxp-` prefix |
| JWT | Structurally valid fake (real header/payload, random signature) |
| Generic secret | Same-length random hex or alphanumeric |

Person names are drawn from the same database used for detection (5,301 first names, 2,333 last names), so synthetic names look realistic.

A synthetic IP address is a private (RFC 1918) address. The first one drawn for a value is in
`192.168.0.0/16`, as before; when that address is already another value's, the next draw is from all
17,891,328 addresses of `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`, so a log with more than
65,536 addresses is not refused. A replacement for an `INTELLECTUAL_PROPERTY` copyright line,
trademark or confidentiality label is a generic notice (`© 2013 Redacted Corporation. All rights
reserved.`, `CONFIDENTIAL`) and two of them may share one; a patent number gets a number of its own.

## Configuration File

Redaction can be configured in your `ferret.yaml`:

```yaml
redaction:
  enabled: false                    # Enable with --enable-redaction flag
  output_dir: "./redacted"          # Where to write redacted files
  strategy: "format_preserving"     # simple | format_preserving | synthetic
  audit_log_file: ""                # Path for JSON audit log (optional)
                                    # (alias: index_file)
```

The strategies themselves take no options: `simple` writes per-type markers like
`[SSN-REDACTED]`, `format_preserving` keeps the value's length and separators, and
`synthetic` draws a realistic replacement from `crypto/rand`, one per value for the whole run.

## Audit Log

When `--redaction-audit-log` is specified, a JSON file is written with details of every redaction performed — useful for compliance reporting.

The file is an envelope around one audit log per redacted document, keyed `doc_1`, `doc_2`, … in
the order the documents finished. Abridged from a real run (`--file sample.txt
--redaction-audit-log audit.json`, default strategy, a build stamped `2.5.3`):

```json
{
  "export_timestamp": "2026-11-04T15:17:20.288620904Z",
  "ferret_version": "2.5.3",
  "total_documents": 1,
  "audit_logs": {
    "doc_1": {
      "document_id": "doc_1",
      "redaction_timestamp": "2026-11-04T15:17:20.288520023Z",
      "ferret_version": "2.5.3",
      "original_path": "in/sample.txt",
      "redacted_path": "out/in/sample.txt",
      "original_file_hash": "67c295283d0f2e491a97b9e88224642b3efbe67be883f4ea6fbc63a64109b2f6",
      "redacted_file_hash": "0ff62e94c8703daf133e3f4983d10c0c32aa28a2f50e911ccffe739618627c95",
      "redaction_summary": {
        "total_redactions": 4,
        "data_types": ["MASTERCARD", "PHONE", "VISA", "BUSINESS"],
        "strategy": "format_preserving",
        "processing_time_ms": 0.878075,
        "successful_redactions": 4,
        "failed_redactions": 0
      },
      "content_redactions": [
        {
          "id": "doc_1_redaction_1",
          "target_type": "parent_document",
          "data_type": "PHONE",
          "redacted_text": "(***) ***-0199",
          "strategy": "format_preserving",
          "confidence": 1,
          "line": 4,
          "placement": { "method": "position_correlation", "correlation": "exact", "score": 0.95 },
          "timestamp": "2026-11-04T15:17:20.288603674Z"
        }
      ],
      "metadata_redactions": []
    }
  }
}
```

| Field | Meaning |
|---|---|
| `ferret_version` (both levels) | the build's version, as `--version` and SARIF report it |
| `redaction_summary.strategy` | the strategy the run asked for, by name: `simple`, `format_preserving` or `synthetic` |
| `redaction_summary.processing_time_ms` | how long the redactor took on this document, in milliseconds |
| `total_redactions`, `successful_redactions` | the number of entries in `content_redactions` plus `metadata_redactions`; always equal |
| `failed_redactions` | always `0`: a document is logged only after its redacted copy was written and checked to hold none of its reported values. A document that could not be redacted has no entry; the run reports it under `redaction incomplete` instead |
| `content_redactions[].redacted_text` | the text written over the value. In an audio or video tag, two findings sharing bytes (an address inside the comment it was found in) are written as one `*` mask of their union, and both entries record that mask. A value found only as UTF-16 in a legacy Office file is recorded at the width written there |
| `content_redactions[].strategy` | the rendering written, by name: the strategy the redactor was called with, or `mask` where a format rewritten in place (audio, video, legacy Office) wrote a run of `*` instead of a `format_preserving` rendering that keeps part of the value, because that rendering does not fit the value's bytes or the value shared bytes with another finding. `simple` writes such a mask in those formats by design, so its entries say `simple` |
| `content_redactions[].requested_strategy` | present only beside `mask`: the strategy the run asked for |
| `content_redactions[].confidence` | the finding's detection confidence on 0–1: the report's `confidence` / 100 |
| `content_redactions[].line` | the finding's `line_number`; absent when the finding has none |
| `content_redactions[].placement` | text files only (and SVG and RTF): how the value was located — `method` `position_correlation` or `simple_text_search`, and `score`, the 0–1 placement score, lower for a fuzzy or corrected position. Beside `position_correlation`, `correlation` names the correlator step that placed it (`exact`, `fuzzy` or `heuristic`), and `corrected` is `true` when the placed position held other text, so the value was found again by searching and the score lowered (x0.7); `corrected` is absent otherwise, and `simple_text_search` has neither |
| `content_redactions[].target_type`, `target_path` | `parent_document`, or `embedded_media` with the part's name inside the container (`word/media/image1.jpeg`) |
| `content_redactions[].member_types` | for one write covering an overlapping group of findings, every member's type |
| `metadata_redactions[]` | metadata **removed** rather than rewritten: one entry per EXIF field an image redaction dropped (`field` is the EXIF name; a PNG's ancillary chunks are one entry, `png_ancillary_chunks`), `action` `removed`, `redacted_value` `null` |

Up to v2.5.5 this log wrote `ferret_version` as the literal `v1.0.0`; left `strategy` and
`processing_time` at `0` in every summary, and `0` reads as `simple`; wrote each entry's strategy as
an integer; logged text-file findings at their placement score (`0.0095` for findings the report
scored 15 to 100) and every image metadata removal as an `IMAGE_METADATA` content redaction at
`0.01`, with `metadata_redactions` always empty; and dropped the line and the embedded part's name.
Audio, video and legacy Office entries recorded each value's own rendering under the strategy asked
for, whatever was written: a `.wav` comment holding an email, reported as the address and as the
whole field and written as one 28-byte mask, was logged as `j*******@example.com` and
`c***************@example.com` beside `format_preserving`, neither of which is in the file, and
none of those entries had a line.

The two hashes let a reviewer confirm the log describes the artifact in front of them rather than
some other run. **They are never equal for a file the log reports as redacted** — a replacement
byte-identical to the bytes it replaces is not a redaction, so it is recorded under its own cause and
does not appear in `content_redactions`.

That distinction is not hypothetical. Re-scanning a redacted file is a normal way to verify a
redaction, and `format_preserving` masks a generic secret with a run of `*` of the same length — so a
value that was *already* a run of `*` used to be "redacted" into itself, producing an output identical
to its input, a `content_redactions` entry, and two equal hashes. The mask is no longer reported as a secret
in the first place (it cannot contain one), and the identity replacement is refused as a second,
independent guard.

## Examples

Redact a directory of CSV exports using synthetic data:

```bash
ferret-scan --enable-redaction \
  --redaction-strategy synthetic \
  --redaction-output-dir ./synthetic-data \
  --checks EMAIL,CREDIT_CARD,SSN,PERSON_NAME \
  --recursive ./exports/
```

Every file of the run shares one fake per value, so a customer's SSN or email that joins
`customers.csv` to `orders.csv` still joins them in `./synthetic-data`. Redact the files that must
join in ONE run: a second run draws different fakes.

Redact for compliance archiving (simple, with audit log):

```bash
ferret-scan --enable-redaction \
  --redaction-strategy simple \
  --redaction-output-dir ./archive \
  --redaction-audit-log ./audit-$(date +%Y%m%d).json \
  --recursive ./documents/
```

Use the built-in `redaction` profile:

```bash
ferret-scan --profile redaction --recursive ./documents/
```

## Suppressed findings are not redacted

A finding suppressed by a rule is excluded from redaction as well as from the report — **unsuppress it
to have the value rewritten**. Its span is left exactly as it was, in the redacted copy, in cleartext.

This is deliberate: suppression is the user's statement that the finding is not a problem, and rewriting
a span the user asked the tool to ignore would damage content on the strength of a finding they had
already dismissed. It applies identically on `--file` and on `--stdin`; before, only `--stdin` honoured
it, so the same input and the same rules produced different output on the two channels.

Because the value does remain in the output, a redaction run that skipped anything for this reason says
so on stderr with the count, and `--show-suppressed` lists which findings they were. See
[README-Suppressions.md](README-Suppressions.md#suppression-and-redaction).


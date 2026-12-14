// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// TextEncoding identifies the on-disk encoding of a text file, as detected
// from its leading bytes. Only encodings ferret-scan can transparently decode
// to UTF-8 (and re-encode on the redaction write path) are enumerated;
// everything else is EncodingUnknown and handled by the legacy byte-level
// heuristics.
type TextEncoding int

const (
	// EncodingUTF8 is plain UTF-8 / ASCII — no transform needed.
	EncodingUTF8 TextEncoding = iota
	// EncodingUTF8BOM is UTF-8 with a leading BOM (Windows Notepad default).
	// The BOM is stripped on decode and restored on encode.
	EncodingUTF8BOM
	// EncodingUTF16LE is UTF-16 little-endian with BOM (PowerShell 5
	// Out-File default, regedit .reg exports, many Windows logs).
	EncodingUTF16LE
	// EncodingUTF16BE is UTF-16 big-endian with BOM.
	EncodingUTF16BE
	// EncodingUTF16LENoBOM is BOM-less UTF-16 LE, detected by the
	// alternating-null heuristic.
	EncodingUTF16LENoBOM
	// EncodingUTF16BENoBOM is BOM-less UTF-16 BE.
	EncodingUTF16BENoBOM
	// EncodingUnknown means "not a transcodable encoding we recognize" —
	// callers fall back to treating the bytes as-is.
	// EncodingLegacy8Bit is a single-byte legacy encoding — Windows-125x, ISO-8859-x —
	// handled as a LATIN-1 IDENTITY mapping: byte b decodes to rune(b), and a rune below
	// U+0100 encodes back to that byte.
	//
	// Latin-1 identity rather than a real cp1252 table, deliberately, and the reason is byte
	// FIDELITY rather than display correctness. Latin-1 is a total bijection over all 256
	// byte values, so ANY byte sequence round-trips exactly — including a cp1251 (Cyrillic)
	// or cp1256 (Arabic) file, which reads as mojibake but survives byte for byte. A real
	// Windows-1252 table is not a bijection: 0x81, 0x8D, 0x8F, 0x90 and 0x9D are undefined,
	// so those five bytes would decode to U+FFFD and be LOST on the way back — reintroducing
	// the corruption this member exists to prevent, just for rarer inputs.
	//
	// The tool's job here is to scan and redact without damaging the document, not to render
	// it. A curly quote in a cp1252 file reads as U+0091 rather than U+2018; nothing in
	// detection depends on that, ASCII-range values (SSNs, emails, cards) match either way,
	// and the bytes written back are the bytes that came in.
	EncodingLegacy8Bit

	EncodingUnknown
)

// String returns a short name for metadata/debug surfaces.
// kept: nothing in production formats a TextEncoding; the encoding tests use it for subtest names and
// failure messages.
func (e TextEncoding) String() string {
	switch e {
	case EncodingUTF8:
		return "utf-8"
	case EncodingUTF8BOM:
		return "utf-8-bom"
	case EncodingUTF16LE:
		return "utf-16le-bom"
	case EncodingUTF16BE:
		return "utf-16be-bom"
	case EncodingUTF16LENoBOM:
		return "utf-16le"
	case EncodingUTF16BENoBOM:
		return "utf-16be"
	case EncodingLegacy8Bit:
		return "legacy-8bit"
	default:
		return "unknown"
	}
}

// hasNullByte reports whether b contains at least one 0x00 byte. Used to
// confirm a UTF-16 BOM: real UTF-16 text always carries nulls (the high half
// of every ASCII character, space, and newline), so a "BOM" followed by a
// null-free body is legacy single-byte text that happens to start with
// ÿþ/þÿ, not UTF-16.
func hasNullByte(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

// DetectTextEncoding identifies the encoding of buf. Detection order matters: BOMs are
// unambiguous and checked first; the BOM-less UTF-16 heuristic runs only when the buffer contains
// null bytes in the tell-tale alternating pattern (UTF-16-encoded ASCII/Latin text has a 0x00 in
// every other byte, which is exactly why the legacy null-byte check classified such files as
// binary).
//
// The answer for content that is not valid UTF-8 depends on ALL of it (see mostlyUTF8), so a
// caller that will read or write the content must pass the whole content, and in practice should
// call DecodeText, which also returns what it replaced. A prefix gives the right answer only for a
// byte order mark and UTF-16, which is all the 512-byte text sniff asks of it (utf8OrDecoded). The
// redactor once decided the encoding of a copy on the file's first 512 bytes while the scan decided
// on the whole file, and a Latin-1 file whose first 512 bytes were ASCII came back as UTF-8 (#1254).
func DetectTextEncoding(buf []byte) TextEncoding {
	if len(buf) >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF {
		return EncodingUTF8BOM
	}
	if len(buf) >= 2 {
		if buf[0] == 0xFF && buf[1] == 0xFE {
			// Disambiguate from the UTF-32LE BOM (FF FE 00 00). A genuine
			// UTF-16LE file whose first character is NUL is not text anyway.
			if len(buf) >= 4 && buf[2] == 0x00 && buf[3] == 0x00 {
				return EncodingUnknown // UTF-32LE: rare; not supported
			}
			if hasNullByte(buf[2:]) {
				return EncodingUTF16LE
			}
			// FF FE with ZERO nulls after it is almost certainly NOT
			// UTF-16: every real UTF-16 document carries nulls (ASCII
			// chars, spaces U+0020, newlines U+000A all have a 0x00 half).
			// It IS what a legacy single-byte file looks like when its
			// text begins with 'ÿþ' (0xFF 0xFE in Latin-1/cp1252) —
			// adversarial verification proved decoding such a file as
			// UTF-16 turns it into mojibake and silently hides its PII.
			// Fall through to the non-BOM heuristics.
		} else if buf[0] == 0xFE && buf[1] == 0xFF {
			if hasNullByte(buf[2:]) {
				return EncodingUTF16BE
			}
			// Same rationale: 'þÿ'-leading legacy text, not a BOM.
		}
	}

	// BOM-less UTF-16 heuristic. Sample up to the first 512 bytes (even
	// length); require enough data to be meaningful.
	sample := buf
	if len(sample) > 512 {
		sample = sample[:512]
	}
	if len(sample)%2 == 1 {
		sample = sample[:len(sample)-1]
	}
	if len(sample) >= 16 {
		evenNulls, oddNulls := 0, 0
		pairs := len(sample) / 2
		for i := 0; i+1 < len(sample); i += 2 {
			if sample[i] == 0 {
				evenNulls++
			}
			if sample[i+1] == 0 {
				oddNulls++
			}
		}
		// ASCII-dominated UTF-16LE: high byte (odd index) is almost always
		// 0x00, low byte (even index) almost never. Thresholds are strict on
		// the "wrong side" nulls so UTF-32 (nulls on BOTH sides) and binary
		// blobs don't slip through.
		if float64(oddNulls)/float64(pairs) > 0.30 && float64(evenNulls)/float64(pairs) < 0.02 {
			return EncodingUTF16LENoBOM
		}
		if float64(evenNulls)/float64(pairs) > 0.30 && float64(oddNulls)/float64(pairs) < 0.02 {
			return EncodingUTF16BENoBOM
		}
	}

	// Not UTF-16 and no BOM. If the bytes are not valid UTF-8 either, this is a legacy
	// single-byte file and must be transcoded rather than sanitised.
	//
	// Before this branch existed the function returned EncodingUTF8 here, the caller kept the
	// raw bytes, and the plaintext preprocessor then ran strings.ToValidUTF8(content, "") —
	// which REPLACES each invalid byte WITH NOTHING. Measured: "Employee José García"
	// extracted as "Employee Jos Garca". That is three defects at once, not one:
	//
	//	1. the redacted copy is corrupted, because the write path emits the extracted text
	//	2. DETECTION runs on the corrupted text, so a value containing a legacy byte is missed
	//	3. every offset after the first legacy byte shifts, so spans no longer address the
	//	   bytes they were measured against
	//
	// A TRUNCATED FINAL RUNE MUST NOT TRIGGER THIS. A file cut mid-character is a UTF-8 file
	// with its last character cut, not a legacy one, and reading it as legacy would mangle every
	// multi-byte character in it. So up to UTFMax-1 trailing bytes are trimmed before judging,
	// the same allowance the plaintext preprocessor's text sniff makes.
	//
	// NOR MUST A FEW STRAY BYTES IN A UTF-8 FILE. Not being valid UTF-8 says nothing about
	// which encoding the bytes are in: one byte 0xFF in 100KB of UTF-8 failed the test exactly as
	// a Latin-1 file does, the whole file was read as single-byte, and every multi-byte character
	// became two or three. An SSN written with en dashes or fullwidth digits went from SSN 100 to
	// no finding and the pre-commit hook from exit 1 to exit 0, and a name written with accents
	// (PERSON_NAME 100) became an INTELLECTUAL_PROPERTY finding at 70 on a mangled `©` (#1255).
	// mostlyUTF8 tells the two kinds of file apart.
	if validUTF8IgnoringTruncatedTail(buf) || mostlyUTF8(buf) {
		return EncodingUTF8 // valid UTF-8, empty, or UTF-8 with bytes that are not
	}
	return EncodingLegacy8Bit
}

// mostlyUTF8 reports whether buf, which is not valid UTF-8, is UTF-8 with some bytes that are
// not: whether it holds at least one well-formed multi-byte UTF-8 character, and at least as many
// of them as bytes that belong to none. A character cut at the end of buf, a lead byte with fewer
// continuation bytes than it needs and nothing after them, is not counted against it: that is a
// cut file, not a single-byte one. Any other byte is, wherever it is; validUTF8IgnoringTruncatedTail's
// wider allowance for the last three bytes is kept for the content whose only such bytes they are.
//
// A single-byte file (Windows-125x, ISO-8859-x) is almost never well-formed UTF-8 by accident.
// Its bytes above 127 are letters and punctuation standing between ASCII, and a lone byte above
// 127 is never a UTF-8 character: a well-formed character takes a lead byte followed by one to
// three continuation bytes (0x80-0xBF), which in Latin-1 is an accented capital followed by a
// symbol or a C1 control (`Ã©`, `É–`). The two corpora hold eleven text files that are not
// valid UTF-8, all single-byte: nine hold no well-formed multi-byte character at all, one holds
// 1 against 1,013 other bytes above 127, one 14 against 107. A UTF-8 file with a stray byte is
// the other way round, by as many characters as it has. The rule sits between the two.
//
// A tie is read as UTF-8, and the reason is what each wrong reading costs. Single-byte text read
// as UTF-8 loses its accented letters to U+FFFD: a name. UTF-8 read as single-byte loses every
// value written with a character outside ASCII, and those are the SSNs in fullwidth digits or
// with en dashes and the keys behind a no-break space that the normalized pass exists to read.
// pkg/redact and pkg/scan, which read every such input as UTF-8 before they shared this rule,
// also keep finding them in a short text with one damaged character on each side of a value.
//
// What it does not do is resist an author who wants a value to be read wrongly. A UTF-8 file
// gains one more stray byte than it has multi-byte characters and is read as single-byte again,
// so a value written in fullwidth digits needs a byte added for each character in the file, where
// it needed one before. Reading each well-formed character as UTF-8 and each other byte as
// Latin-1 would resist both directions; it is not done here because a redacted copy could then no
// longer be written back byte for byte (a Latin-1 `é` and a UTF-8 `é` decode to the same
// character, and the copy has to tell them apart), and because it reads the two corpus files with
// accidental UTF-8 runs differently.
//
// One pass over content that is already known not to be valid UTF-8; nothing for content that is.
func mostlyUTF8(buf []byte) bool {
	multi, bad := 0, 0
	for i := 0; i < len(buf); {
		if buf[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, n := utf8.DecodeRune(buf[i:])
		if r == utf8.RuneError && n == 1 {
			if !utf8.FullRune(buf[i:]) {
				break // a character cut at the end of buf
			}
			bad++
			i++
			continue
		}
		multi++
		i += n
	}
	return multi > 0 && multi >= bad
}

// TextDecoding is how one input's bytes were read as text, decided once by DecodeText and
// carried to whatever writes the input back: the redacted copy of a file, the redacted stream of
// standard input, the redacted text a library caller gets. A writer that decided again, on bytes
// of its own choosing, could decide differently, and one did (#1254).
//
// The zero value is plain UTF-8 with nothing replaced.
type TextDecoding struct {
	// Encoding is what the bytes were read as.
	Encoding TextEncoding

	// fffd holds one entry for each U+FFFD in the decoded text, in order, and is nil when no
	// byte was replaced: 0 for a U+FFFD the input itself spelled (EF BF BD), otherwise the byte
	// that was not valid UTF-8 and was read as U+FFFD. Only the UTF-8 readings replace bytes;
	// a single-byte reading reads every byte, and UTF-16 replaces code units, not bytes.
	fffd []byte

	// replaced counts the entries of fffd that are bytes, not U+FFFD the input spelled.
	replaced int

	// escape, when not zero, is the first of the 128 private-use characters that stand for the
	// bytes 0x80-0xFF in a text Escape returned; Encode writes each back as its byte.
	escape rune
}

// Replaced returns how many bytes of the input were not valid in its encoding and were read as
// U+FFFD, one U+FFFD each.
func (d TextDecoding) Replaced() int { return d.replaced }

// DecodeText reads raw as text and returns the text, always valid UTF-8, and how it was read.
//
// It is the one place the encoding of an input is decided, on all of the input. The file reader,
// standard input, pkg/scan and pkg/redact call it on the bytes they were given, and the writer of
// a redacted copy reads the decision it returned rather than making its own (#1254, #1255).
//
//   - A byte order mark or UTF-16 decides as DetectTextEncoding says.
//   - Content that is not valid UTF-8 and is mostly single-byte text (see mostlyUTF8) is read as
//     a single-byte encoding: every byte is the character of the same number, nothing is replaced,
//     and EncodeFromUTF8 writes every byte back.
//   - Otherwise it is UTF-8, and each byte that is not part of a well-formed character is read as
//     one U+FFFD. One per BYTE, not one per run of them as strings.ToValidUTF8 writes: the text
//     then holds a U+FFFD where each byte was, so a writer can put each byte back (see Escape).
//
// A finding's line is the line of the original. Its columns, like those of every decoded
// reading, count the bytes of the decoded text: a byte read as U+FFFD takes three, as a
// single-byte letter read as its character takes two.
func DecodeText(raw []byte) (string, TextDecoding) {
	enc := DetectTextEncoding(raw)
	switch enc {
	case EncodingUTF8, EncodingUTF8BOM, EncodingUnknown:
		body := raw
		if enc == EncodingUTF8BOM {
			body = raw[3:]
		}
		if utf8.Valid(body) {
			return string(body), TextDecoding{Encoding: enc}
		}
		text, fffd, replaced := replaceInvalidBytes(body)
		return text, TextDecoding{Encoding: enc, fffd: fffd, replaced: replaced}
	default:
		// UTF-16 and the single-byte reading are total: DecodeToUTF8 cannot refuse them, and
		// what they produce is valid UTF-8.
		text, _ := DecodeToUTF8(raw, enc)
		return text, TextDecoding{Encoding: enc}
	}
}

// DecodeString is DecodeText for a Go string, for the library entries that are handed one. A
// string that is valid UTF-8 and has no byte order mark is returned as it is, without a copy.
func DecodeString(s string) (string, TextDecoding) {
	if utf8.ValidString(s) && !strings.HasPrefix(s, "\uFEFF") {
		return s, TextDecoding{}
	}
	return DecodeText([]byte(s))
}

// ReadFragment returns s, a piece of an input's raw bytes, as d reads that input: s itself when
// it is valid UTF-8, otherwise each byte as the character of the same number for a single-byte
// input and each byte that is not valid UTF-8 as one U+FFFD for any other. For a library caller
// that holds a substring of its raw input, taken before the input was read this way.
func (d TextDecoding) ReadFragment(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	if d.Encoding == EncodingLegacy8Bit {
		text, _ := DecodeToUTF8([]byte(s), EncodingLegacy8Bit)
		return text
	}
	text, _, _ := replaceInvalidBytes([]byte(s))
	return text
}

// replaceInvalidBytes returns b with each byte that is not part of a well-formed UTF-8 character
// written as U+FFFD, the record DecodeText keeps of the U+FFFD in it (see TextDecoding.fffd), and
// how many bytes it replaced.
func replaceInvalidBytes(b []byte) (string, []byte, int) {
	var sb strings.Builder
	sb.Grow(len(b) + 2*utf8.UTFMax)
	fffd := make([]byte, 0, 8)
	replaced := 0
	start := 0 // first byte not yet written
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		if r != utf8.RuneError {
			i += n
			continue
		}
		sb.Write(b[start:i])
		sb.WriteString("\uFFFD")
		if n == 1 {
			fffd = append(fffd, b[i])
			replaced++
		} else {
			fffd = append(fffd, 0) // EF BF BD: a U+FFFD the input spelled itself
		}
		i += n
		start = i
	}
	sb.Write(b[start:])
	return sb.String(), fffd, replaced
}

// escapeBlock is the size of the run of private-use characters Escape writes for the bytes
// 0x80-0xFF, one character per byte value; the bytes below 0x80 are always valid UTF-8.
const escapeBlock = 0x80

// Escape returns text with each U+FFFD that stands for a byte of the input written as a
// private-use character that names that byte, except the U+FFFD at the byte offsets keep
// reports, and the TextDecoding whose Encode writes each such character back as its byte.
//
// It exists so the redacted copy of an input can hold each byte that is not valid UTF-8 exactly
// where the input held it. A U+FFFD names no byte, and a redaction can remove some of them with
// the values that held them, so they cannot be put back in order; a character that names its
// byte can be put back wherever it ends up. The characters are three bytes long, as U+FFFD is,
// so every offset in the escaped text is the offset in text, and a finding's line and column
// still point at its value.
//
// keep receives the offset of each U+FFFD that stands for a byte and returns true for one that
// must stay U+FFFD: one inside a reported value, which the redactor finds by its text, and its
// text holds U+FFFD there.
//
// The characters are taken from a run of 128 in the Private Use Area (U+E000-U+F8FF) that text
// does not use. ok is false, and text and d are returned as they are, when text does not hold
// the U+FFFD d recorded (it is not the text d decoded) or uses every such run.
func (d TextDecoding) Escape(text string, keep func(at int) bool) (string, TextDecoding, bool) {
	if d.replaced == 0 {
		return text, d, true
	}
	base, ok := unusedEscapeBlock(text)
	if !ok {
		return text, d, false
	}
	var sb strings.Builder
	sb.Grow(len(text))
	k, start := 0, 0
	for i := 0; i < len(text); {
		j := strings.Index(text[i:], "\uFFFD")
		if j < 0 {
			break
		}
		at := i + j
		if k >= len(d.fffd) {
			return text, d, false
		}
		if b := d.fffd[k]; b != 0 && (keep == nil || !keep(at)) {
			sb.WriteString(text[start:at])
			sb.WriteRune(base + rune(b) - 0x80)
			start = at + len("\uFFFD")
		}
		k++
		i = at + len("\uFFFD")
	}
	if k != len(d.fffd) {
		return text, d, false
	}
	sb.WriteString(text[start:])
	out := d
	out.escape = base
	return sb.String(), out, true
}

// unusedEscapeBlock returns the first character of a run of escapeBlock private-use characters
// that text holds none of.
func unusedEscapeBlock(text string) (rune, bool) {
	const first, last = 0xE000, 0xF8FF
	const blocks = (last - first + 1) / escapeBlock
	var used [blocks]bool
	for _, r := range text {
		if r >= first && r < first+blocks*escapeBlock {
			used[(r-first)/escapeBlock] = true
		}
	}
	for k := range used {
		if !used[k] {
			return rune(first + k*escapeBlock), true
		}
	}
	return 0, false
}

// Encode writes s, the decoded text or a redacted form of it, back in the input's encoding:
// EncodeFromUTF8's answer, with each character Escape wrote for a byte written as that byte.
func (d TextDecoding) Encode(s string) []byte {
	if d.escape == 0 {
		return EncodeFromUTF8(s, d.Encoding)
	}
	out := make([]byte, 0, len(s)+3)
	if d.Encoding == EncodingUTF8BOM {
		out = append(out, 0xEF, 0xBB, 0xBF)
	}
	start := 0
	for i := 0; i < len(s); {
		// Every character of the Private Use Area U+E000-U+F8FF starts with 0xEE or 0xEF, and no
		// other byte of a character is either, so the rest is skipped a byte at a time.
		if c := s[i]; c != 0xEE && c != 0xEF {
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r >= d.escape && r < d.escape+escapeBlock {
			out = append(out, s[start:i]...)
			out = append(out, byte(0x80+r-d.escape))
			start = i + n
		}
		i += n
	}
	return append(out, s[start:]...)
}

// DecodeToUTF8 decodes raw file bytes to a UTF-8 string according to enc.
// Decoding is total: malformed sequences (lone surrogates, a truncated final
// code unit) decode to U+FFFD rather than failing — a corrupt tail must not
// hide the readable remainder of a file from scanning. The second return is
// false only when enc is not a transcodable encoding (caller keeps raw).
func DecodeToUTF8(raw []byte, enc TextEncoding) (string, bool) {
	switch enc {
	case EncodingUTF8:
		return string(raw), true
	case EncodingUTF8BOM:
		if len(raw) >= 3 {
			return string(raw[3:]), true
		}
		return "", true
	case EncodingUTF16LE:
		return decodeUTF16(raw[2:], false), true
	case EncodingUTF16BE:
		return decodeUTF16(raw[2:], true), true
	case EncodingUTF16LENoBOM:
		return decodeUTF16(raw, false), true
	case EncodingUTF16BENoBOM:
		return decodeUTF16(raw, true), true
	case EncodingLegacy8Bit:
		// Latin-1 identity: every byte becomes the rune of the same value. Total, so no
		// input can fail and nothing is dropped.
		var b strings.Builder
		b.Grow(len(raw) * 2)
		for _, c := range raw {
			b.WriteRune(rune(c))
		}
		return b.String(), true
	default:
		return "", false
	}
}

// EncodeFromUTF8 re-encodes a UTF-8 string back to enc, restoring the BOM
// where the source had one. Used by the redaction write path so a redacted
// copy of a UTF-16 file is still a valid UTF-16 file (a re-importable .reg
// export, a PowerShell transcript, ...) rather than silently becoming UTF-8.
func EncodeFromUTF8(s string, enc TextEncoding) []byte {
	switch enc {
	case EncodingUTF8BOM:
		return append([]byte{0xEF, 0xBB, 0xBF}, s...)
	case EncodingUTF16LE:
		return encodeUTF16(s, false, true)
	case EncodingUTF16BE:
		return encodeUTF16(s, true, true)
	case EncodingUTF16LENoBOM:
		return encodeUTF16(s, false, false)
	case EncodingUTF16BENoBOM:
		return encodeUTF16(s, true, false)
	case EncodingLegacy8Bit:
		// The inverse of the identity decode. A rune below U+0100 came from one byte and goes
		// back to it, so the original content round-trips exactly.
		//
		// Runes at or above U+0100 cannot have come from this file; they were INTRODUCED by
		// redaction — a synthetic name, or a replacement token. Those are written as UTF-8,
		// which is the only lossless option: the alternative is dropping them, which is the
		// corruption this whole change removes. So the guarantee is precise: bytes that were
		// in the original are byte-identical, and anything new is UTF-8.
		out := make([]byte, 0, len(s))
		for _, r := range s {
			if r < 0x100 {
				out = append(out, byte(r))
				continue
			}
			out = append(out, []byte(string(r))...)
		}
		return out
	default:
		return []byte(s)
	}
}

// validUTF8IgnoringTruncatedTail reports whether buf is valid UTF-8 once up to UTFMax-1
// trailing bytes are allowed to be an incomplete final rune.
//
// A file or a stream cut in the middle of a character is UTF-8 with its last character cut, and
// without this allowance it would be classified legacy and read byte for byte, which would
// mangle every multi-byte character in it. The bytes it allows are read as U+FFFD (DecodeText).
// It was first needed for a 512-byte prefix: the redactor once decided the encoding of a copy
// on the file's first 512 bytes, which it no longer does (#1254).
func validUTF8IgnoringTruncatedTail(buf []byte) bool {
	if utf8.Valid(buf) {
		return true
	}
	for i := 0; i < utf8.UTFMax-1 && len(buf) > 0; i++ {
		buf = buf[:len(buf)-1]
		if utf8.Valid(buf) {
			return true
		}
	}
	return false
}

// decodeUTF16 converts UTF-16 bytes (without BOM) to a UTF-8 string. An odd
// trailing byte (truncated final code unit) is dropped; unpaired surrogates
// become U+FFFD via utf16.Decode.
func decodeUTF16(raw []byte, bigEndian bool) string {
	if len(raw)%2 == 1 {
		raw = raw[:len(raw)-1]
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		if bigEndian {
			units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
		} else {
			units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
	}
	var b strings.Builder
	b.Grow(len(units)) // ASCII-dominated content: ~1 byte per unit
	for _, r := range utf16.Decode(units) {
		b.WriteRune(r)
	}
	return b.String()
}

// encodeUTF16 converts a UTF-8 string to UTF-16 bytes, optionally prefixed
// with the appropriate BOM. Invalid UTF-8 in s (which cannot occur on the
// redaction path — the decoded text is valid by construction) would encode
// as U+FFFD.
func encodeUTF16(s string, bigEndian, withBOM bool) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2+2)
	if withBOM {
		if bigEndian {
			out = append(out, 0xFE, 0xFF)
		} else {
			out = append(out, 0xFF, 0xFE)
		}
	}
	for _, u := range units {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// utf8OrDecoded is a convenience for sniffing: it returns the buffer's
// decoded text when buf is a recognized transcodable encoding, or "" and
// false when the buffer should be sniffed as raw bytes.
func utf8OrDecoded(buf []byte) (string, bool) {
	enc := DetectTextEncoding(buf)
	switch enc {
	case EncodingUTF16LE, EncodingUTF16BE, EncodingUTF16LENoBOM, EncodingUTF16BENoBOM:
		s, _ := DecodeToUTF8(buf, enc)
		return s, true
	case EncodingUTF8BOM:
		s, _ := DecodeToUTF8(buf, enc)
		return s, true
	default:
		return "", false
	}
}

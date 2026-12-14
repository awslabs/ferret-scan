// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package plaintext

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// ErrCannotRestoreBytes is returned when the text handed to the redactor does not hold the
// U+FFFD its decoding recorded, so the bytes that were not valid UTF-8 cannot be written back
// where they were. Nothing is written: a copy that rewrites bytes no finding reported, without a
// word, is the defect of #1254.
var ErrCannotRestoreBytes = errors.New("the bytes of the input that are not valid UTF-8 cannot be written back in place, so no redacted copy is written")

// EscapeForRedaction prepares text, the decoded text of an input that dec says how it was read,
// for redaction, and returns the text to redact and the decoding whose Encode writes the
// redacted text back in the input's encoding: the redacted output then differs from the input in
// the masked values only, a byte that was not valid UTF-8 included.
//
// Every caller that redacts decoded text and writes it back goes through here: the copy of a text
// file (RedactContent, RedactDocument), standard input, and the library entries.
//
// When no byte was replaced it returns text and dec as they are. Otherwise each U+FFFD that stands
// for a byte is written as a character that names the byte (TextDecoding.Escape), except the ones
// inside an occurrence of a reported value whose text holds U+FFFD: the redactor locates a value
// by its text, so those must stay as the scan read them, and they are masked with the value.
//
// The occurrences are every place the value's text appears, not only the one reported, because
// the completeness sweep masks every copy of a value (redactverify.SweepRemaining). One limit
// follows from that: the sweep leaves a copy that a letter or digit abuts on both sides, and a
// byte inside such a copy is written as U+FFFD rather than as itself. It takes a reported value
// that holds a byte that is not valid UTF-8 and also appears inside a longer word.
func EscapeForRedaction(text string, dec preprocessors.TextDecoding, matches []detector.Match) (string, preprocessors.TextDecoding, error) {
	if dec.Replaced() == 0 {
		return text, dec, nil
	}
	keep, values, ok := insideValuesHoldingFFFD(text, matches)
	if !ok {
		return text, dec, fmt.Errorf("%w (%d reported values hold such a byte, too many to find their copies in %d bytes)",
			ErrCannotRestoreBytes, values, len(text))
	}
	escaped, writeBack, ok := dec.Escape(text, keep)
	if !ok {
		return text, dec, ErrCannotRestoreBytes
	}
	return escaped, writeBack, nil
}

// keepWorkPerByte bounds insideValuesHoldingFFFD: it tries each value at each U+FFFD of the text,
// and the number of tries may not exceed this many per byte of text, plus a floor for short texts.
// Each try is one string comparison that almost always fails at its first bytes, measured at 3.4 ns,
// so the bound costs at most about 0.2 s per MB of text, and the floor about 55 ms.
const (
	keepWorkPerByte = 64
	keepWorkFloor   = 1 << 24
)

// insideValuesHoldingFFFD returns a predicate that reports whether the U+FFFD at a byte offset
// of text lies inside an occurrence of a reported value whose text holds U+FFFD, or a nil
// predicate when no value holds one (the common case: then every byte is written back). The
// second result is the number of such values, and ok is false when finding their copies would
// take more than keepWorkPerByte tries per byte of text.
//
// The values are the texts the redactor itself searches for, after a consolidated finding is
// expanded into its members and a bounded one restored to its line, so a value this misses is a
// value the redactor would miss too.
//
// Every occurrence of a value holds the value's first U+FFFD on one of the text's, so each value
// is tried at the U+FFFD of the text rather than searched for through all of it, and never with a
// pass over the document per value (#1005). The tries are the number of such values times the
// number of U+FFFD: a handful for a real file, whose values rarely hold a damaged byte at all.
// Only a crafted input holds thousands of each, and it is refused rather than given quadratic
// time. Measured on generated text: 4,000 distinct reported values each holding a byte, with 8,000
// such bytes in 328 KB, take 32 million tries and 107 ms (the redaction itself 38 ms); 8,000 of
// them in 656 KB would take 128 million and 430 ms, over the bound of 61 million there, and are
// refused.
func insideValuesHoldingFFFD(text string, matches []detector.Match) (func(int) bool, int, bool) {
	values := map[string]int{} // value text -> offset of its first U+FFFD
	for _, m := range redactors.RestoreBoundedMatchText(redactors.ExpandClusterMatches(matches)) {
		if at := strings.Index(m.Text, "\uFFFD"); at >= 0 {
			values[m.Text] = at
		}
	}
	if len(values) == 0 {
		return nil, 0, true
	}
	var fffd []int
	for i := 0; ; {
		j := strings.Index(text[i:], "\uFFFD")
		if j < 0 {
			break
		}
		fffd = append(fffd, i+j)
		i += j + len("\uFFFD")
	}
	if int64(len(values))*int64(len(fffd)) > keepWorkPerByte*int64(len(text))+keepWorkFloor {
		return nil, len(values), false
	}
	keep := map[int]bool{}
	for v, first := range values {
		for _, p := range fffd {
			start := p - first
			if start < 0 || start+len(v) > len(text) || text[start:start+len(v)] != v {
				continue
			}
			for q := start; ; {
				k := strings.Index(text[q:start+len(v)], "\uFFFD")
				if k < 0 {
					break
				}
				keep[q+k] = true
				q += k + len("\uFFFD")
			}
		}
	}
	return func(at int) bool { return keep[at] }, len(values), true
}

// decodingOf returns how the bytes of content's text were decoded: the decision its reader
// recorded, when content is that reader's text and nothing else, or else the decision DecodeText
// makes on the whole file at content.OriginalPath, the same function on the same bytes.
//
// The second is for content built without a reader, which no CLI path produces. It used to be
// the only way: this redactor decided on the first 512 bytes of the file, while the scan decided
// on all of it, and a single-byte file whose first 512 bytes are ASCII came back as UTF-8 (#1254).
// When the file's text is not content's text, only the file's encoding is kept: the record of
// which bytes were replaced describes a text this is not.
func decodingOf(content *preprocessors.ProcessedContent) preprocessors.TextDecoding {
	if len(content.Sections) == 1 {
		if s := content.Sections[0]; s.Decoding != nil && s.Text == content.Text {
			return *s.Decoding
		}
	}
	raw, err := os.ReadFile(content.OriginalPath) // #nosec G304 -- the scan target the operator supplied
	if err != nil {
		return preprocessors.TextDecoding{}
	}
	text, dec := preprocessors.DecodeText(raw)
	if text != content.Text {
		return preprocessors.TextDecoding{Encoding: dec.Encoding}
	}
	return dec
}

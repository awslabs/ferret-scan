// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import "strings"

// A label spelled as an identifier key (#1115, #1118). labelBefore reads a label the way prose prints
// it ("Steuer-IdNr.:", "Tax File Number:", "PESEL nr"). A key in JSON, YAML, a form export or code
// spells the same label the way identifiers are written, and labelBefore read none of these spellings:
//
//   - the words of a label joined by '_', '-' or nothing, in any case: tax_file_number,
//     taxFileNumber, codice_fiscale, national_id, steuerIdNr (the label Steuer-IdNr);
//   - a label that ends a camelCase key, as it already counted at the end of a snake_case one
//     (employee_pesel): employeePesel, customerNRIC;
//   - a filler word joined to the label in camelCase, as "_number" already was: peselNumber, nricNo.
//
// keyLabelBefore runs only when labelBefore finds nothing, so a value labelBefore reports keeps its
// label, its confidence and its metadata exactly. The acronym rule is the same as labelEndingAt's: an
// acronym that is not written in capitals counts only before a colon, '=', '#' or an ordinal sign
// (a JSON key's colon counts; employeePesel followed by a space does not), and a strict one only
// there. Only ASCII labels have a key spelling: a native-script label already matches as a substring.

// keyLabelsByType holds each type's labels whose text is ASCII, the ones a key can spell, except the
// everyday words (label.word): lastRun, dryRun and testRun are keys about a run, not a RUN.
var keyLabelsByType map[string][]label

// squeezedByType holds, for each type, the text of its multi-word and hyphenated ASCII labels with
// the spaces and hyphens removed: what a line holding the label spelled as a key still contains once
// squeezeKeySeps has removed its separators. anySqueezed is all of them, for the per-line prefilter.
var (
	squeezedByType map[string][]string
	anySqueezed    []string
)

// buildKeyLabels fills the key-spelling tables from labelsByType. labels.go's init calls it once every
// row's labels are in.
func buildKeyLabels() {
	keyLabelsByType = make(map[string][]label, len(Types))
	squeezedByType = make(map[string][]string, len(Types))
	anySqueezed = nil
	for _, t := range Types {
		for _, l := range labelsByType[t] {
			if !isASCII(l.text) || l.word {
				continue // a native-script label matches as a substring; a word names no key
			}
			keyLabelsByType[t] = append(keyLabelsByType[t], l)
			if strings.ContainsAny(l.text, " -") {
				sq := squeezeKeySeps(l.text)
				squeezedByType[t] = append(squeezedByType[t], sq)
				anySqueezed = append(anySqueezed, sq)
			}
		}
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// isKeySep reports whether c may stand where a label has a space or a hyphen when the label is spelled
// as a key: kwmatch's separator class. '.' and '/' are not, as there: they join unrelated words in
// paths and sentences.
func isKeySep(c byte) bool {
	return c == ' ' || c == '\t' || c == '_' || c == '-'
}

// squeezeKeySeps returns s without its isKeySep bytes.
func squeezeKeySeps(s string) string {
	i := strings.IndexAny(s, " \t_-")
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:i])
	for ; i < len(s); i++ {
		if !isKeySep(s[i]) {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// lineMayHaveKeyLabel is lineMayHaveLabel for the multi-word labels spelled as keys; squeezed is
// squeezeKeySeps(fold(line)). Together with lineMayHaveLabel it is a superset of what
// keyLabelBefore accepts: a key spelling differs from the label only in the separators between its
// words, a camelCase word before it or a filler word after it.
func lineMayHaveKeyLabel(squeezed string) bool {
	for _, t := range anySqueezed {
		if strings.Contains(squeezed, t) {
			return true
		}
	}
	return false
}

// typeMayHaveKeyLabel is lineMayHaveKeyLabel for one type.
func typeMayHaveKeyLabel(squeezed, dataType string) bool {
	for _, t := range squeezedByType[dataType] {
		if strings.Contains(squeezed, t) {
			return true
		}
	}
	return false
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }

func toLowerASCII(c byte) byte {
	if isUpper(c) {
		return c + ('a' - 'A')
	}
	return c
}

func hasLower(s string) bool {
	for i := 0; i < len(s); i++ {
		if isLower(s[i]) {
			return true
		}
	}
	return false
}

// camelStart reports whether a camelCase word starts at s[i], by tabular.NormalizeHeader's rule: an
// upper-case letter after a lower-case letter or a digit (employeePesel), or the last capital of a
// run that a lower-case letter follows (NRICNo). hi bounds the look-ahead.
func camelStart(s string, i, hi int) bool {
	if i <= 0 || i >= hi || !isUpper(s[i]) {
		return false
	}
	p := s[i-1]
	return isLower(p) || isDigit(p) || (isUpper(p) && i+1 < hi && isLower(s[i+1]))
}

// lastCamelStart returns the offset of the last camelStart in s[lo+1:hi], or -1.
func lastCamelStart(s string, lo, hi int) int {
	for i := hi - 1; i > lo; i-- {
		if camelStart(s, i, hi) {
			return i
		}
	}
	return -1
}

// keyLabelEndsAt returns where text, a label's folded ASCII text, starts when it ends at line[end]
// spelled as a key: its letters matched regardless of case, and each run of spaces and hyphens in it
// matching any run of isKeySep bytes, an empty one included. It returns -1 when it does not end there
// or would start before from. A label word holds no separator, so taking a separator run whole needs
// no backtracking.
func keyLabelEndsAt(line string, from, end int, text string) int {
	ti, li := end, len(text)
	for li > 0 {
		if c := text[li-1]; c == ' ' || c == '-' {
			for li > 0 && (text[li-1] == ' ' || text[li-1] == '-') {
				li--
			}
			for ti > from && isKeySep(line[ti-1]) {
				ti--
			}
			continue
		}
		if ti <= from || toLowerASCII(line[ti-1]) != text[li-1] {
			return -1
		}
		ti--
		li--
	}
	return ti
}

// keyLabelEndingAt is labelEndingAt for the key spellings: which of the type's ASCII labels ends at
// line[end], starting where a word or a camelCase word starts. gap is the text between it and the value.
func keyLabelEndingAt(line string, from, end int, gap, dataType string) (label, bool) {
	for _, l := range keyLabelsByType[dataType] {
		s := keyLabelEndsAt(line, from, end, l.text)
		if s < 0 {
			continue
		}
		if s > 0 && isWordByte(line[s-1]) && !camelStart(line, s, end) {
			continue // the label is the tail of a longer word (internationalId, dummyNumber)
		}
		if l.abbr {
			strong := strongSeparator(gap)
			if l.strict && !strong {
				continue
			}
			if !strong && hasLower(line[s:end]) {
				continue
			}
		}
		return l, true
	}
	return label{}, false
}

// keyLabelBefore is labelBefore for a label spelled as a key: the label (keyLabelEndingAt), then up to
// maxFillerWords filler words, each a whole word as labelBefore takes it or the last camelCase word of
// one (the Number of peselNumber), then filler, then the value at line[start:].
func keyLabelBefore(line string, start int, dataType string) (l label, gap string, ok bool) {
	from := labelWindowStart(line, start)
	end := start
	for words := 0; ; words++ {
		end = from + trimFiller(line[from:start], end-from)
		gap = line[end:start]
		if l, ok := keyLabelEndingAt(line, from, end, gap, dataType); ok {
			return l, gap, true
		}
		w := end
		for w > from && isWordByte(line[w-1]) {
			w--
		}
		if words == maxFillerWords || w == end {
			break
		}
		if !isFillerWord(line[w:end]) {
			c := lastCamelStart(line, w, end)
			if c < 0 || !isFillerWord(line[c:end]) {
				break
			}
			w = c
		}
		end = w
	}
	return label{}, "", false
}

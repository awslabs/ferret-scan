// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redactverify

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/embedded"
)

// The functions below are the implementations SweepRemaining, ResidualTypes and survives had on main
// 3b9780b (#1005), copied verbatim apart from their names: one occurrenceKinds scan of the whole
// document per value. They are the oracle for the one-pass versions (equivalence_test.go) and are
// never called by production code. Do not "fix" them; if the contract changes, change both.

// sweepRemainingReference is the per-value-scan SweepRemaining.
func sweepRemainingReference(text string, matches []detector.Match, replacementFor func(m detector.Match) (string, error)) (string, []string, error) {
	if text == "" || len(matches) == 0 || replacementFor == nil {
		return text, nil, nil
	}

	// Distinct values still present, longest first. Longest-first matters: if both "Jane Smith" and
	// "Jane" are reported, replacing the longer one first stops the shorter from carving it up.
	textBytes := []byte(text)
	seen := map[string]detector.Match{}
	for _, m := range matches {
		if m.Text == "" || len(m.Text) < minSweepLen {
			continue
		}
		if _, dup := seen[m.Text]; dup {
			continue
		}
		// Gate on ANY recognised spelling, not just the literal. A value that appears only wide --
		// which is the case in a file carrying UTF-16 sections -- would otherwise be skipped here and
		// never reach the pair-building below, so the sweep would report success while the floor
		// refused the file. Same predicate as ResidualTypes, deliberately.
		// Standalone only, same rule as the predicate. textBytes is hoisted above the loop: taking
		// []byte(text) here copies the whole document once per candidate.
		if c, edge, _ := occurrenceKinds3(textBytes, []byte(m.Text)); c > 0 || (edge > 0 && len(m.Text) >= embeddedSweepLen) {
			seen[m.Text] = m
			continue
		}
		for _, alt := range altSpellings(m.Text, m.Text) {
			if c, _ := occurrenceKinds(textBytes, []byte(alt.from)); c > 0 {
				seen[m.Text] = m
				break
			}
		}
	}
	if len(seen) == 0 {
		return text, nil, nil
	}
	values := make([]string, 0, len(seen))
	for v := range seen {
		values = append(values, v)
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j] // deterministic for equal lengths
	})

	pairs := make([]string, 0, len(values)*4)
	swept := make([]string, 0, len(values))
	declined := 0
	var mixed []string
	mixedRepl := map[string]string{}
	for _, v := range values {
		repl, err := replacementFor(seen[v])
		if err != nil {
			return text, nil, fmt.Errorf("generating a replacement for a %s value during the completeness sweep: %w", seen[v].Type, err)
		}
		// A replacement that still contains the value cannot remove it. DECLINE THAT ONE VALUE rather
		// than abandoning the document: aborting meant a single self-masking value (a run of asterisks
		// typed as an API key, which #522's guard exists for) produced no artifact for the whole file,
		// turning a disclosed per-match no-op into total redaction failure.
		if repl == "" || strings.Contains(repl, v) {
			declined++
			continue
		}
		swept = append(swept, v)
		if _, edge, inner := occurrenceKinds3(textBytes, []byte(v)); (edge+inner > 0 && len(v) < embeddedSweepLen) || (inner > 0 && len(v) >= embeddedSweepLen) {
			// Mixed: some occurrences are the value and some are inside longer tokens.
			mixed = append(mixed, v)
			mixedRepl[v] = repl
			continue
		}
		pairs = append(pairs, v, repl)

		// THE ENFORCER MUST COVER THE PREDICATE. ResidualTypes recognises four spellings; a sweep
		// that removed only the literal would leave the other three, so the floor would refuse a file
		// this pass believed it had cleaned — a predicate and its enforcement disagreeing, which is
		// the same class of defect #459 exists to fix.
		//
		// Measured: one real 1.8MB .txt that file(1) calls ASCII carries a SINGLE contiguous 2,177-byte
		// UTF-16LE region (1,089 NULs, one parity — an earlier note here said "17 interleaved runs", which was
		// a gap histogram of that one run). 15 values there matched in both LE and BE and were removed.
		//
		// This is NOT what fixes the leaks, and the scope matters: every residual value across a 480-file
		// corpus was a LITERAL, and only 1 of 235 text-extension files carried NULs at all. The wide arms exist
		// so the enforcer covers the predicate, not because wide leaks are common. The wide
		// bytes are literal substrings of the decoded content, so a same-length pair removes them; no
		// re-encoding of the document is involved. Note a single wide run matches both LE and BE at
		// different alignments, so both are offered and whichever is present wins.
		//
		// Only spellings actually PRESENT are added. The trie is built from these pairs, and a file
		// with 6,924 matches would otherwise pay for three unused patterns per value.
		for _, alt := range altSpellings(v, repl) {
			if c, emb := occurrenceKinds(textBytes, []byte(alt.from)); c > 0 && emb == 0 {
				pairs = append(pairs, alt.from, alt.to)
			}
		}
	}
	if len(pairs) == 0 && len(mixed) == 0 {
		return text, nil, nil
	}
	_ = declined // reported by the caller via the swept count; see redactText's sweep event

	out := text
	// FAST PATH: values with no embedded occurrence anywhere. Every copy is the value, so a trie pass
	// over all of them at once is both correct and O(len(text)).
	if len(pairs) > 0 {
		out = strings.NewReplacer(pairs...).Replace(out)
	}
	// SLOW PATH: a value that occurs BOTH standalone and embedded. strings.NewReplacer cannot tell the
	// two apart — it rewrites every occurrence — so using it here would rewrite the embedded copy as
	// collateral, which is the corruption the standalone rule exists to prevent. The gate above decides
	// WHETHER to sweep a value; this decides WHICH of its occurrences.
	//
	// Kept off the fast path deliberately: this is one scan per mixed value, and in a 480-file corpus
	// the only instance was the golden fixture's own decoy. Paying O(len(text)) per mixed value is
	// acceptable when the count is ~0 and incorrectness is not.
	for _, v := range mixed {
		out = replaceStandaloneOnly(out, v, mixedRepl[v], len(v) >= embeddedSweepLen)
	}
	return out, swept, nil
}

// residualTypesReference is the per-value-scan ResidualTypes.
func residualTypesReference(written []byte, matches []detector.Match) []string {
	if len(written) == 0 || len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	asked := map[string]bool{}
	for _, m := range matches {
		// Scope must match the enforcer's exactly. A value the sweep is forbidden to remove must not
		// be counted as residue, or the artifact becomes permanently unobtainable with no override:
		// one real file's only remaining refusal was a 3-byte HIGH IP_ADDRESS of shape `#::` that the
		// sweep declines by design. minSweepLen and the standalone rule are the shared scope.
		if m.Text == "" || len(m.Text) < minSweepLen {
			continue
		}
		// Dedup by VALUE. The map below is keyed by TYPE and written only AFTER survives() returns, so
		// it suppressed nothing: one real file ran the four-spelling probe 6,924 times over 1.8MB for
		// 1,285 distinct values. Measured 406ms/op, 48.8MB, 96,940 allocs; deduped, 10.8ms and 1.5MB.
		if asked[m.Text] {
			continue
		}
		asked[m.Text] = true
		if seen[m.Type] {
			continue
		}
		if survivesReference(written, m.Text) {
			t := m.Type
			if t == "" {
				t = "UNKNOWN"
			}
			seen[t] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// survivesReference is the per-value-scan survives.
func survivesReference(written []byte, value string) bool {
	if value == "" {
		return false
	}
	// A standalone occurrence only. See occurrenceKinds: a value embedded in a longer token is a
	// different token, and treating it as residue makes the artifact permanently unobtainable for a
	// leak that is not one.
	if c, _ := occurrenceKinds(written, []byte(value)); c > 0 {
		return true
	}
	if w := utf16LE(value); len(w) > 0 {
		if c, _ := occurrenceKinds(written, w); c > 0 {
			return true
		}
	}
	if w := utf16BE(value); len(w) > 0 {
		if c, _ := occurrenceKinds(written, w); c > 0 {
			return true
		}
	}
	// XML character references. The variant set is shared with the office redactor rather than
	// re-derived, because "which escapes matter" is one decision and two copies would drift.
	for _, v := range embedded.XMLEscapeVariants(value) {
		if v != value && bytes.Contains(written, []byte(v)) {
			return true
		}
	}
	return false
}

// occurrenceKinds3 is occurrenceKinds with the embedded count split into edge (a word byte on one
// side) and interior (both sides), by the per-occurrence scan the reference is.
func occurrenceKinds3(hay, needle []byte) (standalone, edge, interior int) {
	if len(needle) == 0 || len(hay) < len(needle) {
		return 0, 0, 0
	}
	for i := 0; i+len(needle) <= len(hay); {
		j := bytes.Index(hay[i:], needle)
		if j < 0 {
			break
		}
		at := i + j
		before := at > 0 && isWordByte(hay[at-1])
		after := at+len(needle) < len(hay) && isWordByte(hay[at+len(needle)])
		switch {
		case before && after:
			interior++
		case before || after:
			edge++
		default:
			standalone++
		}
		i = at + 1
	}
	return standalone, edge, interior
}

// Survives reports whether value appears in written in any spelling this package recognises.
//
// Test-only since #1088: no redactor asks about one value without a Match, so this lives with the
// reference implementations and pins the spellings independently of ResidualTypes.
func Survives(written []byte, value string) bool { return survives(written, value) }

func survives(written []byte, value string) bool {
	if value == "" {
		return false
	}
	// A standalone occurrence only. See occurrenceKinds: a value embedded in a longer token is a
	// different token, and treating it as residue makes the artifact permanently unobtainable for a
	// leak that is not one.
	if c, _ := occurrenceKinds(written, []byte(value)); c > 0 {
		return true
	}
	if w := utf16LE(value); len(w) > 0 {
		if c, _ := occurrenceKinds(written, w); c > 0 {
			return true
		}
	}
	if w := utf16BE(value); len(w) > 0 {
		if c, _ := occurrenceKinds(written, w); c > 0 {
			return true
		}
	}
	// XML character references. The variant set is shared with the office redactor rather than
	// re-derived, because "which escapes matter" is one decision and two copies would drift.
	for _, v := range embedded.XMLEscapeVariants(value) {
		if v != value && bytes.Contains(written, []byte(v)) {
			return true
		}
	}
	return false
}

// altSpellings returns the non-literal spellings ResidualTypes recognises, each paired with the
// replacement written the same way, so a substitution cannot turn a wide leak into a narrow one.
func altSpellings(value, repl string) []spelling {
	out := make([]spelling, 0, 3)
	if le := utf16LE(value); len(le) > 0 {
		out = append(out, spelling{string(le), string(utf16LE(repl))})
	}
	if be := utf16BE(value); len(be) > 0 {
		out = append(out, spelling{string(be), string(utf16BE(repl))})
	}
	// XML character references. The replacement is escaped the same way so an escaped leak is not
	// replaced by unescaped bytes that a later escape pass would mangle.
	rv := embedded.XMLEscapeVariants(repl)
	for i, v := range embedded.XMLEscapeVariants(value) {
		if v == value {
			continue
		}
		to := repl
		if i < len(rv) {
			to = rv[i]
		}
		out = append(out, spelling{v, to})
	}
	return out
}

// occurrenceKinds counts how many times needle appears in hay STANDALONE (no word byte abutting it on
// either side) and how many times it appears EMBEDDED inside a longer token.
//
// This is the rule that both the predicate and the enforcer apply, and it exists because the repo's own
// golden corpus proves a blind substring match is not safe. The fixture reports the 11-byte
// INSURANCE_MEMBER_ID `BEEF1234567` on one line, and a separate decoy line reads
// `cache blob 0xDEADBEEF12345678 evicted`, which internal/goldencorpus/corpus.go requires to stay
// clean. The value occurs inside that hex constant. Rewriting it there corrupts data the tool was never
// asked to touch — silently, at exit 0, under every strategy — while a length floor does not help,
// because the value is far longer than any plausible floor.
//
// So: an EMBEDDED occurrence is not the reported value, it is a different token that happens to contain
// those bytes. It is neither swept nor counted as residue. A STANDALONE occurrence is the value, and it
// is both.
func occurrenceKinds(hay, needle []byte) (standalone, embedded int) {
	if len(needle) == 0 || len(hay) < len(needle) {
		return 0, 0
	}
	for i := 0; i+len(needle) <= len(hay); {
		j := bytes.Index(hay[i:], needle)
		if j < 0 {
			break
		}
		at := i + j
		before := at > 0 && isWordByte(hay[at-1])
		after := at+len(needle) < len(hay) && isWordByte(hay[at+len(needle)])
		if before || after {
			embedded++
		} else {
			standalone++
		}
		i = at + 1 // overlapping occurrences are counted, so a repeated value is not undercounted
	}
	return standalone, embedded
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"sort"
	"strings"
)

// The word of a `${NAME:-word}` expansion (#1282).
//
// The unquoted patterns (compileUnquotedPatterns) ask nothing of what stands before a key, and `:`
// is a delimiter like `=`. So in `${DB_PASSWORD:-$POSTGRES_PASSWORD}` the parameter name and its `:`
// were read as a key and a delimiter, and the operator with everything up to the next blank as the
// value: `-$POSTGRES_PASSWORD}` was reported at 100 HIGH, while `DB_PASSWORD=$POSTGRES_PASSWORD` is
// not reported at all, because a value that starts with `$` is not one. A message (`:?...`), a
// placeholder and a path passed by the value rules the same way, and a real password as the word was
// reported with the operator and the closing brace, which the mask then replaced as well, so the
// redacted copy of a script no longer parsed.
//
// Now, where a match of the unquoted or the literal patterns becomes a candidate, a match whose key
// is the parameter of an expansion is judged by the expansion's WORD instead (expansionWordCandidates):
//
//   - The key is such a parameter when `${` (or a Makefile's `$${`) stands directly before the name
//     and the `:` the pattern took as its delimiter follows the name directly (expansionKey).
//   - The word is what follows the operator (`-`, `=`, `+`, or none, Spring's `${NAME:default}`) up
//     to the `}` that closes the expansion (expansionBraces).
//   - No word is judged for `:?` (the word is an error message), or when the word is a reference and
//     nothing else, up to the closing brace: `$NAME`, `${NAME}`, `$(command)` and a backtick command
//     (commandSubstitutionEnd, backtickEnd), an inner expansion whose own word is not judged, after
//     `$${` also `$$NAME`, and `$$`, the process id. A word that is itself an expansion with a word
//     (`${A:-${B:-<pw>}}`) is judged by that inner word, whatever the inner name is. In a file whose
//     name says it is a configuration file (an environment file, YAML, properties, INI) `$$` is
//     Compose's literal dollar sign, so `${A:-$$<pw>}` is judged with the `$$` as the first two bytes
//     of the value; in a shell script, a Dockerfile and a file whose name does not say, it is the
//     process id.
//   - A word that starts with a reference and goes on (`${ENV}<pw>`, `$(hostname)<pw>`,
//     `${B:-<pw>}_dev`, a process id's `$$-$RANDOM`), and a reference with a value glued after the
//     closing brace (`${A:-$X}<pw>`), keep the patterns' reading, as before #1282: they hold bytes that
//     are not a reference, and the step does not account for them.
//   - Any other word is judged by the value rules of a plain assignment (plainValueCandidates), on
//     the line cut at the closing brace: the same value class, the same length floor, the same
//     filters, and in a configuration file or a script the same lengthening through a glued `#`, `;`
//     or `,` (#1268), which therefore never runs past the brace. When reported, the word is the
//     finding's text, so the mask covers the word alone and the copy keeps the operator and every
//     closing brace.
//
// WHERE THIS SITS, AND WHY THERE. The step runs where a pattern's match is turned into a candidate,
// before any candidate of the line is merged with another. Every later stage -- the #753 gate, the
// same-span dedupe, the value filters, the type, the ceilings, the confidence, the #1268 growth and
// the redacted span -- reads the word's own span. It cannot run later: the unquoted pattern's value
// class takes `$`, `{` and `}` after its first byte, so the match of the outer key in
// `${DB_PASSWORD:-${POSTGRES_PASSWORD:-<pw>}}` runs to the end of the line, and the inner key, which
// lies inside that match, never gets a match of its own. A rule applied after the line's candidates
// were taken (a prototype put one in processScopedCandidates) can only keep or drop the outer
// candidate, and dropping it loses the password; here the outer match is narrowed to the inner word.
//
// What it does not change: a match whose key is not such a parameter (`DB_PASSWORD=-<pw>` and
// `DB_PASSWORD=-$<pw>}` keep their reading), an expansion with no closing brace on its line, a word
// nested deeper than expansionDepthMax, and every word the step cannot account for whole, which keep
// the patterns' reading, as before.
//
// Two stated costs. The word of `:?` is a message and is never reported, so `${DB_PASSWORD:?<pw>}`
// reports nothing. And a tail glued after the closing brace of a judged word is not part of the word:
// `${DB_PASSWORD:-<8 bytes>}<tail>` reports the word, and the tail stays in the redacted copy.

// expansionDepthMax is the deepest nesting of `${A:-${B:-...}}` that expansionWordCandidates follows
// into an inner word. A deeper word keeps the patterns' reading of the outer match (reported with
// its operator and braces, as before #1282), so nesting cannot hide a value. The Compose reference
// documents two levels; eight leaves room and keeps the work per match bounded.
const expansionDepthMax = 8

// expansionBraces pairs every `${` of one line with the `}` that closes it, found in one pass on the
// first question: a `}` closes the innermost `${` still open, a `}` with none open is text, and a `{`
// without a `$` before it is text, as a shell reads `${A:-{x}y}` (the word is `{x`). Quotes are not
// read: a word judged as a value ends at a quote anyway.
type expansionBraces struct {
	done   bool
	opens  []int // the index of the `{` of each `${`, ascending
	closes []int // the index of the `}` that closes it, or -1
}

// closeOf returns the index of the `}` that closes the `${` whose `{` is at line[brace], or -1 when
// none does on this line. line must be the same on every call.
func (b *expansionBraces) closeOf(line string, brace int) int {
	if !b.done {
		b.done = true
		var open []int
		for i := 1; i < len(line); i++ {
			switch line[i] {
			case '{':
				if line[i-1] == '$' {
					open = append(open, len(b.opens))
					b.opens = append(b.opens, i)
					b.closes = append(b.closes, -1)
				}
			case '}':
				if n := len(open); n > 0 {
					b.closes[open[n-1]] = i
					open = open[:n-1]
				}
			}
		}
	}
	k := sort.SearchInts(b.opens, brace)
	if k < len(b.opens) && b.opens[k] == brace {
		return b.closes[k]
	}
	return -1
}

// expansionKey reports whether the key of m, a match of an unquoted or a literal pattern
// (`<keyword>\s*[=:]\s*(value)`), is the parameter of an expansion: `${` stands directly before the
// name, and the delimiter is a `:` that follows the name directly. The name is read back from the
// keyword over isQueryKeyByte, as the key is for a query parameter and for literalHeadOK. It returns
// the index of the `{` and of the `:`.
func expansionKey(line string, m []int) (brace, colon int, ok bool) {
	colon = m[2] - 1
	for colon > m[0] && isRegexpSpace(line[colon]) {
		colon--
	}
	if line[colon] != ':' {
		return 0, 0, false
	}
	keyStart := m[0]
	for keyStart > 0 && isQueryKeyByte(line[keyStart-1]) {
		keyStart--
	}
	if keyStart < 2 || line[keyStart-1] != '{' || line[keyStart-2] != '$' {
		return 0, 0, false
	}
	// The keyword itself: a blank before the delimiter, or a byte the patterns' case folding reads
	// as a keyword letter (`ſ`, the Kelvin sign), is no parameter name.
	for i := m[0]; i < colon; i++ {
		if !isQueryKeyByte(line[i]) {
			return 0, 0, false
		}
	}
	return keyStart - 1, colon, true
}

// isRegexpSpace reports whether b is in Go's regexp \s, [\t\n\f\r ], the blank the patterns allow
// around the delimiter.
func isRegexpSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

// isShellNameByte reports whether b may be part of the name of an inner expansion:
// [A-Za-z0-9_], and `.` for Spring's property names. A `-` ends the name, since `${B-word}` is B with
// the `-` operator.
func isShellNameByte(b byte) bool {
	return b == '_' || b == '.' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// isExpansionOperator reports whether b is the operator of an expansion with a word: `-` (use the
// word when unset), `=` (assign it), `+` (use it when set) or `?` (fail with it as the message).
func isExpansionOperator(b byte) bool {
	return b == '-' || b == '=' || b == '+' || b == '?'
}

// expansionWordState is what resolveExpansionWord found.
type expansionWordState uint8

const (
	// wordUnresolved: the step cannot account for the word whole, and the match keeps the patterns'
	// reading. The expansion is not closed on this line, the word is nested deeper than
	// expansionDepthMax, or it starts with a reference and goes on (#1282 rule 3): `${B}<v>`,
	// `$(cmd)<v>`, `${B:-<v>}_dev`, a process id's `$$-$RANDOM`.
	wordUnresolved expansionWordState = iota
	// wordNone: nothing to judge. The word is empty, a message (`:?`), or a reference and nothing
	// else: `$NAME`, `${NAME}`, `$(command)` or a backtick command closed at the end of the word, an
	// inner expansion whose own word is not judged, after `$${` also `$$NAME`, and outside a
	// configuration file `$$`.
	wordNone
	// wordValue: the word line[ws:we] is judged as a plain value.
	wordValue
)

// expansionWord is what resolveExpansionWord found for one expansion: the word line[ws:we] it is
// judged by (the expansion's own, or an inner one's), the `}` that closes the outer expansion
// (outerClose), and whether the word starts with Compose's literal `$$` (dollar).
type expansionWord struct {
	ws, we, outerClose int
	dollar             bool
	state              expansionWordState
}

// expansionScanMax bounds the bytes a command substitution or a backtick command is read for its
// end, so that a line holding many keys whose words share one long command costs its length times a
// constant. A command that does not end within it leaves its word alone (wordUnresolved), with the
// patterns' reading. The commands of real defaults are a few dozen bytes
// (`$(_readaccountconf_mutable NAME)`).
const expansionScanMax = 512

// resolveExpansionWord follows the expansion whose `{` is at line[brace] and whose name ends at the
// `:` at line[colon] to the word it is judged by: its own, or, when its word is itself an expansion
// with a word, that inner word, to at most expansionDepthMax levels. grammar says whether the file is
// a configuration file, where `$$` is Compose's literal `$`; elsewhere it is the process id.
func resolveExpansionWord(line string, braces *expansionBraces, brace, colon int, grammar unquotedValueGrammar) expansionWord {
	// `$${` is a Makefile's escaped `${`: there `$$` is the shell's `$`, so `$$NAME` is a reference.
	makeEscaped := brace >= 2 && line[brace-2] == '$'
	outerClose := braces.closeOf(line, brace)
	unresolved := expansionWord{state: wordUnresolved}
	none := expansionWord{outerClose: outerClose, state: wordNone}
	if outerClose < 0 {
		return unresolved
	}
	// What is glued after the closing brace is no part of the word, but the patterns' match read it,
	// and a key inside it got no match of its own. So the step keeps the patterns' reading when
	// another expansion or reference is glued there (`${A_PASSWORD:-<v1>}${B_PASSWORD:-<v2>}`), and,
	// for a word it would drop, when a name or value byte is (`${DB_PASSWORD:-$X}<v>`): dropping the
	// match would leave those bytes unreported. A tail that starts with other punctuation (the rest of
	// a URL, `}@db:5432/app`, a Markdown backtick) is no such case; after a judged word it stays in the
	// redacted copy, a stated cost.
	switch c := byteAt(line, outerClose+1, len(line)); {
	case c == '$':
		return unresolved
	case isNameStart(c) || c >= '0' && c <= '9':
		none = unresolved
	}
	nameEnd := colon
	for depth := 0; ; depth++ {
		we := braces.closeOf(line, brace)
		if we < 0 || depth > expansionDepthMax {
			return unresolved
		}
		var op byte
		ws := nameEnd + 1
		switch c := line[nameEnd]; {
		case c == ':':
			if ws < we && isExpansionOperator(line[ws]) {
				op = line[ws]
				ws++
			} else {
				// Spring's `${NAME:default}`. Blanks after the `:` are skipped, as the patterns'
				// `\s*` skips them after a key.
				for ws < we && (line[ws] == ' ' || line[ws] == '\t') {
					ws++
				}
			}
		case nameEnd == we:
			return none // an inner `${B}`: a reference
		case depth > 0 && isExpansionOperator(c):
			op = c // an inner `${B-word}`: the forms without a colon
		default:
			return unresolved // `${B#x}`, `${B/x/y}`, `${B[0]}`: a reference the step does not read
		}
		if op == '?' || ws >= we {
			return none // a message, or an empty word
		}
		if line[ws] == '`' {
			if e := backtickEnd(line, ws, we); e == we-1 {
				return none // a command, the whole word
			}
			return unresolved
		}
		if line[ws] != '$' {
			return expansionWord{ws: ws, we: we, outerClose: outerClose, state: wordValue}
		}
		// A word that starts with `$`: a reference, an inner expansion, a command, or Compose's literal
		// `$$`. Each is the whole word or not; what goes on after a reference keeps the patterns'
		// reading.
		inner := -1
		switch b := byteAt(line, ws+1, we); {
		case b == '{':
			inner = ws + 1
		case b == '(':
			if commandSubstitutionEnd(line, ws+1, we) == we-1 {
				return none
			}
			return unresolved
		case isNameStart(b):
			if nameRunEnd(line, ws+1, we) == we {
				return none // `$NAME`
			}
			return unresolved
		case b >= '0' && b <= '9' || b == '@' || b == '*' || b == '#' || b == '?' || b == '-' || b == '!':
			if ws+2 == we {
				return none // `$1`, `$@`, `$?`: a special parameter
			}
			return unresolved
		case b == '$' && makeEscaped:
			// After `$${`, `$$` is make's `$`: `$$NAME`, `$${...}` and `$$(...)` are the shell's.
			switch c := byteAt(line, ws+2, we); {
			case c == '{':
				inner = ws + 2
			case c == '(':
				if commandSubstitutionEnd(line, ws+2, we) == we-1 {
					return none
				}
				return unresolved
			case isNameStart(c):
				if nameRunEnd(line, ws+2, we) == we {
					return none // `$$NAME`
				}
				return unresolved
			default:
				return unresolved
			}
		case b == '$' && grammar != grammarConfigLiteral:
			// `$$` is the process id in a shell script, a Dockerfile, and any file whose name does not
			// say it is a configuration file: a script is often named `entrypoint` or
			// `docker-entrypoint`, and a `$$` there must not read as a literal.
			if ws+2 == we {
				return none
			}
			return unresolved
		case b == '$':
			// Compose's literal `$`, in the files Compose and the other configuration formats read
			// (an environment file, YAML, properties, INI): the word is a literal that starts with a `$`.
			return expansionWord{ws: ws, we: we, outerClose: outerClose, dollar: true, state: wordValue}
		default:
			return unresolved // a `$` the step does not read
		}
		// An inner expansion: judged by its own word only when it is the whole word. `${B}x` and
		// `${B:-<v>}_dev` are a reference followed by more.
		if braces.closeOf(line, inner) != we-1 {
			return unresolved
		}
		ne := inner + 1
		if c := byteAt(line, ne, we); c == '!' || c == '#' {
			// `${!B}` (indirect) and `${#B}` (length): a reference when the name runs to the brace.
			if e := nameRunEnd(line, ne+1, we); e > ne+1 && e == we-1 {
				return none
			}
			return unresolved
		}
		for ne < we && isShellNameByte(line[ne]) {
			ne++
		}
		if ne == inner+1 {
			return unresolved
		}
		brace, nameEnd = inner, ne
	}
}

// byteAt returns line[i] when i < end, and 0 otherwise.
func byteAt(line string, i, end int) byte {
	if i < end {
		return line[i]
	}
	return 0
}

// isNameStart reports whether b may start a shell variable name: [A-Za-z_].
func isNameStart(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// nameRunEnd returns the end of the run of shell name bytes ([A-Za-z0-9_]) that starts at line[i],
// within line[:end].
func nameRunEnd(line string, i, end int) int {
	for i < end {
		if b := line[i]; b != '_' && (b < '0' || b > '9') && (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') {
			break
		}
		i++
	}
	return i
}

// commandSubstitutionEnd returns the index of the `)` that closes the command substitution whose
// `(` is at line[open], read within line[:end] and at most expansionScanMax bytes, or -1. It reads
// the command as a shell does for this question: a `(` opens and a `)` closes a level, a backslash
// escapes the next byte, and a single-quoted, a double-quoted or a backtick string is passed over
// whole (a `\` escapes inside the double-quoted and the backtick one), so the blank of
// `$(_readaccountconf_mutable NAME)` and the quotes of `$(< "$FILE")` are read as part of the
// command. A string or a level that does not close within the bound gives -1: the caller then leaves
// the word alone.
func commandSubstitutionEnd(line string, open, end int) int {
	limit := min(end, open+expansionScanMax)
	depth := 0
	for i := open; i < limit; i++ {
		switch line[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		case '\\':
			i++
		case '\'':
			j := strings.IndexByte(line[i+1:limit], '\'')
			if j < 0 {
				return -1
			}
			i += j + 1
		case '"', '`':
			j := quotedEnd(line, i, limit)
			if j < 0 {
				return -1
			}
			i = j
		}
	}
	return -1
}

// quotedEnd returns the index of the quote that closes the double-quoted or backtick string whose
// opening quote is at line[open], within line[:limit], with a `\` escaping the next byte, or -1.
func quotedEnd(line string, open, limit int) int {
	q := line[open]
	for i := open + 1; i < limit; i++ {
		switch line[i] {
		case '\\':
			i++
		case q:
			return i
		}
	}
	return -1
}

// backtickEnd returns the index of the backtick that closes the command whose opening backtick is at
// line[open], within line[:end] and at most expansionScanMax bytes, or -1.
func backtickEnd(line string, open, end int) int {
	return quotedEnd(line, open, min(end, open+expansionScanMax))
}

// expansionWordCandidates is #1282's step for one match m of an unquoted or a literal pattern. When
// m's key is the parameter of an expansion (expansionKey) whose word resolveExpansionWord accounts
// for, it returns the candidates of that word, judged as a plain value (plainValueCandidates), and
// true: none for a reference, a command, a message or a word the value rules reject. Otherwise it
// returns false, and m is read as the patterns read it.
func expansionWordCandidates(line string, m []int, grammar unquotedValueGrammar, braces *expansionBraces) ([]candidate, bool) {
	brace, colon, ok := expansionKey(line, m)
	if !ok {
		return nil, false
	}
	w := resolveExpansionWord(line, braces, brace, colon, grammar)
	switch w.state {
	case wordUnresolved:
		return nil, false
	case wordNone:
		return nil, true
	}
	return plainValueCandidates(line[:w.we], w.ws, grammar, w.dollar), true
}

// expansionListRegion is #1282's step for the list-tail walk (findListTailSecrets), for one match m
// of the unquoted patterns. When m's key is the parameter of an expansion whose word resolves, it
// returns ok and the word's own list: the line cut at the word's closing brace, with the index the
// word starts at (a word holding a list, `${API_KEYS:-<v1>,<v2>}`, is walked as `API_KEYS=<v1>,<v2>`
// is, and its last member stops at the brace), or "" for a word that is not judged (a reference, a
// command, a message), which has no list. outerClose is the `}` that closes the expansion: what the
// match reads after it is walked as the patterns' reading walks it. Otherwise ok is false, and the
// walk reads the line as before.
func expansionListRegion(line string, m []int, grammar unquotedValueGrammar, braces *expansionBraces) (region string, start, outerClose int, ok bool) {
	brace, colon, isKey := expansionKey(line, m)
	if !isKey {
		return "", 0, 0, false
	}
	w := resolveExpansionWord(line, braces, brace, colon, grammar)
	switch w.state {
	case wordUnresolved:
		return "", 0, 0, false
	case wordNone:
		return "", 0, w.outerClose, true
	}
	return line[:w.we], w.ws, w.outerClose, true
}

// plainValueCandidates returns the candidates a plain assignment gets for a value that starts at
// line[start] and that line ends: what keywordCandidatesFor takes from a match of the unquoted
// patterns, and from a match of the literal patterns (#1268), for `KEY=<value>`. The caller cuts line
// at the closing brace of the expansion, so neither the value nor its lengthening runs past it.
// dollar takes Compose's `$$` as the value's first two bytes, where the value class takes no `$`.
func plainValueCandidates(line string, start int, grammar unquotedValueGrammar, dollar bool) []candidate {
	end := start
	switch {
	case dollar:
		end = start + 2
	case start < len(line) && isUnquotedValueFirstByte(line[start]):
		end = start + 1
	default:
		return nil
	}
	for end < len(line) && isUnquotedValueByte(line[end]) {
		end++
	}
	// The unquoted patterns' case: a run of at least minUnquotedValue bytes of their value class, cut
	// at an escaped line break (#932). The same branches as the unquoted loop of keywordCandidatesFor.
	if end-start >= minUnquotedValue {
		cut := escapedBreakCut(line, start, end)
		if cut-start < minUnquotedValue {
			return nil
		}
		head := line[start:cut]
		grown := literalValueSpanEnd(line, start, cut, grammar)
		switch {
		case plausibleUnquotedSecret(head):
			c := candidate{text: head, start: start, end: cut, gateable: true, literalDollar: dollar}
			if grown != cut && plausibleUnquotedSecret(line[start:grown]) {
				c.grownEnd = grown
			}
			return []candidate{c}
		case grown != cut:
			if whole := line[start:grown]; plausibleUnquotedSecret(whole) && !gluedPiecesArePlain(whole) {
				return []candidate{{text: whole, start: start, end: grown, gateable: true, extra: true, literalDollar: dollar}}
			}
		}
		return nil
	}
	// The literal patterns' case (#1268): a value whose first eight bytes hold a `#`, `;` or `,` glued
	// to more of it, in a file whose unquoted right-hand side is a literal, judged whole. The same
	// filters as their loop in keywordCandidatesFor. Their two windows (literalWindow and
	// eighthByteWindow) together take any eight bytes with no blank and no quote after a first byte of
	// the value class, and a value that grows to eight bytes or more holds none in its first eight, so
	// the windows need no test of their own here. TestIssue1282WordIsJudgedAsItsPlainForm holds the
	// word to the plain form at every position of #1268's position table.
	if grammar == grammarCutAtSeparator || dollar || end >= len(line) || !isValueGlue(line[end]) {
		return nil
	}
	glue := end
	if strings.ContainsAny(line[start:glue], "{}()[]<>$") || escapedBreakCut(line, start, glue) != glue {
		return nil
	}
	e := literalValueSpanEnd(line, start, glue, grammar)
	if value := line[start:e]; e-start >= minUnquotedValue && plausibleUnquotedSecret(value) && !gluedPiecesArePlain(value) {
		return []candidate{{text: value, start: start, end: e, gateable: true, extra: true}}
	}
	return nil
}

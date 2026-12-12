// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"path/filepath"
	"regexp"
	"strings"
)

// An unquoted value that holds `#`, `;` or `,` (#1268).
//
// The unquoted patterns (compileUnquotedPatterns) take a value of [^\s"';,#] bytes, so the value
// ends at the first `#`, `;` or `,` wherever it stands. That is right in program text, where a
// `,` or `;` ends the expression (`token: abc12345,` in an object, `password = abc12345;` in a
// statement), and after white space, where a `#` starts a comment. In a file whose grammar takes
// an unquoted right-hand side as a literal it cuts a password in two:
//
//	DB_PASSWORD=Wq7#rT2mLz9vKx4pB     nothing reported: fewer than 8 bytes before the `#`
//	DB_PASSWORD=Wq7rT2mLz9#vKx4pB     `Wq7rT2mLz9` reported, and the redacted copy kept `#vKx4pB`
//
// Docker Compose's .env syntax says an inline comment on an unquoted value must be preceded by a
// space (`VAR=VAL# not a comment` is `VAL# not a comment`), YAML 1.2.2 section 6.6 says the same of
// every comment, and a Java .properties file, a shell word and a Dockerfile ENV value treat a `#`
// with no space before it as an ordinary byte. So in those files the value runs on through a `#`,
// `;` or `,` that is glued to more value bytes, under the rules of literalValueEnd.
//
// The rules are chosen by the file's name (unquotedValueGrammarFor), never by the value, and they
// only ever lengthen a value the patterns found, or add one they could not find because its first
// eight bytes held one of the three. Every other file -- program text, JSON, markup, and any input
// whose type is not known -- keeps the value exactly as the patterns capture it, so its findings,
// their text and their suppression hashes are unchanged.

// unquotedValueGrammar says how an unquoted value ends at a `#`, `;` or `,` glued to more value bytes.
type unquotedValueGrammar uint8

const (
	// grammarCutAtSeparator ends the value at the first `#`, `;` or `,`, as the patterns do. It is
	// the zero value and the grammar of every file not listed in unquotedValueGrammarFor: program
	// text (in Python, Ruby, Perl, R, TOML, git config and Makefiles a `#` starts a comment wherever
	// it stands, and in JavaScript it is a private-name sigil), JSON, markup, prose and untyped input.
	grammarCutAtSeparator unquotedValueGrammar = iota
	// grammarConfigLiteral is a configuration file whose unquoted right-hand side is a literal: an
	// environment file, Java properties, an INI-style file and YAML. A glued `#`, `;` or `,` is part
	// of the value.
	grammarConfigLiteral
	// grammarShellWord is a shell script or a Dockerfile. A glued `#` or `,` is part of a shell word,
	// but a `;` ends the command even with no space around it (`TOKEN=<v>;echo done`), so it still
	// ends the value.
	grammarShellWord
)

func (g unquotedValueGrammar) String() string {
	switch g {
	case grammarConfigLiteral:
		return "config"
	case grammarShellWord:
		return "shell"
	}
	return "cut"
}

// unquotedValueGrammarFor maps a file name to the grammar its unquoted values are read with. Like
// sourceLanguageFor it reads only the name, which is originalPath on every channel, so
// `--stdin-name app.env` reads like a file called app.env and an input with no name keeps the cut.
func unquotedValueGrammarFor(originalPath string) unquotedValueGrammar {
	base := strings.ToLower(originalPath)
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	ext := filepath.Ext(base)
	switch ext {
	case ".env", ".properties", ".ini", ".cfg", ".conf", ".cnf", ".yaml", ".yml":
		return grammarConfigLiteral
	case ".sh", ".bash", ".zsh", ".ksh", ".dockerfile", ".containerfile":
		return grammarShellWord
	}
	// Names with no extension of their own, or one that only says which variant they are:
	// `.env`, `.env.local`, `.envrc`, `Dockerfile`, `Dockerfile.dev`, `Containerfile`. A variant
	// suffix that names a program or data format (`.env.js`, `Dockerfile.json`) keeps that format's
	// grammar.
	if notAVariantSuffix[ext] {
		return grammarCutAtSeparator
	}
	switch {
	case base == ".env" || base == ".envrc" || strings.HasPrefix(base, ".env."):
		return grammarConfigLiteral
	case base == "dockerfile" || base == "containerfile" ||
		strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, "containerfile."):
		return grammarShellWord
	}
	return grammarCutAtSeparator
}

// notAVariantSuffix are extensions that name a program, data or document format. `.env.js` is
// JavaScript, not an environment file with a `.js` variant.
var notAVariantSuffix = map[string]bool{
	".py": true, ".pyi": true, ".pyw": true, ".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true, ".go": true, ".tf": true, ".tfvars": true,
	".hcl": true, ".json": true, ".jsonc": true, ".json5": true, ".jsonl": true, ".toml": true,
	".html": true, ".htm": true, ".xml": true, ".md": true, ".txt": true, ".java": true, ".kt": true,
	".rb": true, ".php": true, ".cs": true, ".c": true, ".h": true, ".cpp": true, ".rs": true,
	".swift": true, ".scala": true, ".sql": true, ".pl": true, ".r": true,
}

// isValueGlue reports whether b is one of the three bytes the unquoted value class stops at that
// can still be part of the value: `#`, `;` or `,`.
func isValueGlue(b byte) bool {
	return b == '#' || b == ';' || b == ','
}

// literalValueEnd returns where an unquoted value that starts at line[start] really ends, given
// that the patterns' value class stopped at line[end]. Under grammarCutAtSeparator that is end.
// Otherwise the value runs on through each `#`, `;` or `,` at line[end] that is glued to another
// value byte (isUnquotedValueByte), over the run of value bytes after it, and stops at the first
// one that is not glued (white space, a quote, the end of the line or another of the three after
// it) or that the rules below keep as a separator:
//
//   - A `#` never separates: with no space before it, it is not a comment in these formats.
//   - A `;` separates in a shell script or a Dockerfile, where it ends the command.
//   - A `;` or `,` separates when what follows opens the next pair: `key=`, `key:` or `--flag=`
//     (startsListAssignment), or a connection-string key holding spaces (`;Initial Catalog=`). So
//     `Server=db;Password=<v>;Database=x` and `user=x,password=<v>,host=y` keep their value.
//   - A `;` or `,` separates when what follows could not start a value (isUnquotedValueFirstByte):
//     a `$NAME` or `${NAME}` reference, a `<placeholder>`, or a bracketed `(...)`, `[...]` or
//     `{...}`. That is a list member of its own kind, as the list-tail walk reads it.
//   - A `;` or `,` separates a list of credentials: when the value so far could be reported on its
//     own and so could an element after the separator, in the same run of value bytes
//     (listMemberValue, the filter the list-tail walk reports a member with). So
//     `KEY=<v1>,<v2>` and `KEY=<v1>,PLACEHOLDER,<v2>` report <v1> and <v2> as before
//     (findListTailSecrets), while `KEY=<v>,ab` and `KEY=ab,<v>` are one value: `ab` is no
//     credential of its own, and it was either left in a redacted copy or hid the whole value.
//
// Linear in the line: the value never grows past literalValueMax bytes from its start, so every
// head on a line costs at most that much however many heads share one run of value bytes
// (`pwd=<v>#x/pwd=<v>#x/...`), the key test reads a bounded prefix, and the elements after the first
// `;` or `,` are judged once per head, within the same bound (lastListMember).
func literalValueEnd(line string, start, end int, g unquotedValueGrammar) int {
	if g == grammarCutAtSeparator {
		return end
	}
	limit := min(len(line), start+literalValueMax)
	lastMember := -2 // not computed yet
	for end+1 < limit && isValueGlue(line[end]) && isUnquotedValueByte(line[end+1]) {
		sep, next := line[end], end+1
		stop := next + 1
		for stop < limit && isUnquotedValueByte(line[stop]) {
			stop++
		}
		if stop == limit && limit < len(line) && isUnquotedValueByte(line[limit]) {
			break // the run goes on past the bound: keep what was taken, as before #1268
		}
		if sep != '#' {
			if sep == ';' && g == grammarShellWord {
				break
			}
			if !isUnquotedValueFirstByte(line[next]) || startsListAssignment(line, next) || startsSpacedKey(line, next) {
				break
			}
			if listMemberValue(line[start:end]) {
				if lastMember == -2 {
					lastMember = lastListMember(line[:limit], end)
				}
				if lastMember >= next {
					break
				}
			}
		}
		end = stop
	}
	return end
}

// lastListMember returns the start of the last element after the separator line[sep] that the
// list-tail walk would report (appendListTail), or -1. It walks as that walk does on a run with no
// white space or quote in it: an element is the run of value bytes after a `;` or `,`, and the walk
// stops at an element the head could not start with or that opens the next pair, and at any byte
// after an element that is not a `;` or `,`. So a member it counts is one that is reported on its
// own, and a value is never kept short for a member nothing reports.
func lastListMember(line string, sep int) int {
	last := -1
	for sep < len(line) && (line[sep] == ';' || line[sep] == ',') {
		elem := sep + 1
		if elem >= len(line) || !isUnquotedValueFirstByte(line[elem]) || startsListAssignment(line, elem) {
			break
		}
		i := elem + 1
		for i < len(line) && isUnquotedValueByte(line[i]) {
			i++
		}
		if listMemberValue(line[elem:i]) {
			last = elem
		}
		sep = i
	}
	return last
}

// literalValueSpanEnd is literalValueEnd for a value whose head ends at headEnd, with the run it
// adds cut at an escaped line break that starts the next record (escapedBreakCut, #932) and never
// ending on a `#`, `;` or `,`. It never returns less than headEnd, so the head the patterns took
// is kept whatever follows it; under grammarCutAtSeparator it returns headEnd.
func literalValueSpanEnd(line string, start, headEnd int, g unquotedValueGrammar) int {
	end := literalValueEnd(line, start, headEnd, g)
	if end == headEnd {
		return end
	}
	end = escapedBreakCut(line, headEnd, end)
	for end > headEnd && isValueGlue(line[end-1]) {
		end--
	}
	return end
}

// literalValueMax is the longest value, in bytes from its start, that literalValueEnd lengthens a
// value to. It is what keeps a line linear when many heads share one run of value bytes.
// shortcut: a glued value longer than this keeps the part before the `#`, `;` or `,` that would
// cross it, as before #1268; upgrade if a longer one is measured. Passwords and API keys are a few
// dozen bytes; the longest values this pass reports (JWTs, joined certificates) carry none of the
// three bytes.
const literalValueMax = 512

// listMemberValue reports whether v would be reported as a member of a list on its own: the filter
// appendTailMember applies.
func listMemberValue(v string) bool {
	return len(v) >= 8 && plausibleUnquotedSecret(v) && !shoutySentinel.MatchString(v)
}

// spacedKey is a connection-string key that holds a space, and its `=`: `Initial Catalog=`,
// `User Id=`, `Persist Security Info=`. startsListAssignment reads only identifier-shaped keys.
var spacedKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*(?: [A-Za-z_][A-Za-z0-9_.-]*)+=`)

// spacedKeyMax bounds the bytes startsSpacedKey reads, so a value holding many separators costs its
// own length times a constant.
const spacedKeyMax = 64

// startsSpacedKey reports whether line[i:] opens a connection-string pair whose key holds a space.
func startsSpacedKey(line string, i int) bool {
	return spacedKey.MatchString(line[i:min(len(line), i+spacedKeyMax)])
}

// gluedPiecesArePlain reports whether every piece of v between its `#`, `;` and `,` bytes is plain:
// a word (letters only, all lower case, all upper case, or sentence case) or a piece with no letter
// at all (a number, a version, a date). Such a value is a list, a comment or prose glued together --
// `admin,user,guest`, `read,write`, `value#comment`, `1.2.3,4.5.6` -- not a credential, which
// carries mixed case or a digit in at least one piece. It is asked only of a value that holds one of
// the three bytes, which no value reported before #1268 did, so it removes no existing finding.
// The stated cost: a passphrase of plain words joined by `#`, `;` or `,` is not reported, as before.
func gluedPiecesArePlain(v string) bool {
	plain := true
	for piece := range strings.FieldsFuncSeq(v, func(r rune) bool { return r == '#' || r == ';' || r == ',' }) {
		if !isPlainPiece(piece) {
			plain = false
			break
		}
	}
	return plain
}

// isPlainPiece reports whether p is an ASCII word in one case (or sentence case), or holds no ASCII
// letter.
func isPlainPiece(p string) bool {
	var lower, upper, other, letters int
	for i := 0; i < len(p); i++ {
		switch b := p[i]; {
		case b >= 'a' && b <= 'z':
			lower++
			letters++
		case b >= 'A' && b <= 'Z':
			upper++
			letters++
		default:
			other++
		}
	}
	switch {
	case letters == 0:
		return true
	case letters == 1 && (p[0] == 'v' || p[0] == 'V') && len(p) > 1:
		return true // a version: v1.2.3
	case other > 0:
		return false
	case upper == 0 || lower == 0:
		return true
	}
	return upper == 1 && p[0] >= 'A' && p[0] <= 'Z'
}

// compileLiteralUnquotedPatterns builds, per keyword of secretAssignmentKeywords, the unquoted
// assignment pattern with a value that may also hold a `#`, `;` or `,` followed by a value byte.
// keywordCandidates runs them only under grammarConfigLiteral and grammarShellWord, on a line that
// holds one of the three, and takes from them only a value whose first eight bytes hold one: the
// value the unquoted patterns cannot match at all (`DB_PASSWORD=Wq7#rT2mLz9vKx4pB`). A value whose
// first eight bytes hold none is the unquoted patterns' own, lengthened by literalValueEnd there.
//
// The value is exactly eight bytes: the unquoted patterns' first-byte class, so `$VAR`, `${VAR}`,
// `<placeholder>`, `(call)` and `[list]` stay what they were and a `#`, `;` or `,` straight after the
// delimiter still is no value; then six bytes that are not white space or a quote; then a value
// byte. keywordCandidatesFor finds where the value really ends (literalValueSpanEnd). Taking no more
// than eight bytes means a match consumes at most the start of the next assignment glued to it, so
// FindAll still finds the next one, and the shortest match is the unquoted patterns'.
func compileLiteralUnquotedPatterns() []*regexp.Regexp {
	patterns := make([]*regexp.Regexp, 0, len(secretAssignmentKeywords))
	for _, keyword := range secretAssignmentKeywords {
		patterns = append(patterns, regexp.MustCompile(
			`(?i)`+keyword+`\s*[=:]\s*([^\s"\';,#<${(\[][^\s"\']{6}[^\s"\';,#])`,
		))
	}
	return patterns
}

// literalHeadOK reports whether a literalUnquotedPatterns match whose key starts at line[keyStart]
// and whose value line[start:headEnd] runs up to its first `#`, `;` or `,` is an assignment of a
// literal. It is not when the key is the name inside a `${NAME:-default}` expansion, or when the
// head holds a bracket, a brace, an angle bracket or a `$`: `${OLD_SECRET:-x},<v>` is a reference
// with a default and then a list member, not one value. The unquoted patterns never matched such a
// head (it is shorter than eight bytes), so this keeps it as it was.
func literalHeadOK(line string, keyStart, start, headEnd int) bool {
	if keyStart >= 2 && line[keyStart-2] == '$' && line[keyStart-1] == '{' {
		return false
	}
	return !strings.ContainsAny(line[start:headEnd], "{}()[]<>$")
}

// lineHasValueGlue reports whether line holds a `#`, `;` or `,`, the bytes without which the
// literal patterns find nothing the unquoted ones do not.
func lineHasValueGlue(line string) bool {
	return strings.ContainsAny(line, "#;,")
}

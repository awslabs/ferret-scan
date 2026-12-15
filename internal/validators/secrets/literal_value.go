// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/context"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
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
// The rules are chosen by the file's name (unquotedValueGrammarFor), never by the value. Every
// other file -- program text, JSON, markup, and any input whose type is not known -- keeps the value
// exactly as the patterns capture it, so its findings, their text and their suppression hashes are
// unchanged.
//
// THE VERDICT STAYS THE HEAD'S. In such a file a value can only grow, in two ways:
//
//   - A head the patterns matched (`Wq7rT2mLz9` above) is judged exactly as under the cut: its
//     type, its filters, its ceilings, its confidence and its arbitration against the line's other
//     paths are all decided on the head's own bytes and span. Only afterwards does a generic finding
//     whose value runs on report the whole value, with its text, columns and redacted span grown
//     (growLiteralValues), at the head's confidence or the whole value's when that is higher and
//     the head carries no judgement of what it is (grownConfidence). A head the cut drops stays
//     dropped; a head another path types (a GitHub, Stripe or Slack token, a JWT, the AWS secret
//     key path) keeps its span, and the glued tail stays in the redacted copy, as under the cut,
//     because such a token has a fixed grammar and the tail is not part of it.
//   - A value the cut has no verdict on -- glued in its first eight bytes, or whose part before
//     the first glued byte is no candidate of its own (a word, digits) -- is judged whole, apart from
//     the line's other candidates, and added only where it overlaps no reported finding
//     (appendLiteralValues).
//
// So a finding the cut reports is still reported, at the same start, with the same type and a
// confidence that is not lower, and no value is reported twice. A grown finding is also not grown
// over another reported finding: two keys in one run (`pwd=<v1>#x/pwd=<v2>`) keep the cut.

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
// Otherwise the value runs on through each run of `#`, `;` and `,` at line[end] -- one byte, or
// several (`#;`, `,,`) -- that is glued to another value byte (isUnquotedValueByte), over the run of
// value bytes after it, and stops at the first run that is not glued (white space, a quote or the end
// of the line after it) or that the rules below keep as a separator:
//
//   - A `#` never separates: with no space before it, it is not a comment in these formats.
//   - A `;` separates in a shell script or a Dockerfile, where it ends the command.
//   - A `;` or `,` separates when what follows opens the next pair: `key=`, `key:` or `--flag=`
//     (startsListAssignment), or a connection-string key holding spaces (`;Initial Catalog=`). So
//     `Server=db;Password=<v>;Database=x` and `user=x,password=<v>,host=y` keep their value.
//   - A `;` or `,` separates when what follows could not start a value (isUnquotedValueFirstByte):
//     a `$NAME` or `${NAME}` reference, a `<placeholder>`, or a bracketed `(...)`, `[...]` or
//     `{...}`. That is a list member of its own kind, as the list-tail walk reads it.
//   - A `;` or `,` separates a list of credentials where the list-tail walk reports the next one:
//     right after a head the unquoted patterns matched, when the run is only `;` and `,` bytes, the
//     head could be reported on its own and so could an element after the run (listMemberValue, the
//     filter the walk reports a member with; findListTailSecrets starts at such a head). So
//     `KEY=<v1>,<v2>`, `KEY=<v1>,,<v2>` and `KEY=<v1>,PLACEHOLDER,<v2>` report <v1> and <v2> as
//     before, while `KEY=<v>,ab` and `KEY=ab,<v>` are one value: `ab` is no credential of its own,
//     and it was either left in a redacted copy or hid the whole value. Anywhere else, after a glued
//     `#` or within a value the patterns did not see whole (`KEY=<v1>#x,<v2>`, `KEY=Ab#<v1>,<v2>`),
//     nothing reports the next element, so the value runs on over it rather than leave it in the
//     copy.
//
// Linear in the line: the value never grows past literalValueMax bytes from its start, so every
// head on a line costs at most that much however many heads share one run of value bytes
// (`pwd=<v>#x/pwd=<v>#x/...`), the key test reads a bounded prefix, and the elements after the head
// are judged once per head, within the same bound (lastListMember).
func literalValueEnd(line string, start, end int, g unquotedValueGrammar) int {
	if g == grammarCutAtSeparator {
		return end
	}
	limit := min(len(line), start+literalValueMax)
	headEnd := end
	for end < limit && isValueGlue(line[end]) {
		next := end + 1 // the first byte after the run of glue bytes
		for next < limit && isValueGlue(line[next]) {
			next++
		}
		if next >= limit || !isUnquotedValueByte(line[next]) {
			break
		}
		stop := next + 1
		for stop < limit && isUnquotedValueByte(line[stop]) {
			stop++
		}
		if stop == limit && limit < len(line) && isUnquotedValueByte(line[limit]) {
			break // the run goes on past the bound: keep what was taken, as before #1268
		}
		if run := line[end:next]; strings.ContainsAny(run, ";,") {
			if g == grammarShellWord && strings.IndexByte(run, ';') >= 0 {
				break
			}
			if !isUnquotedValueFirstByte(line[next]) || startsListAssignment(line, next) || startsSpacedKey(line, next) {
				break
			}
			// The list rule, at the head only. lastListMember finds no member after a run that starts
			// with a `#` or holds one, as the list-tail walk does not start or ends there.
			if end == headEnd && listMemberValue(line[start:end]) && lastListMember(line[:limit], end) >= next {
				break
			}
		}
		end = stop
	}
	return end
}

// lastListMember returns the start of the last element after the separator line[sep] that the
// list-tail walk would report (appendListTail), or -1. It walks as that walk does on a run with no
// white space or quote in it: an element is the run of value bytes after a `;` or `,`, an empty
// element (`,,`) is a hole it passes over, and the walk stops at an element the head could not start
// with or that opens the next pair, and at any byte after an element that is not a `;` or `,`. So a
// member it counts is one that is reported on its own, and a value is never kept short for a member
// nothing reports.
func lastListMember(line string, sep int) int {
	last := -1
	for sep < len(line) && (line[sep] == ';' || line[sep] == ',') {
		elem := sep + 1
		if elem < len(line) && (line[elem] == ';' || line[elem] == ',') {
			sep = elem // an empty element
			continue
		}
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
// a word (letters only, all lower case, all upper case, or sentence case), such a word followed by a
// number when the piece is shorter than minUnquotedValue, or a piece with no letter at all (a
// number, a version, a date). Such a value is a list, a comment or prose glued together --
// `admin,user,guest`, `read,write`, `value#comment`, `1.2.3,4.5.6`, `sha256,pbkdf2,bcrypt`,
// `Bearer,Basic,Digest2` -- not a credential, which carries mixed case, a symbol or a digit inside a
// piece, or a piece the cut would report on its own (`Summer2024`). It is asked only of a value the
// cut has no verdict on, so it removes no existing finding. The stated cost: a password whose every
// piece is a word, or a short word with a number (`Pass1#Word2`), is not reported, as before.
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

// isPlainPiece reports whether p holds no ASCII letter, is a version (`v1.2.3`), is a plain word
// (isPlainWord), or is a plain word followed by digits and shorter than minUnquotedValue: an
// identifier such as `sha256`, `scope1`, `oauth2` or `Digest2`. A word with a number of
// minUnquotedValue bytes or more (`Summer2024`, `test1234`) is the shape of a password the cut
// reports on its own, so it is not plain.
func isPlainPiece(p string) bool {
	letters := 0
	for i := 0; i < len(p); i++ {
		if b := p[i]; b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' {
			letters++
		}
	}
	switch {
	case letters == 0:
		return true
	case letters == 1 && (p[0] == 'v' || p[0] == 'V') && len(p) > 1:
		return true // a version: v1.2.3
	}
	word := strings.TrimRight(p, "0123456789")
	if len(word) < len(p) && len(p) >= minUnquotedValue {
		return false
	}
	return isPlainWord(word)
}

// isPlainWord reports whether w is ASCII letters only, all lower case, all upper case, or sentence
// case (one upper-case letter first, lower case after it).
func isPlainWord(w string) bool {
	var lower, upper int
	for i := 0; i < len(w); i++ {
		switch b := w[i]; {
		case b >= 'a' && b <= 'z':
			lower++
		case b >= 'A' && b <= 'Z':
			upper++
		default:
			return false
		}
	}
	return upper == 0 || lower == 0 || upper == 1 && w[0] >= 'A' && w[0] <= 'Z'
}

// minUnquotedValue is the shortest value the unquoted patterns report: a first byte and seven more.
const minUnquotedValue = 8

// compileLiteralUnquotedPatterns builds, per keyword of secretAssignmentKeywords, the unquoted
// assignment pattern with a value that may also hold a `#`, `;` or `,` followed by a value byte.
// keywordCandidates runs them only under grammarConfigLiteral and grammarShellWord, on a line that
// holds one of the three, and takes from them only a value whose first eight bytes hold one: the
// value the unquoted patterns cannot match at all (`DB_PASSWORD=Wq7#rT2mLz9vKx4pB`). A value whose
// first eight bytes hold none is the unquoted patterns' own, lengthened by literalValueEnd there.
//
// The value is exactly eight bytes: the unquoted patterns' first-byte class, so `$VAR`, `${VAR}`,
// `<placeholder>`, `(call)` and `[list]` stay what they were and a `#`, `;` or `,` straight after the
// delimiter still is no value; then six bytes that are not white space or a quote; then an eighth
// byte. keywordCandidatesFor finds where the value really ends (literalValueSpanEnd). Taking no more
// than eight bytes means a match consumes at most the start of the next assignment glued to it, so
// FindAll still finds the next one, and the shortest match is the unquoted patterns'.
//
// Two windows per keyword, run as separate patterns: literalWindow, whose eighth byte is a value
// byte, and eighthByteWindow, whose eighth byte is a `#`, `;` or `,` (#1268, round 3: a value glued
// exactly at its eighth byte, `DB_PASSWORD=Hn4vQ8z#Lp2Xk7mRt`, was matched by neither these nor the
// unquoted patterns). One window that took either eighth byte would match at more keys and, by
// consuming the eight bytes there, skip a later key of the same stem that starts inside them
// (`pwd=a;pwd=b#<v>`), which literalWindow finds. As separate patterns each keeps its own scan: what
// literalWindow finds is unchanged, and eighthByteWindow only adds. Its match ends at the glued byte
// itself, so an assignment glued after it (`A_PASSWORD=Hn4vQ8z;B_PASSWORD=<v>`) starts where the scan
// goes on.
func compileLiteralUnquotedPatterns() []*regexp.Regexp {
	patterns := make([]*regexp.Regexp, 0, 2*len(secretAssignmentKeywords))
	for _, window := range []string{literalWindow, eighthByteWindow} {
		for _, keyword := range secretAssignmentKeywords {
			patterns = append(patterns, regexp.MustCompile(`(?i)`+keyword+`\s*[=:]\s*(`+window+`)`))
		}
	}
	return patterns
}

// The two eight-byte value windows of compileLiteralUnquotedPatterns. They differ in the eighth byte
// only: a value byte, or one of the three.
const (
	literalWindow    = `[^\s"\';,#<${(\[][^\s"\']{6}[^\s"\';,#]`
	eighthByteWindow = `[^\s"\';,#<${(\[][^\s"\']{6}[;,#]`
)

// literalHeadOK reports whether a literalUnquotedPatterns match whose key starts at line[keyStart]
// and whose value line[start:headEnd] runs up to its first `#`, `;` or `,` is an assignment of a
// literal. It is not when the key is the name inside a `${NAME:-default}` expansion, or when the
// head holds a bracket, a brace, an angle bracket or a `$`: `${OLD_SECRET:-x},<v>` is a reference
// with a default and then a list member, not one value. The unquoted patterns never matched such a
// head (it is shorter than eight bytes), so this keeps it as it was. A key followed by its `:` in an
// expansion that closes on the line does not get here: its word is judged first (#1282,
// expansionWordCandidates).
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

// grownConfidence is the confidence a generic head whose value runs on to whole is reported at:
// head, the confidence its own scoring gave it, raised to the whole value's when that is higher.
//
// The whole value scores higher when the head scored low only for being a short piece of low
// entropy (`Tr0ub4dor` 75, `Tr0ub4dor;3xyzQ` 100). It scores lower when the glued tail is
// repetitive or long (`<v>#----`, `<v>#` and 90 bytes: entropy under 3.0, or over 100 bytes), and
// then the head's confidence stands: a tail never lowers a verdict. Never above the head's ceiling
// or the whole value's own (valueCeiling), and not raised at all when scoring lowered the head for
// what it is (headJudgedItself): a glued tail must not lift a verdict on what the value is.
func (v *Validator) grownConfidence(whole string, head, headCeiling float64, headChecks map[string]bool, content, line string, candKw lineKeywordState, insights context.ContextInsights, isShellScript bool, envType string, cand scopedCandidate, docAdj, formBoost float64) float64 {
	if headJudgedItself(headChecks) {
		return head
	}
	conf, _, wholeChecks := v.calculateEnhancedConfidenceWithCacheAndEnvAndLine(whole, content, line, candKw, insights, isShellScript, envType, cand.structural, docAdj, formBoost)
	if c := v.valueCeiling(genericSecretType, whole, line, candKw, cand, wholeChecks); c > 0 && conf > c {
		conf = c
	}
	if headCeiling > 0 && conf > headCeiling {
		conf = headCeiling
	}
	return max(head, conf)
}

// headJudgedItself reports whether scoring lowered a head's confidence for what it is rather than
// for its entropy: a common word or a test word that dominates it (not_common_word, not_test_data),
// a listed test or placeholder value (global_test_pattern), a variable name in a shell script
// (shell_variable_penalty), or a published example (not_published_example). Each reads the head's
// own bytes, and a glued tail can make the whole value escape it (`DB_PASSWORD_FILE` is dominated by
// a common word, `DB_PASSWORD_FILE#x` is not), so such a head keeps its own confidence.
func headJudgedItself(checks map[string]bool) bool {
	if !checks["not_common_word"] || !checks["not_test_data"] || checks["global_test_pattern"] || checks["shell_variable_penalty"] {
		return true
	}
	notExample, present := checks["not_published_example"]
	return present && !notExample
}

// growLiteralValues reports, for each generic keyword finding whose value runs on (grownEnd), the
// whole value: its text, span and context grow to grownEnd, and its confidence to grownConf when
// that is higher. It runs after every path of the line has reported and been arbitrated on the
// head's span, so it changes no type, adds and removes no finding, and lowers no confidence. A
// finding that another path typed in the meantime (mergeBySpanKeepStrongest's AWS secret key) is
// not generic any more and keeps its span. A value is not grown over another reported finding:
// two keys in one run (`pwd=<v1>#x/pwd=<v2>`) keep the head the cut reports.
//
// The spans a value may not grow over are the line's findings before any grows, so the outcome does
// not depend on their order. A value grows only to the right of its own span and not into another
// finding's, so two findings that did not overlap before still do not. O(n log n) for the n
// findings of a line that has a value to grow, and one pass otherwise.
func growLiteralValues(results []spannedMatch, line string) []spannedMatch {
	if !slices.ContainsFunc(results, growsFurther) {
		return results
	}
	taken := newSpanIndex(results)
	for i := range results {
		r := &results[i]
		// The finding's own span ends at r.end, so it never covers a byte of [r.end, r.grownEnd).
		if !growsFurther(*r) || taken.covers(r.end, r.grownEnd) {
			continue
		}
		r.end = r.grownEnd
		r.match.Text = line[r.start:r.end]
		r.match.Context = detector.LineContext(line, r.start, r.end)
		if r.grownConf > r.match.Confidence {
			r.match.Confidence = r.grownConf
		}
	}
	return results
}

// growsFurther reports whether r is a generic finding whose value runs on past its span.
func growsFurther(r spannedMatch) bool {
	return r.grownEnd > r.end && r.match.Type == genericSecretType
}

// spanIndex answers whether any of a fixed set of spans covers a byte of [start, end), in
// O(log n) per question: the spans sorted by start, and the largest end among the first k of them.
type spanIndex struct {
	starts  []int
	maxEnds []int
}

func newSpanIndex(results []spannedMatch) spanIndex {
	spans := make([][2]int, len(results))
	for i, r := range results {
		spans[i] = [2]int{r.start, r.end}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	x := spanIndex{starts: make([]int, len(spans)), maxEnds: make([]int, len(spans))}
	for i, s := range spans {
		x.starts[i] = s[0]
		x.maxEnds[i] = s[1]
		if i > 0 {
			x.maxEnds[i] = max(x.maxEnds[i], x.maxEnds[i-1])
		}
	}
	return x
}

// covers reports whether a span of the index covers a byte of [start, end): one that starts before
// end and ends after start.
func (x spanIndex) covers(start, end int) bool {
	k := sort.SearchInts(x.starts, end) // the spans that start before end
	return k > 0 && x.maxEnds[k-1] > start
}

// splitExtraCandidates returns the candidates that are not extra, and the extra ones (#1268). A line
// with no extra candidate returns cands as it is and allocates nothing.
func splitExtraCandidates(cands []candidate) (base, extras []candidate) {
	n := 0
	for i := range cands {
		if cands[i].extra {
			n++
		}
	}
	if n == 0 {
		return cands, nil
	}
	base = make([]candidate, 0, len(cands)-n)
	extras = make([]candidate, 0, n)
	for _, c := range cands {
		if c.extra {
			extras = append(extras, c)
		} else {
			base = append(base, c)
		}
	}
	return base, extras
}

// appendLiteralValues scores the line's extra candidates (#1268), the values the cut has no verdict
// on, as keyword candidates on their own, and appends each one that overlaps no reported finding.
// Scored apart from the line's other candidates, so they change nothing the other paths decide, and
// appended last, so a finding the cut reports is never replaced or hidden by one: a value that
// overlaps one keeps the cut's reading.
func (v *Validator) appendLiteralValues(results []spannedMatch, extras []candidate, line string, lineNum int, originalPath, content string, insights context.ContextInsights, lineHasShellVars bool, envType string, isShellScript bool, govKeyLine string) []spannedMatch {
	cands := make([]scopedCandidate, 0, len(extras))
	for _, c := range extras {
		cands = append(cands, scopedCandidate{candidate: c, method: "keyword_pattern", threshold: 60})
	}
	scored := v.processScopedCandidates(dedupeScopedBySpan(cands), line, lineNum, originalPath, content, insights, lineHasShellVars, envType, isShellScript, govKeyLine)
	if len(scored) == 0 {
		return results
	}
	// In byte order, so an extra that overlaps one appended before it is the later one, and is
	// skipped by comparing its start with the furthest end appended so far.
	taken := newSpanIndex(results)
	sort.SliceStable(scored, func(i, j int) bool { return scored[i].start < scored[j].start })
	appendedEnd := -1
	for _, r := range scored {
		if taken.covers(r.start, r.end) || r.start < appendedEnd {
			continue
		}
		results = append(results, r)
		appendedEnd = max(appendedEnd, r.end)
	}
	return results
}

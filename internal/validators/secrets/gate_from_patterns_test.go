// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/awslabs/ferret-scan/v2/internal/validators/patterngate"
)

// Tests for #1114 item 1. The keyword pass's line gate, containsSecretIndicators, admits a line on a
// literal (a JWT marker, a PEM marker, a provider prefix) or on a keyword stem together with an `=`
// or a `:`, and on nothing else. That is sound only if every match of every pattern the keyword pass
// runs holds one of those. These tests prove it from each pattern's syntax tree, check it again on
// lines built from each pattern's own shortest match, and pin that no admit broader than that comes
// back: the three admits #1114 removed sent a quarter to all of the lines of ordinary text through
// the keyword pass's patterns and found nothing there.

// gatedPatternSet is one set of patterns keywordCandidates runs on a line the gate admits.
type gatedPatternSet struct {
	name string
	res  []*regexp.Regexp
}

// gatedPatternSets is every pattern set keywordCandidates runs. findCollectionSecrets starts from a
// listOpenerPatterns match and findListTailSecrets from an unquotedPatterns match, so those two scans
// find nothing on a line where their set matches nothing; TestKeywordStemCoversEveryPattern pins the
// list of candidate sources.
func gatedPatternSets(v *Validator) []gatedPatternSet {
	return []gatedPatternSet{
		{"keywordPatterns", v.keywordPatterns},
		{"unquotedPatterns", v.unquotedPatterns},
		{"pluralQuotedPatterns", v.pluralQuotedPatterns},
		{"pluralUnquotedPatterns", v.pluralUnquotedPatterns},
		{"listOpenerPatterns", v.listOpenerPatterns},
		{"legacyQuotedTwins", legacyQuotedTwinList()},
		{"literalUnquotedPatterns", v.literalUnquotedPatterns},
	}
}

// gateStems returns the alternatives of keywordStem, the regexp the gate's stem check matches, read
// from keywordStem's own source, `(?i)(?:<stem>|<stem>|...)`. Read from the gate rather than from
// keywordPassStems, so a stem dropped from the gate by hand is missing here as well.
func gateStems(t *testing.T) []string {
	t.Helper()
	src := keywordStem.String()
	inner, ok := strings.CutPrefix(src, "(?i)(?:")
	if ok {
		inner, ok = strings.CutSuffix(inner, ")")
	}
	if !ok {
		t.Fatalf("keywordStem is %q, not (?i)(?:<stem>|...): this guard reads the gate's stems from that shape", src)
	}
	return splitTopLevelAlternatives(inner)
}

// splitTopLevelAlternatives splits a regexp source at each `|` outside every group and class.
func splitTopLevelAlternatives(src string) []string {
	var out []string
	depth, inClass, start := 0, false, 0
	for i := 0; i < len(src); i++ {
		switch c := src[i]; {
		case c == '\\':
			i++
		case inClass:
			if c == ']' {
				inClass = false
			}
		case c == '[':
			inClass = true
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			out = append(out, src[start:i])
			start = i + 1
		}
	}
	return append(out, src[start:])
}

// gateAdmittedLiterals is every literal containsSecretIndicators admits a line on before its stem
// check, each a case-sensitive substring test there (TestGateAdmitsOnlyLiteralsAndStems pins the
// conditions).
func gateAdmittedLiterals() []string {
	return append([]string{"eyJ", pemBeginMarker}, allProviderPrefixes...)
}

// patternAtom is one step of the sequence every match of a pattern holds: one rune of a literal,
// case-folded or as written, or a node that can match in more than one way, kept whole.
type patternAtom struct {
	r    rune
	fold bool
	node *syntax.Regexp // nil for a literal rune
}

// requiredSequence returns the atoms every match of n holds, in order and adjacent: the parts of a
// concatenation in turn, the content of a capture, each rune of a literal. Any other node is one
// atom. A run of these atoms is matched by an adjacent run of bytes in every match of n.
func requiredSequence(n *syntax.Regexp) []patternAtom {
	switch n.Op {
	case syntax.OpConcat:
		var out []patternAtom
		for _, s := range n.Sub {
			out = append(out, requiredSequence(s)...)
		}
		return out
	case syntax.OpCapture:
		return requiredSequence(n.Sub[0])
	case syntax.OpLiteral:
		out := make([]patternAtom, 0, len(n.Rune))
		for _, r := range n.Rune {
			out = append(out, patternAtom{r: r, fold: n.Flags&syntax.FoldCase != 0})
		}
		return out
	}
	return []patternAtom{{node: n}}
}

// literalAtoms is s as atoms written exactly, the way a case-sensitive substring test reads it.
func literalAtoms(s string) []patternAtom {
	var out []patternAtom
	for _, r := range s {
		out = append(out, patternAtom{r: r})
	}
	return out
}

// foldMin is the smallest rune in r's case-folding orbit, the form regexp/syntax stores a folded
// literal rune in.
func foldMin(r rune) rune {
	m := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		m = min(m, f)
	}
	return m
}

// atomCovers reports whether gate atom g matches every string pattern atom p matches. A folded rune
// covers its whole orbit, so the same rune folded or written in any case; a rune written exactly
// covers only itself written exactly; a node covers an equal node.
func atomCovers(g, p patternAtom) bool {
	switch {
	case g.node != nil || p.node != nil:
		return g.node != nil && p.node != nil && g.node.Equal(p.node)
	case g.fold:
		return foldMin(p.r) == foldMin(g.r)
	default:
		return !p.fold && p.r == g.r
	}
}

// holdsRun reports whether seq holds run as adjacent atoms, each covered by run's atom.
func holdsRun(seq, run []patternAtom) bool {
	if len(run) == 0 {
		return false
	}
	for i := 0; i+len(run) <= len(seq); i++ {
		j := 0
		for j < len(run) && atomCovers(run[j], seq[i+j]) {
			j++
		}
		if j == len(run) {
			return true
		}
	}
	return false
}

// TestEveryGatedPatternIsAnchoredOnTheGate is the guard #1114 item 1 asks for. It walks the syntax
// tree of every pattern the keyword pass runs and requires that every match of it holds either a
// literal the gate admits a line on (a JWT or PEM marker, a provider prefix, written exactly), or
// both a stem of keywordStem (under the same case folding) and an `=` or a `:` (patterngate's walk).
// A pattern built from a stem that is not in the gate fails here, and so does one that can match
// without an `=` or a `:`; so does every pattern of a stem dropped from keywordStem by hand.
func TestEveryGatedPatternIsAnchoredOnTheGate(t *testing.T) {
	v := NewValidator()
	assignment := patterngate.NewClass("an = or a :", "=:")
	var stems [][]patternAtom
	for _, s := range gateStems(t) {
		n, err := syntax.Parse("(?i)"+s, syntax.Perl)
		if err != nil {
			t.Fatalf("gate stem %q: %v", s, err)
		}
		if seq := requiredSequence(n); len(seq) >= 3 {
			stems = append(stems, seq)
		} else {
			t.Errorf("gate stem %q holds fewer than three required atoms; it would admit almost any line", s)
		}
	}
	var literals [][]patternAtom
	for _, l := range gateAdmittedLiterals() {
		literals = append(literals, literalAtoms(l))
	}
	holdsAny := func(seq []patternAtom, runs [][]patternAtom) bool {
		for _, run := range runs {
			if holdsRun(seq, run) {
				return true
			}
		}
		return false
	}

	byLiteral, byStem := 0, 0
	for _, set := range gatedPatternSets(v) {
		for _, re := range set.res {
			n, err := syntax.Parse(re.String(), syntax.Perl)
			if err != nil {
				t.Fatalf("%s pattern %q: %v", set.name, re, err)
			}
			seq := requiredSequence(n)
			switch {
			case holdsAny(seq, literals):
				byLiteral++
			case !holdsAny(seq, stems):
				t.Errorf("%s pattern %q: a match need not hold a literal the gate admits or a stem of keywordStem, "+
					"so containsSecretIndicators can reject a line it matches", set.name, re)
			case !patterngate.Needs(re, assignment):
				t.Errorf("%s pattern %q: a match need not hold an = or a :, so containsSecretIndicators can reject a line it matches",
					set.name, re)
			default:
				byStem++
			}
		}
	}
	t.Logf("%d patterns anchored on a literal the gate admits, %d on a gate stem and an = or a :", byLiteral, byStem)
	// Non-vacuity: two patterns per quoted stem, one unquoted, two plural quoted, one plural unquoted
	// and one list opener per assignment stem, and the twins; the provider, JWT and PEM patterns.
	if byStem < 150 || byLiteral < 10 {
		t.Fatalf("only %d stem-anchored and %d literal-anchored patterns: the sets are not what this guard walks", byStem, byLiteral)
	}
}

// caseStyle is how matchBuilder writes a case-folded letter.
type caseStyle int

const (
	lowerCase caseStyle = iota
	upperCase
	mixedCase
	longS // lower case, with U+017F (ſ), which (?i) folds to s, for every s
)

// matchBuilder writes the shortest string a pattern's syntax tree matches, in readable bytes: every
// optional part left out, every repeat at its minimum, the first alternative of a choice. spaced
// gives a `\s*` one space instead of none; assign is the byte a class holding `=` or `:` takes.
type matchBuilder struct {
	style  caseStyle
	spaced bool
	assign rune
	next   int  // position in valueRunes, so a value is not one repeated byte
	folded int  // letters written under case folding
	wroteS bool // an ſ was written for an s
}

// valueRunes are the bytes a class takes when it holds them: mixed case and digits, which is what
// plausibleUnquotedSecret accepts. Written in pieces, so no quoted run in this source reads as a value.
const valueRunes = "Kq7Zt9Wm" + "Xc4Rv8Lp" + "2Hs6Nb3J" + "d5Fg"

func (b *matchBuilder) build(n *syntax.Regexp) (string, bool) {
	var sb strings.Builder
	ok := b.write(&sb, n)
	return sb.String(), ok
}

func (b *matchBuilder) write(sb *strings.Builder, n *syntax.Regexp) bool {
	switch n.Op {
	case syntax.OpLiteral:
		for _, r := range n.Rune {
			sb.WriteRune(b.spell(r, n.Flags&syntax.FoldCase != 0))
		}
	case syntax.OpCharClass:
		r, ok := b.pick(n.Rune)
		if !ok {
			return false
		}
		sb.WriteRune(r)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		sb.WriteByte('x')
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpQuest:
	case syntax.OpStar:
		if b.spaced && n.Sub[0].Op == syntax.OpCharClass && classHas(n.Sub[0].Rune, ' ') {
			sb.WriteByte(' ')
		}
	case syntax.OpCapture, syntax.OpPlus:
		return b.write(sb, n.Sub[0])
	case syntax.OpRepeat:
		for k := 0; k < n.Min; k++ {
			if !b.write(sb, n.Sub[0]) {
				return false
			}
		}
	case syntax.OpConcat:
		for _, s := range n.Sub {
			if !b.write(sb, s) {
				return false
			}
		}
	case syntax.OpAlternate:
		return b.write(sb, n.Sub[0])
	default:
		return false
	}
	return true
}

func (b *matchBuilder) spell(r rune, fold bool) rune {
	if !fold || unicode.SimpleFold(r) == r {
		return r // written exactly, or a rune with no other case
	}
	b.folded++
	lower := unicode.ToLower(r)
	switch b.style {
	case upperCase:
		return unicode.ToUpper(r)
	case mixedCase:
		if b.folded%2 == 0 {
			return unicode.ToUpper(r)
		}
		return lower
	case longS:
		if lower == 's' {
			b.wroteS = true
			return 'ſ'
		}
	}
	return lower
}

func (b *matchBuilder) pick(ranges []rune) (rune, bool) {
	if len(ranges) == 0 {
		return 0, false
	}
	if onlyAssignment(ranges) {
		if classHas(ranges, b.assign) {
			return b.assign, true
		}
		return ranges[0], true
	}
	for k := 0; k < len(valueRunes); k++ {
		r := rune(valueRunes[(b.next+k)%len(valueRunes)])
		if classHas(ranges, r) {
			b.next += k + 1
			return r, true
		}
	}
	for r := rune('!'); r <= '~'; r++ {
		if classHas(ranges, r) {
			return r, true
		}
	}
	if r := ranges[0]; utf8.ValidRune(r) {
		return r, true
	}
	return 0, false
}

// onlyAssignment reports whether a class holds `=`, `:` or both and nothing else, like `[=:]`.
func onlyAssignment(ranges []rune) bool {
	for i := 0; i+1 < len(ranges); i += 2 {
		for r := ranges[i]; r <= ranges[i+1]; r++ {
			if r != '=' && r != ':' {
				return false
			}
		}
	}
	return true
}

func classHas(ranges []rune, r rune) bool {
	for i := 0; i+1 < len(ranges); i += 2 {
		if ranges[i] <= r && r <= ranges[i+1] {
			return true
		}
	}
	return false
}

// shortestMatchLines returns, for every pattern of every set, its shortest match written each way
// the gate has to read the same: with `=` and with `:` where the pattern takes either, with and
// without a space around them, in lower, upper and mixed case, and with ſ for an s where the pattern
// folds case. A line under 12 bytes is padded on the left with spaces: the gate's length floor is
// not what these lines test. Every line is checked to match its pattern. misses counts the strings
// the builder could not write or that did not match.
func shortestMatchLines(t *testing.T, v *Validator) (lines []string, from map[string]string, misses int) {
	t.Helper()
	from = map[string]string{}
	for _, set := range gatedPatternSets(v) {
		for _, re := range set.res {
			n, err := syntax.Parse(re.String(), syntax.Perl)
			if err != nil {
				t.Fatalf("%s pattern %q: %v", set.name, re, err)
			}
			for _, style := range []caseStyle{lowerCase, upperCase, mixedCase, longS} {
				for _, spaced := range []bool{false, true} {
					for _, assign := range []rune{'=', ':'} {
						b := &matchBuilder{style: style, spaced: spaced, assign: assign}
						s, ok := b.build(n)
						if style != lowerCase && b.folded == 0 || style == longS && !b.wroteS {
							continue // the pattern is case-sensitive, or has no s to write as ſ
						}
						if len(s) < 12 {
							s = strings.Repeat(" ", 12-len(s)) + s
						}
						if !ok || !re.MatchString(s) {
							misses++
							t.Logf("%s pattern %q: the builder wrote %q, which it does not match", set.name, re, s)
							continue
						}
						if _, dup := from[s]; !dup {
							from[s] = re.String()
							lines = append(lines, s)
						}
					}
				}
			}
		}
	}
	return lines, from, misses
}

// TestEveryGatedPatternsShortestMatchIsAdmitted is the walk above checked through the gate itself:
// a line holding the shortest match of any gated pattern, in every spelling the gate must read the
// same, is admitted by containsSecretIndicators, and the keyword pass finds a candidate on most of
// them. SECRETS_GATE_LINES_OUT=<file> writes the lines, one per line, for a comparison through the
// CLI.
func TestEveryGatedPatternsShortestMatchIsAdmitted(t *testing.T) {
	v := NewValidator()
	lines, from, misses := shortestMatchLines(t, v)
	if misses > 0 {
		t.Errorf("the builder failed on %d pattern spellings; this test checks nothing for them", misses)
	}
	withCandidate, folded := 0, 0
	for _, line := range lines {
		if strings.ContainsRune(line, 'ſ') {
			folded++
		}
		// An eighth-byte window's shortest match ends at its glued byte, and the value it finds runs
		// on over the value byte after it (#1268), so that line is asked with one more value byte.
		probe := line
		if strings.HasSuffix(from[line], eighthByteWindow+")") {
			probe += valueRunes[:1]
		}
		if len(candidatesUnderEveryGrammar(v, probe)) > 0 {
			withCandidate++
		}
		if !v.containsSecretIndicators(line) {
			t.Errorf("containsSecretIndicators rejects %q, which pattern %q matches", line, from[line])
		}
	}
	t.Logf("%d lines (%d with ſ for s), %d with a keyword candidate", len(lines), folded, withCandidate)
	if len(lines) < 1000 || folded < 100 {
		t.Fatalf("only %d lines, %d with ſ: the patterns are no longer what this test builds lines from", len(lines), folded)
	}
	if share := float64(withCandidate) / float64(len(lines)); share < 0.75 {
		t.Errorf("only %.0f%% of the lines hold a keyword candidate, want >= 75%%: the lines no longer test the gate", 100*share)
	}
	if out := os.Getenv("SECRETS_GATE_LINES_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestGateAdmitsOnlyLiteralsAndStems pins every admit of containsSecretIndicators: each `return
// true` is under one of the four conditions below, and each condition is there. Until #1114 three
// more admits ran -- a hand list of substrings beside an `=` or `:`, and any line of 20 bytes or more
// with a quote, or with an `=` or `:` -- and they sent 27% of the lines of 1 MiB of documentation,
// 33% of 1 MiB of Go and every line of a `key=value` log through the keyword pass, which found
// nothing on them. An admit that is not tied to a pattern costs that CPU again; one that is belongs
// here once TestEveryGatedPatternIsAnchoredOnTheGate proves what it is tied to.
func TestGateAdmitsOnlyLiteralsAndStems(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "validator.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fn := findFunc(file, "containsSecretIndicators")
	if fn == nil {
		t.Fatal("containsSecretIndicators not found in validator.go")
	}
	render := func(n ast.Node) string {
		var b strings.Builder
		_ = printer.Fprint(&b, fset, n)
		return strings.Join(strings.Fields(b.String()), " ")
	}
	want := map[string]string{
		`strings.Contains(line, "eyJ")`:       "a JWT marker",
		`lineHasProviderPrefix(line)`:         "a provider prefix from the grammar table",
		`strings.Contains(line, beginMarker)`: "a PEM marker",
		`(strings.IndexByte(line, '=') >= 0 || strings.IndexByte(line, ':') >= 0) && lineHasKeywordStem(line)`: "a keyword stem and an = or a :",
	}
	var conds []string
	var stack []*ast.IfStmt
	var walk func(n ast.Node)
	walk = func(n ast.Node) {
		ast.Inspect(n, func(c ast.Node) bool {
			switch x := c.(type) {
			case *ast.IfStmt:
				if x == n {
					return true
				}
				stack = append(stack, x)
				walk(x)
				stack = stack[:len(stack)-1]
				return false
			case *ast.ReturnStmt:
				if len(x.Results) == 1 && render(x.Results[0]) != "false" {
					cond := ""
					if len(stack) > 0 {
						cond = render(stack[len(stack)-1].Cond)
					}
					conds = append(conds, cond)
				}
			}
			return true
		})
	}
	walk(fn.Body)
	for _, cond := range conds {
		if _, ok := want[cond]; !ok {
			t.Errorf("containsSecretIndicators admits a line under `%s`, which is not one of its listed admits. An admit must "+
				"be tied to the patterns (TestEveryGatedPatternIsAnchoredOnTheGate) before it is listed here (#1114)", cond)
			continue
		}
		delete(want, cond)
	}
	for cond, what := range want {
		t.Errorf("the admit for %s (`if %s { return true }`) is missing", what, cond)
	}
}

// TestGateRejectsWhatTheRemovedAdmitsTook is a decoy for each admit #1114 removed: a line it admitted
// that holds no keyword candidate, which the gate now rejects.
func TestGateRejectsWhatTheRemovedAdmitsTook(t *testing.T) {
	v := NewValidator()
	for _, tc := range []struct{ line, admit string }{
		{"the monkey: 3 bananas a day", "the substring `key` beside a `:`"},
		{`  "author": "Jane Doe",`, "the substring `auth` beside a `:`"},
		{"GET /api/v2/orders?id=12345&page=2 200", "the substring `api` beside an `=`"},
		{"compass: north-north-west", "the substring `pass` beside a `:`"},
		{"private: true # an internal package", "the substring `private` beside a `:`"},
		{`  "description": "a quoted value of twenty bytes or more"`, "a quote on a line of 20 bytes or more"},
		{`print('a quoted string of twenty bytes')`, "a quote on a line of 20 bytes or more"},
		{"width = height * 2 + margin_left", "an `=` on a line of 20 bytes or more"},
		{"2026-01-01T00:00:00.000Z INFO request_id=1a2b3c4d status=200 latency_ms=12", "an `=` on a line of 20 bytes or more"},
		{"See https://example.com/docs?ref=readme for the details.", "a `:` on a line of 20 bytes or more"},
	} {
		if cands := candidatesUnderEveryGrammar(v, tc.line); len(cands) != 0 {
			t.Fatalf("%q holds the keyword candidate %q, so it is not a decoy", tc.line, cands[0].text)
		}
		if v.containsSecretIndicators(tc.line) {
			t.Errorf("containsSecretIndicators admits %q, which holds no keyword candidate and was admitted only by %s", tc.line, tc.admit)
		}
	}
}

// TestGateReadsEveryOperatorAsBefore: a line holding a stem and an `=` or a `:` is admitted whatever
// operator they spell (`=>`, `:=`, `?=`, a flag's `=`), in any case and under the folds (?i) applies,
// and a line holding a stem with neither byte is rejected and holds no keyword candidate: no pattern
// matches without one of them.
func TestGateReadsEveryOperatorAsBefore(t *testing.T) {
	v := NewValidator()
	// `<v>` is replaced by a value at run time, so this source holds no assignment a scanner reads.
	value := "Kq7Zt9Wm" + "Xc4Rv8Lp"
	for _, tc := range []struct {
		line  string
		admit bool
	}{
		{"password=<v>", true},
		{`password = "<v>"`, true},
		{"PASSWORD: <v>", true},
		{`{"password": "<v>"}`, true},
		{`password => "<v>"`, true},
		{`token := "<v>"`, true},
		{"API_TOKEN ?= <v>", true},
		{"deploy --password=<v>", true},
		{"export SESSION_TOKEN=<v>", true},
		{"\u017fession=<v>", true}, // ſ, which (?i) folds to s
		{"api_\u212aey=<v>", true}, // the Kelvin sign, which (?i) folds to k
		{"Pa\u017f\u017fword: <v>", true},
		{`password "<v>"`, false},
		{"<password><v></password>", false},
		{"password,<v>", false},
		{"password\t<v>", false},
		{"deploy --password <v>", false},
	} {
		line := strings.ReplaceAll(tc.line, "<v>", value)
		if got := v.containsSecretIndicators(line); got != tc.admit {
			t.Errorf("containsSecretIndicators(%q) = %v, want %v", line, got, tc.admit)
		}
		if !tc.admit {
			if cands := candidatesUnderEveryGrammar(v, line); len(cands) != 0 {
				t.Errorf("%q holds the keyword candidate %q, and the gate rejects it", line, cands[0].text)
			}
		}
	}
}

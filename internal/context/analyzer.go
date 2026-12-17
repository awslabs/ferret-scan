// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ContextAnalyzer provides advanced context analysis for all validators
type ContextAnalyzer struct {
	// Document structure patterns
	structureDetector *StructureDetector

	// Domain classification patterns
	domainClassifier *DomainClassifier

	// Semantic pattern analysis
	semanticPatterns map[string][]string

	// Cross-validator insights
	crossValidatorPatterns map[string]CrossValidatorPattern
}

// ContextInsights provides comprehensive context analysis results
type ContextInsights struct {
	DocumentType          string
	Domain                string
	StructureConfidence   float64
	DomainConfidence      float64
	SemanticContext       map[string]float64
	CrossValidatorSignals []CrossValidatorSignal
	ConfidenceAdjustments map[string]float64
	MetaInformation       map[string]interface{}
}

// CrossValidatorSignal represents insights from analyzing multiple data types
type CrossValidatorSignal struct {
	ValidatorType string
	SignalType    string
	Confidence    float64
	Evidence      string
	Impact        float64
}

// CrossValidatorPattern defines patterns that span multiple validators
type CrossValidatorPattern struct {
	Name        string
	Validators  []string
	Pattern     *regexp.Regexp
	Confidence  float64
	Description string
}

// StructureDetector identifies document structure and format
type StructureDetector struct {
	patterns map[string]structurePattern
}

// DomainClassifier identifies the business domain/industry context
type DomainClassifier struct {
	domainKeywords map[string][]string
	confidence     map[string]float64
}

// NewContextAnalyzer creates a new enhanced context analyzer
func NewContextAnalyzer() *ContextAnalyzer {
	ca := &ContextAnalyzer{
		structureDetector:      NewStructureDetector(),
		domainClassifier:       NewDomainClassifier(),
		semanticPatterns:       initSemanticPatterns(),
		crossValidatorPatterns: initCrossValidatorPatterns(),
	}

	return ca
}

// AnalyzeContext performs comprehensive context analysis
func (ca *ContextAnalyzer) AnalyzeContext(content string, filePath string) ContextInsights {
	insights := ContextInsights{
		SemanticContext:       make(map[string]float64),
		ConfidenceAdjustments: make(map[string]float64),
		MetaInformation:       make(map[string]interface{}),
	}

	// Document structure analysis
	docType, structureConf := ca.structureDetector.DetectStructure(content, filePath)
	insights.DocumentType = docType
	insights.StructureConfidence = structureConf

	// Domain classification
	domain, domainConf := ca.domainClassifier.ClassifyDomain(content)
	insights.Domain = domain
	insights.DomainConfidence = domainConf

	// Semantic pattern analysis
	insights.SemanticContext = ca.analyzeSemanticPatterns(content)

	// Cross-validator signal detection
	insights.CrossValidatorSignals = ca.detectCrossValidatorSignals(content)

	// Generate confidence adjustments
	insights.ConfidenceAdjustments = ca.calculateConfidenceAdjustments(insights)

	// Extract meta information
	insights.MetaInformation = ca.extractMetaInformation(content, filePath)

	return insights
}

// NewStructureDetector creates a document structure detector.
//
// The Configuration pattern allows leading whitespace (#788): a key under an INI `[section]` or in a
// YAML map is as much a configuration line as one at column 0, and anchoring at column 0 typed the
// same keys Configuration or Unknown on their indentation alone.
//
// CSV and TSV are not patterns: a line with two commas or two tabs is not a table row on its own
// (#849). See delimitedShare.
//
// Each pattern carries a necessary condition, tested first because it is cheap. The shares are taken
// over the whole document since #849, and the four case-insensitive patterns cost about 5 µs a line
// each in Go's regexp: over 2000 lines every pattern together cost 31 to 59 ms, against 0.8 ms for the
// 2000-character sample they used to see. A line the condition rejects cannot match the pattern and a
// line it accepts is matched against it, so the condition moves no share
// (TestStructurePrefiltersAreNecessaryConditions).
func NewStructureDetector() *StructureDetector {
	patterns := map[string]structurePattern{
		"JSON": {re: regexp.MustCompile(`^\s*[\{\[].*[\}\]]\s*$`)},
		"XML": {re: regexp.MustCompile(`<\?xml|<[a-zA-Z][^>]*>`),
			may: func(line, _ string) bool { return strings.IndexByte(line, '<') >= 0 }},
		"SQL": {re: regexp.MustCompile(`(?i)\b(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP)\b`),
			may: containsAnyWord("select", "insert", "update", "delete", "create", "alter", "drop")},
		"Log": {re: regexp.MustCompile(`\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}`),
			may: func(line, _ string) bool {
				return strings.IndexByte(line, '-') >= 0 && strings.IndexByte(line, ':') >= 0
			}},
		"Email": {re: regexp.MustCompile(`(?i)(from:|to:|subject:|date:)`),
			may: containsAnyWord("from:", "to:", "subject:", "date:")},
		"Code": {re: regexp.MustCompile(`(?i)(function|class|import|include|def\s)`),
			may: containsAnyWord("function", "class", "import", "include", "def")},
		// At least 20+3+20+3 characters, and a run of three whitespace characters.
		"FixedWidth": {re: regexp.MustCompile(`(?m)^.{20,}\s{3,}.{20,}\s{3,}.*$`),
			may: func(line, _ string) bool { return len(line) >= 46 && hasWhitespaceRun(line, 3) }},
		"Report": {re: regexp.MustCompile(`(?i)(report|summary|total|subtotal|balance)`),
			may: containsAnyWord("report", "summary", "total", "balance")},
		"Configuration": {re: regexp.MustCompile(`(?m)^\s*[a-zA-Z_][a-zA-Z0-9_]*\s*[=:]\s*.*$`),
			may: func(line, _ string) bool { return strings.ContainsAny(line, "=:") }},
	}

	return &StructureDetector{patterns: patterns}
}

// structurePattern is the line pattern of one structure type.
type structurePattern struct {
	re *regexp.Regexp
	// may is a necessary condition for re, consulted only for an ASCII line: a line it rejects cannot
	// match re, and a line it accepts is matched against re. lower is the line lowercased. On an ASCII
	// line a `(?i)` literal matches exactly its ASCII case variants, so a lowercase substring test
	// loses no match there; on any other line Unicode case folding can match more (`ſ` folds to `s`,
	// the Kelvin sign to `k`), so the condition is skipped. nil means always match against re.
	may func(line, lower string) bool
}

// containsAnyWord returns a condition true when the lowercased line contains one of words.
func containsAnyWord(words ...string) func(line, lower string) bool {
	return func(_, lower string) bool {
		for _, w := range words {
			if strings.Contains(lower, w) {
				return true
			}
		}
		return false
	}
}

// hasWhitespaceRun reports whether line holds n consecutive bytes of RE2's `\s` class, [\t\n\f\r ].
func hasWhitespaceRun(line string, n int) bool {
	run := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ', '\t', '\n', '\f', '\r':
			if run++; run >= n {
				return true
			}
		default:
			run = 0
		}
	}
	return false
}

// lowerASCII returns the line lowercased and true when every byte of it is ASCII, else "" and false.
func lowerASCII(line string) (string, bool) {
	for i := 0; i < len(line); i++ {
		if line[i] >= utf8.RuneSelf {
			return "", false
		}
	}
	return strings.ToLower(line), true
}

// DetectStructure identifies the document structure type
func (sd *StructureDetector) DetectStructure(content, filePath string) (string, float64) {
	// Check file extension hints first
	if strings.HasSuffix(strings.ToLower(filePath), ".csv") {
		return "CSV", 0.9
	}
	if strings.HasSuffix(strings.ToLower(filePath), ".json") {
		return "JSON", 0.9
	}
	if strings.HasSuffix(strings.ToLower(filePath), ".xml") {
		return "XML", 0.9
	}
	lines := structureSample(content)

	// Count each pattern's matching lines, one pass over the sample. The Configuration share is
	// taken over the configuration lines only (see isConfigurationLine), every other share over
	// every sampled line.
	matches := make(map[string]int, len(sd.patterns))
	configLines := 0
	commas := make(map[int]int)
	tabs := make(map[int]int)
	for _, line := range lines {
		isConfig := isConfigurationLine(line)
		if isConfig {
			configLines++
		}
		lower, ascii := lowerASCII(line)
		for structType, p := range sd.patterns {
			if structType == "Configuration" && !isConfig {
				continue
			}
			if ascii && p.may != nil && !p.may(line, lower) {
				continue
			}
			if p.re.MatchString(line) {
				matches[structType]++
			}
		}
		if n := delimiterCount(line, ','); n >= 2 && !endsSentence(line) {
			commas[n]++
		}
		if n := delimiterCount(line, '\t'); n >= 2 {
			tabs[n]++
		}
	}

	scores := make(map[string]float64, len(sd.patterns)+2)
	for structType := range sd.patterns {
		over := len(lines)
		if structType == "Configuration" {
			over = configLines
		}
		if over > 0 {
			scores[structType] = float64(matches[structType]) / float64(over)
		} else {
			scores[structType] = 0
		}
	}
	scores["CSV"] = delimitedShare(commas, len(lines), true)
	scores["TSV"] = delimitedShare(tabs, len(lines), false)

	// Find the highest scoring structure type. Ties are broken by type name so
	// the result is deterministic: ranging a map with a strict > let Go's
	// randomized iteration order decide between equal scores, so the same
	// content was detected as "TSV" on one run and "Code" on the next. That
	// choice feeds calculateConfidenceAdjustments (tabular_boost is +20), so the
	// flapping moved every finding in the document across a confidence band.
	bestType := "Unknown"
	bestScore := 0.0

	for structType, score := range scores {
		if score > bestScore || (score == bestScore && score > 0 && structType < bestType) {
			bestScore = score
			bestType = structType
		}
	}

	// Require minimum confidence threshold
	if bestScore < structureThreshold {
		return "Unknown", bestScore
	}
	if bestType == "Configuration" && bestScore < sourceConfigurationShare && configLines >= sourceConfigurationLines && isSourcePath(filePath) {
		return "Unknown", bestScore
	}

	return bestType, bestScore
}

// structureThreshold is the lowest share DetectStructure types a document from.
const structureThreshold = 0.3

// sourceConfigurationShare is the Configuration share a programming-language file of at least
// sourceConfigurationLines configuration lines needs to be typed Configuration (#1100). Elsewhere the
// bar is structureThreshold. Appending three helper functions to a 1,797-line Go test file moved its
// share from 0.2841 to 0.3006 and lifted 33 secrets findings from MEDIUM to HIGH (+15), a few lines
// deciding the boost of every finding in the file. Below the bar such a file is Unknown, as the file
// it was a few lines away from. Over the 9,527 Go, Python, Java and other source files of this
// repository, GOROOT/src and the public corpus, 715 were typed Configuration and 457 of them sat
// between 0.30 and 0.60. The bar is 0.60 because 53 layouts of validator_test.go (blocks of 5 to
// 48 unrelated lines inserted or removed at four positions) moved its share between 0.2332 and
// 0.3341, 0.27 under the bar, and every source_gate_test.go fixture that is Configuration holds at
// most 4 configuration lines in that band or a share of at least 0.68.
//
// A short file is left alone: with a handful of configuration lines the share is what the author
// wrote (a snippet of three assignments and a call is 0.33 on purpose), not drift.
const (
	sourceConfigurationShare = 0.6
	sourceConfigurationLines = 20
)

// sourceExtensions are the general-purpose programming languages whose files need
// sourceConfigurationShare to be typed Configuration. Left out on purpose, because their lines are
// configuration: shell, batch and PowerShell scripts, SQL (its own type), build files, Terraform
// and every config format.
var sourceExtensions = map[string]bool{
	".go": true, ".py": true, ".pyi": true, ".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".tsx": true, ".java": true, ".kt": true, ".kts": true, ".scala": true,
	".c": true, ".h": true, ".cc": true, ".cpp": true, ".cxx": true, ".hpp": true, ".hh": true,
	".cs": true, ".rs": true, ".rb": true, ".php": true, ".swift": true, ".lua": true,
	".pl": true, ".pm": true, ".dart": true, ".r": true,
}

// isSourcePath reports whether filePath has a source extension (case-insensitive).
func isSourcePath(filePath string) bool {
	return sourceExtensions[strings.ToLower(filepath.Ext(filePath))]
}

// IsSourcePath reports whether filePath has the extension of a general-purpose programming language
// (see sourceExtensions). The secrets validator reads it so that a rule meant for configuration,
// scripts and Dockerfiles does not reach source files.
func IsSourcePath(filePath string) bool {
	return isSourcePath(filePath)
}

// assignmentFormMaxHead bounds how much of a line AssignmentFormLine reads: the shape is decided by
// the start of the line, so a long minified line costs the same as a short one.
const assignmentFormMaxHead = 256

// assignmentPrefixWords are the words that may stand before the key of an assignment: the shell's
// declaration commands, a Dockerfile's ENV and ARG, and a batch file's set. Matched in lower case or in
// upper case (a Dockerfile instruction and a batch command are written either way), not in title case:
// `Set password=v in the config` is a sentence.
var assignmentPrefixWords = [...]struct{ lower, upper string }{
	{"export", "EXPORT"}, {"declare", "DECLARE"}, {"typeset", "TYPESET"}, {"readonly", "READONLY"},
	{"local", "LOCAL"}, {"set", "SET"}, {"env", "ENV"}, {"arg", "ARG"},
}

// AssignmentFormLine reports whether line is an assignment that the Configuration line pattern of
// DetectStructure does not count, so that a file made of such lines is never typed Configuration (#1280):
//
//   - a prefix word before the key: `export K=v`, `declare -x K=v`, `readonly K=v`, `local -r K=v`,
//     `typeset`, `set K=v` and `set "K=v"`, `ENV K=v` and `ARG K=v`, with or without flags and with
//     several assignments (`ENV A=1 K=v`); only `=` follows the key, because that is the only form
//     those commands assign with;
//   - a YAML list item that holds a key: `- K=v`, `- key: v`;
//   - a key with a `.` or a `-` in it: `spring.datasource.password=v`, `db-password: v`.
//
// A plain `K=v` or `key: v` line is not one (that is the line DetectStructure counts), and neither
// is a command that merely contains an assignment (`mysql --password=v`, `cd /srv; K=v`). Only the
// first assignmentFormMaxHead bytes are read. Pure: no allocation.
func AssignmentFormLine(line string) bool {
	if len(line) > assignmentFormMaxHead {
		line = line[:assignmentFormMaxHead]
	}
	i := skipBlanks(line, 0)
	listItem := false
	if i < len(line) && line[i] == '-' && i+1 < len(line) && (line[i+1] == ' ' || line[i+1] == '\t') {
		listItem = true
		i = skipBlanks(line, i+1)
	}
	prefixed := false
	if w := assignmentPrefixWordAt(line, i); w > 0 {
		prefixed = true
		i = skipBlanks(line, i+w)
		// Flags: `-x`, `-rx`, `-n`.
		for i+1 < len(line) && line[i] == '-' && isASCIILetter(line[i+1]) {
			j := i + 1
			for j < len(line) && isASCIILetter(line[j]) {
				j++
			}
			if j < len(line) && line[j] != ' ' && line[j] != '\t' {
				break
			}
			i = skipBlanks(line, j)
		}
		// set "K=v": one opening quote before the key.
		if i < len(line) && (line[i] == '"' || line[i] == '\'') {
			i++
		}
	}
	// The key.
	start := i
	if i >= len(line) || !(isASCIILetter(line[i]) || line[i] == '_') {
		return false
	}
	punct := false
	for i < len(line) {
		c := line[i]
		switch {
		case isASCIILetter(c) || c == '_' || c >= '0' && c <= '9':
		case c == '.' || c == '-':
			punct = true
		default:
			goto keyEnd
		}
		i++
	}
keyEnd:
	if i == start || line[i-1] == '.' || line[i-1] == '-' {
		return false
	}
	if prefixed {
		return i < len(line) && line[i] == '='
	}
	i = skipBlanks(line, i)
	if i >= len(line) || line[i] != '=' && line[i] != ':' {
		return false
	}
	return listItem || punct
}

// PlainAssignmentLine reports the assignment that the Configuration line pattern of DetectStructure
// does count: an identifier at the start of the line, after indentation, then `=` or `:`
// (`DB_PASSWORD=v`, `db_password = v`, `password: v`). It returns that delimiter and the offset just
// past it, or 0 and -1 for any other line.
//
// The share of such lines decides whether a document is Configuration, so the same line stood in one
// band in a file of settings and in another among the commands of a script (#1280). The secrets
// validator reads this to judge the line a candidate is on, where the document as a whole said nothing.
//
// The two delimiters are returned apart because they are not equally sure. A line that starts
// `NAME=` is an assignment in every format that writes one with `=`. A `:` after the first word is
// also how prose writes a label (`Note:`, `Example:`), a URL its scheme and a log line its level.
//
// Only the first assignmentFormMaxHead bytes are read, so a line whose delimiter stands past them is
// not one. Within them the function takes exactly the lines the pattern does. Pure: no allocation.
func PlainAssignmentLine(line string) (delim byte, valueAt int) {
	if len(line) > assignmentFormMaxHead {
		line = line[:assignmentFormMaxHead]
	}
	i := skipLineSpace(line, 0)
	if i >= len(line) || !(isASCIILetter(line[i]) || line[i] == '_') {
		return 0, -1
	}
	for i < len(line) && (isASCIILetter(line[i]) || line[i] == '_' || line[i] >= '0' && line[i] <= '9') {
		i++
	}
	i = skipLineSpace(line, i)
	if i >= len(line) || line[i] != '=' && line[i] != ':' {
		return 0, -1
	}
	return line[i], i + 1
}

// skipLineSpace skips what `\s` of the Configuration line pattern takes inside a line: a blank, a tab,
// a form feed and a carriage return.
func skipLineSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\f' || s[i] == '\r') {
		i++
	}
	return i
}

func skipBlanks(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func isASCIILetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// assignmentPrefixWordAt returns the length of the prefix word that starts at line[i] and is followed
// by a blank, or 0.
func assignmentPrefixWordAt(line string, i int) int {
	for _, w := range assignmentPrefixWords {
		n := len(w.lower)
		if i+n < len(line) && (line[i+n] == ' ' || line[i+n] == '\t') && (line[i:i+n] == w.lower || line[i:i+n] == w.upper) {
			return n
		}
	}
	return 0
}

// endsSentence reports whether a line's last non-blank byte ends a sentence: `.`, `!` or `?`. Such a
// line is prose, not a CSV row (#849): a paragraph of an extracted document is one line that ends in a
// full stop, and its commas are punctuation. Stated cost: a CSV row whose last field is unquoted free
// text ending in a full stop is not counted as a row; a `.csv` path is typed by its extension first.
func endsSentence(line string) bool {
	t := strings.TrimRight(line, " \t\r")
	if t == "" {
		return false
	}
	switch t[len(t)-1] {
	case '.', '!', '?':
		return true
	}
	return false
}

// The bounds of the sample DetectStructure types a document from (#849); see structureSample.
const (
	structureSampleBytes = 32 << 10
	structureSampleLines = 2000
	structureWindows     = 16
	structureLineBytes   = 2000
)

// structureSample returns the lines DetectStructure types a document from (#849). Until #849 that was
// its first 2000 characters, so a document was typed by its first screen: ten tab-separated rows of a
// title block typed 800 lines of prose TSV, and tabular_boost gave every finding in it +20 (#787).
//
// A document of at most structureSampleBytes and structureSampleLines lines is typed from every line.
// A longer one is typed from structureWindows windows of consecutive lines, evenly spaced from its
// first line to its last and all of one length, sized so the sample is about structureSampleBytes at
// the document's mean line length and never more than structureSampleLines lines. Each window weighs
// the same, so a title block can weigh one window at most, and the sample costs about what the old
// one did: measured on one core, DetectStructure takes 0.3 to 2.2 ms a document against the old 0.7
// to 0.9 ms, the most on a 145 KB Go file and on an 8 MB log, a millisecond of which is finding the
// log's line boundaries.
//
// Every line is cut to structureLineBytes before the patterns see it, so no line costs more than the
// whole old sample did, and a document that is one long line is typed from what it was typed from.
//
// The empty element a trailing newline splits into is dropped (#788). It is no line of the file -- a
// file an editor wrote ends in a newline, and its last line is the one before it -- but it was in
// every share's denominator until #788, so the same six credential lines were 2 of 7 (0.286, Unknown)
// with a trailing newline and 2 of 6 (0.333, Configuration, +15 on every secrets candidate in the
// file) without one.
func structureSample(content string) []string {
	content = strings.TrimSuffix(content, "\n")
	total := strings.Count(content, "\n") + 1
	if total <= structureSampleLines && len(content) <= structureSampleBytes {
		lines := strings.Split(content, "\n")
		for i, line := range lines {
			if len(line) > structureLineBytes {
				lines[i] = line[:structureLineBytes]
			}
		}
		return lines
	}
	meanLine := len(content) / total
	if meanLine < 1 {
		meanLine = 1
	}
	windowLines := structureSampleBytes / structureWindows / meanLine
	if windowLines < 1 {
		windowLines = 1
	}
	if limit := structureSampleLines / structureWindows; windowLines > limit {
		windowLines = limit
	}
	lines := make([]string, 0, structureWindows*windowLines)
	rest, idx := content, 0
	next := func() string {
		line := rest
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = ""
		}
		idx++
		if len(line) > structureLineBytes {
			line = line[:structureLineBytes]
		}
		return line
	}
	for w := 0; w < structureWindows; w++ {
		first := w * (total - windowLines) / (structureWindows - 1)
		for idx < first {
			next()
		}
		for k := 0; k < windowLines && idx < total; k++ {
			lines = append(lines, next())
		}
	}
	return lines
}

// delimitedShare is the CSV or the TSV share of a sample of total lines, given how many of its lines
// hold each count of two or more delimiters (#849). Until #849 the CSV pattern took any line with two
// commas and the TSV pattern any line with two tabs, and CSV and TSV are tabular_boost, +20 on every
// finding of every validator in the document.
//
// A comma is ordinary punctuation in prose and in code, so a line holding two is no row on its own;
// the rows of a CSV table have one field count, so a CSV share (oneTable) counts only the lines with
// the sample's most common count, and DetectStructure counts no line that ends a sentence
// (endsSentence). Of 1,039 prose documents rewritten one paragraph a line, the shape a document
// extraction produces, main typed 193 CSV and these two rules 7, each of them one or two lines long.
//
// A tab is not punctuation, so a line holding two past its indentation is a row, and the TSV share
// counts every such line: the spreadsheet extractor writes each non-empty cell and a tab, so the rows
// of one sheet hold different counts and so do the sheets of one workbook, and a one-count rule would
// stop typing them TSV.
func delimitedShare(counts map[int]int, total int, oneTable bool) float64 {
	if total == 0 {
		return 0
	}
	rows := 0
	for _, c := range counts {
		if !oneTable {
			rows += c
		} else if c > rows {
			rows = c
		}
	}
	return float64(rows) / float64(total)
}

// delimiterCount counts the field delimiters on a line (#849): none in its indentation, since leading
// spaces and tabs are layout (Go source indents with tabs, and counting them typed 177 of this
// repository's Go files TSV on their indentation alone, measured when #849 was fixed), and for a
// comma none inside a double-quoted field. Stated cost: an empty first cell of a tab-separated row is
// indistinguishable from indentation, so `\tB\tC` holds one delimiter.
func delimiterCount(line string, delim byte) int {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	n, quoted := 0, false
	for ; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"' && delim == ',':
			quoted = !quoted
		case c == delim && !quoted:
			n++
		}
	}
	return n
}

// isConfigurationLine reports whether a line counts toward the Configuration share, which is taken
// over every line except blank and comment-only ones (#788). Blank lines separate a config file's
// sections and comment lines hold its notes and its commented-out defaults; they are the layout of a
// config file, so they may neither lower its share nor raise it. A comment-only line is one whose
// first non-blank byte starts a line comment: `#` (shell, YAML, TOML, `.env`, INI), `;` (INI) or `//`.
// A commented-out assignment (`#db_password=...`) is a comment like any other: how many lines an
// author disabled does not move the type of what is left.
//
// Only the Configuration share is taken over this subset. The other shares keep every sampled line in
// their denominator. Taking every share over the subset was measured in #788 on 21,439 third-party
// files, with the CSV and TSV patterns of the time: it typed at least 576 Go source files TSV that
// were Unknown before, and comma-rich prose CSV, adding the tabular boost of +20 to every finding of
// every validator in them, because the TSV pattern counted indentation tabs and the CSV pattern took
// any line with two commas, and blank lines between blocks and paragraphs were what kept those files
// under the threshold. #849 bounded those two tests (delimitedShare) and left the denominators alone.
func isConfigurationLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return trimmed != "" && !isCommentOnlyLine(trimmed)
}

// isCommentOnlyLine reports whether a trimmed, non-empty line is a line comment.
func isCommentOnlyLine(trimmed string) bool {
	return trimmed[0] == '#' || trimmed[0] == ';' || strings.HasPrefix(trimmed, "//")
}

// NewDomainClassifier creates a business domain classifier
func NewDomainClassifier() *DomainClassifier {
	domainKeywords := map[string][]string{
		"Healthcare": {
			"patient", "medical", "hospital", "doctor", "nurse", "treatment",
			"diagnosis", "medication", "healthcare", "clinic", "physician",
			"medicare", "medicaid", "insurance", "health plan", "hipaa",
		},
		"Financial": {
			"bank", "account", "transaction", "payment", "credit", "debit",
			"loan", "mortgage", "investment", "finance", "financial",
			"routing", "aba", "iban", "swift", "pci", "payment card",
		},
		"HR_Payroll": {
			"employee", "payroll", "salary", "wage", "benefits", "hr",
			"human resources", "personnel", "staff", "hire", "employment",
			"w2", "w-2", "1099", "tax", "withholding", "pto", "vacation",
		},
		"Government": {
			"federal", "state", "government", "agency", "department",
			"public", "citizen", "taxpayer", "irs", "tax", "social security",
			"medicare", "veterans", "military", "passport", "immigration",
		},
		"Education": {
			"student", "school", "university", "college", "education",
			"academic", "grade", "course", "curriculum", "teacher",
			"professor", "enrollment", "transcript", "ferpa", "student id",
		},
		"Retail": {
			"customer", "purchase", "order", "product", "inventory",
			"sale", "receipt", "refund", "shipping", "delivery",
			"merchant", "pos", "retail", "store", "warehouse",
		},
	}

	return &DomainClassifier{
		domainKeywords: domainKeywords,
		confidence:     make(map[string]float64),
	}
}

// ClassifyDomain identifies the business domain context
func (dc *DomainClassifier) ClassifyDomain(content string) (string, float64) {
	lowerContent := strings.ToLower(content)

	// Sample content for analysis (first 5000 chars)
	sample := lowerContent
	if len(lowerContent) > 5000 {
		sample = lowerContent[:5000]
	}

	domainScores := make(map[string]int)
	totalKeywords := 0

	// Count keyword matches for each domain
	for domain, keywords := range dc.domainKeywords {
		for _, keyword := range keywords {
			if strings.Contains(sample, keyword) {
				domainScores[domain]++
				totalKeywords++
			}
		}
	}

	if totalKeywords == 0 {
		return "Unknown", 0.0
	}

	// Find the highest scoring domain. Ties are broken by domain name so the
	// result is deterministic: ranging a map with a strict > let Go's randomized
	// iteration order decide between equal scores, so the same input classified
	// as (for example) Financial on one run and Retail on the next — the domain
	// lands in reported metadata, which made output non-reproducible.
	bestDomain := "Unknown"
	bestScore := 0

	for domain, score := range domainScores {
		if score > bestScore || (score == bestScore && score > 0 && domain < bestDomain) {
			bestScore = score
			bestDomain = domain
		}
	}

	// Calculate confidence based on keyword density
	confidence := float64(bestScore) / float64(totalKeywords)

	// Require minimum confidence threshold
	if confidence < 0.3 {
		return "Unknown", confidence
	}

	return bestDomain, confidence
}

// Initialize semantic patterns for advanced analysis
func initSemanticPatterns() map[string][]string {
	return map[string][]string{
		"PersonalData": {
			"personal information", "personally identifiable", "pii",
			"private data", "confidential", "sensitive information",
		},
		"FinancialData": {
			"financial information", "bank details", "account information",
			"payment data", "credit information", "financial records",
		},
		"MedicalData": {
			"medical information", "health records", "patient data",
			"medical history", "health information", "clinical data",
		},
		"TestData": {
			"test data", "sample data", "example", "dummy data",
			"mock data", "test case", "test scenario", "placeholder",
		},
		"Production": {
			"production", "live data", "real data", "actual",
			"operational", "customer data", "user data",
		},
	}
}

// Initialize cross-validator patterns
func initCrossValidatorPatterns() map[string]CrossValidatorPattern {
	patterns := make(map[string]CrossValidatorPattern)

	// Employee Record Pattern
	patterns["EmployeeRecord"] = CrossValidatorPattern{
		Name:        "Employee Record",
		Validators:  []string{"ssn", "creditcard"},
		Pattern:     regexp.MustCompile(`[A-Z][a-z]+\s+[A-Z][a-z]+\s+\d{3}-\d{2}-\d{4}`),
		Confidence:  0.8,
		Description: "Employee records containing names and SSNs",
	}

	// Customer Database Pattern
	patterns["CustomerDatabase"] = CrossValidatorPattern{
		Name:        "Customer Database",
		Validators:  []string{"creditcard", "ssn"},
		Pattern:     regexp.MustCompile(`\d{4}-\d{4}-\d{4}-\d{4}.*\d{3}-\d{2}-\d{4}`),
		Confidence:  0.9,
		Description: "Customer database with payment and identity info",
	}

	// Financial Report Pattern
	patterns["FinancialReport"] = CrossValidatorPattern{
		Name:        "Financial Report",
		Validators:  []string{"creditcard", "ssn"},
		Pattern:     regexp.MustCompile(`(?i)(total|balance|amount|payment).*\$\d+`),
		Confidence:  0.7,
		Description: "Financial reports with monetary amounts",
	}

	return patterns
}

// analyzeSemanticPatterns performs semantic pattern analysis
func (ca *ContextAnalyzer) analyzeSemanticPatterns(content string) map[string]float64 {
	results := make(map[string]float64)
	lowerContent := strings.ToLower(content)

	for category, patterns := range ca.semanticPatterns {
		score := 0.0
		for _, pattern := range patterns {
			if strings.Contains(lowerContent, pattern) {
				score += 1.0
			}
		}

		// Normalize score
		if len(patterns) > 0 {
			results[category] = score / float64(len(patterns))
		}
	}

	return results
}

// detectCrossValidatorSignals identifies patterns spanning multiple validators
func (ca *ContextAnalyzer) detectCrossValidatorSignals(content string) []CrossValidatorSignal {
	var signals []CrossValidatorSignal

	for _, pattern := range ca.crossValidatorPatterns {
		if pattern.Pattern.MatchString(content) {
			signal := CrossValidatorSignal{
				ValidatorType: strings.Join(pattern.Validators, ","),
				SignalType:    pattern.Name,
				Confidence:    pattern.Confidence,
				Evidence:      pattern.Description,
				Impact:        15.0, // Base confidence boost
			}
			signals = append(signals, signal)
		}
	}

	return signals
}

// calculateConfidenceAdjustments generates validator-specific confidence adjustments
func (ca *ContextAnalyzer) calculateConfidenceAdjustments(insights ContextInsights) map[string]float64 {
	adjustments := make(map[string]float64)

	// Document structure adjustments
	switch insights.DocumentType {
	case "CSV", "TSV", "FixedWidth":
		adjustments["tabular_boost"] = 20.0
	case "Log":
		adjustments["log_penalty"] = -10.0
	case "Code":
		adjustments["code_penalty"] = -15.0
	}

	// Domain-specific adjustments
	switch insights.Domain {
	case "Healthcare":
		adjustments["ssn_healthcare_boost"] = 18.0
		adjustments["creditcard_healthcare_penalty"] = -5.0
	case "Financial":
		adjustments["creditcard_financial_boost"] = 25.0
		adjustments["ssn_financial_boost"] = 10.0
	case "HR_Payroll":
		adjustments["ssn_hr_boost"] = 20.0
		adjustments["creditcard_hr_penalty"] = -10.0
	}

	// Semantic context adjustments
	if testScore, exists := insights.SemanticContext["TestData"]; exists && testScore > 0.5 {
		adjustments["test_data_penalty"] = -30.0
	}

	if prodScore, exists := insights.SemanticContext["Production"]; exists && prodScore > 0.5 {
		adjustments["production_boost"] = 15.0
	}

	// Cross-validator signal adjustments
	for _, signal := range insights.CrossValidatorSignals {
		adjustments[signal.SignalType+"_boost"] = signal.Impact
	}

	return adjustments
}

// extractMetaInformation extracts additional metadata from content
func (ca *ContextAnalyzer) extractMetaInformation(content, filePath string) map[string]interface{} {
	meta := make(map[string]interface{})

	// Basic statistics
	meta["content_length"] = len(content)
	meta["line_count"] = len(strings.Split(content, "\n"))
	meta["file_path"] = filePath

	// Character distribution analysis
	digitCount := 0
	alphaCount := 0
	spaceCount := 0

	for _, char := range content {
		if char >= '0' && char <= '9' {
			digitCount++
		} else if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') {
			alphaCount++
		} else if char == ' ' || char == '\t' {
			spaceCount++
		}
	}

	totalChars := len(content)
	if totalChars > 0 {
		meta["digit_ratio"] = float64(digitCount) / float64(totalChars)
		meta["alpha_ratio"] = float64(alphaCount) / float64(totalChars)
		meta["space_ratio"] = float64(spaceCount) / float64(totalChars)
	}

	// Detect common delimiters
	meta["comma_count"] = strings.Count(content, ",")
	meta["tab_count"] = strings.Count(content, "\t")
	meta["pipe_count"] = strings.Count(content, "|")
	meta["semicolon_count"] = strings.Count(content, ";")

	return meta
}

// GetConfidenceAdjustment returns validator-specific confidence adjustment
func (ca *ContextAnalyzer) GetConfidenceAdjustment(insights ContextInsights, validatorName string) float64 {
	adjustment := 0.0

	// Apply general adjustments
	if boost, exists := insights.ConfidenceAdjustments["tabular_boost"]; exists {
		adjustment += boost
	}

	if penalty, exists := insights.ConfidenceAdjustments["test_data_penalty"]; exists {
		adjustment += penalty
	}

	// Apply validator-specific adjustments
	validatorKey := validatorName + "_boost"
	if boost, exists := insights.ConfidenceAdjustments[validatorKey]; exists {
		adjustment += boost
	}

	validatorKey = validatorName + "_penalty"
	if penalty, exists := insights.ConfidenceAdjustments[validatorKey]; exists {
		adjustment += penalty
	}

	// Cap adjustments to reasonable bounds
	if adjustment > 50 {
		adjustment = 50
	} else if adjustment < -50 {
		adjustment = -50
	}

	return adjustment
}

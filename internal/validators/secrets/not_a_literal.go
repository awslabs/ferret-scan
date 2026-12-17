// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"regexp"
	"sort"
	"strings"
)

// Values that are not a credential (#1303).
//
// The keyword paths take whatever sits right of `password=`, `token:` or `secret:` as a candidate,
// and the key corroborates it, so a value that only points at a credential, hides one in ciphertext
// or names one scored HIGH like a password. Five families, each a named rule below:
//
//   - a template action (`{{ .Values.smtp.password | b64enc }}`, `{% ... %}`, `<% ... %>`): the text
//     of the tool that fills a value in, not the value;
//   - ciphertext and pointers into a secret store (`ENC(...)`, `ENC[AES256_GCM,...]`,
//     `vault:v1:...`, `{cipher}...`, `ref+vault://...`, `op://...`, and an ARN or the part of one a
//     secret word leaves as the value): the bytes are not the secret;
//   - a value that is one reference and nothing else (`$NAME`, `${NAME}`, `%NAME%`, a `$(...)` or
//     backtick command whose value is not in the file, and a tool's own lookup of the environment,
//     `os.environ/NAME` and `%env(NAME)%`), and such a reference after a literal too short to be
//     reported on its own (`AWS4$AWS_SECRET_ACCESS_KEY`);
//   - a name: of a secret or of a key inside one under a key that holds such a name
//     (`existingSecret: name-of-existing-secret`), an upper-case identifier of two or more words, a
//     rooted path, an OAuth URN, a placeholder in angle brackets, a signing key's fingerprint under the
//     key that names it, the host of a URL after an empty password;
//   - a piece of code the cut left behind (`substr($0`, `RLENGTH)`, `get_secret_value(`), a shell
//     pipeline, a query fragment.
//
// notACredential is applied once per candidate in processScopedCandidates, to every candidate except
// the structural sources, whose grammars already decide what a value is. Each rule reads the
// candidate's own bytes, and where the shape is only a name when the key says so, the key directly
// before it. It never reads the file name or any other line, so a credential cannot be relabelled
// into one of these shapes except by being written as one.
//
// Two things are not given up, because they are credentials: a weak or sample secret under a key that
// holds the secret (`my-secret-token` under `client_secret`, `super-secret-key` under `JWT_SECRET`), and
// a command that carries the value (`$(echo Zx8nB3vM1qW5eR7t)`). What each rule does give up is a real
// credential that has the shape, and is stated at the rule.

// notALiteralRule is one named shape.
type notALiteralRule struct {
	name  string
	match func(in *shapeInput) bool
	// generated marks the three shapes that are generated-looking by nature: ciphertext, a pointer
	// with an identifier in it, a key's fingerprint. Every other rule reads a candidate as a
	// reference, a name or code, and does not apply to one that holds a generated-looking word
	// (holdsGeneratedWord): `{{ include "x" (dict "password" "Zx8nB3vM1qW5eR7t") }}`,
	// `&next=Zx8nB3vM1qW5eR7t` and `/zx8nb3vm/1qw5er7t` keep the reading they had.
	generated bool
}

// shapeInput is what a rule may read about one candidate.
type shapeInput struct {
	text       string // the candidate, as reported, with the punctuation of its capture
	line       string
	start, end int
	// key is the key directly before the value, lower case with `_`, `-` and a leading path
	// removed (`existingSecret` -> `existingsecret`, `KAFKA_SSL_KEY_CREDENTIALS` ->
	// `kafkasslkeycredentials`); "" for a value with no key before it.
	key string
	// keyWords are the words of that key, lower case, split at `_`, `-` and at the humps of camel case
	// (`keystorePasswordSecretKey` -> keystore, password, secret, key; `KAFKA_SSL_KEY_CREDENTIALS` ->
	// kafka, ssl, key, credentials). The name rules read a key by its words, so that `MONKEY_SECRET_KEY`
	// is not read as a key that ends in the word `key` before `secret key`.
	keyWords []string
	// listKey is the same for the key that governs a list item (`secrets:` above `- db-password`).
	listKey string
	// listItem is true when the line is a bare list item whose value is the candidate.
	listItem bool
	// expressions is nonLiteralValue's flag: the file is not one the #753 gate parses.
	expressions bool
	shapes      *lineShapes
}

// notALiteralRules is the list, in the order the shapes are tried.
var notALiteralRules = []notALiteralRule{
	{name: "template-action", match: ruleTemplateAction},
	{name: "ciphertext", match: ruleCiphertext, generated: true},
	{name: "secret-store-pointer", match: ruleSecretStorePointer, generated: true},
	{name: "single-reference", match: ruleSingleReference},
	{name: "literal-before-reference", match: ruleLiteralBeforeReference},
	{name: "upper-identifier", match: ruleUpperIdentifier},
	{name: "name-under-reference-key", match: ruleNameUnderReferenceKey},
	{name: "name-list-item", match: ruleNameListItem},
	{name: "rooted-path", match: ruleRootedPath},
	{name: "oauth-urn", match: ruleOAuthURN},
	{name: "url-host", match: ruleURLHost},
	{name: "angle-placeholder", match: ruleAnglePlaceholder},
	{name: "key-fingerprint", match: ruleKeyFingerprint, generated: true},
	{name: "cut-command-substitution", match: ruleCutCommandSubstitution},
	{name: "cut-call", match: ruleCutCall},
	{name: "shell-pipeline", match: ruleShellPipeline},
	{name: "query-fragment", match: ruleQueryFragment},
}

// notACredential returns the name of the rule that says the candidate is not a credential, or "".
func notACredential(cand scopedCandidate, line, govKeyLine string, expressions bool, shapes *lineShapes) string {
	text, end := cand.text, cand.end
	// #1268: a value that runs on through a glued `#`, `;` or `,` is reported whole, so the whole value
	// is what a rule has to match. `CHANGE_ME_NOW#` and a password after it is not an upper-case
	// identifier, and `/etc/app/token#` and a password is not a path; `ref+vault://secret/db#password`
	// is a pointer with or without its fragment.
	if cand.grownEnd > cand.end && cand.grownEnd <= len(line) {
		text, end = line[cand.start:cand.grownEnd], cand.grownEnd
	}
	in := shapeInput{
		text: text, line: line, start: cand.start, end: end,
		expressions: expressions, shapes: shapes,
	}
	in.loadKey(govKeyLine)
	holdsGenerated := holdsGeneratedWord(text)
	for _, r := range notALiteralRules {
		if holdsGenerated && !r.generated {
			continue
		}
		if r.match(&in) {
			return r.name
		}
	}
	return ""
}

// holdsGeneratedWord reports whether one of the words of v looks generated (isGeneratedWord), the
// words being what blanks, quotes and the shell's operators leave (isCommandWordBreak). One pass.
func holdsGeneratedWord(v string) bool {
	for _, w := range strings.FieldsFunc(v, isCommandWordBreak) {
		if isGeneratedWord(w) {
			return true
		}
	}
	return false
}

// loadKey reads the key before the value, or the key that governs a bare list item.
func (in *shapeInput) loadKey(govKeyLine string) {
	in.key, in.keyWords = keyBefore(in.line, in.start)
	if in.key == "" && govKeyLine != "" && bareListItem(in.line) != "" {
		in.listItem = true
		in.listKey = normalizedBareKey(govKeyLine)
	}
}

// ---------------------------------------------------------------- the key before a value

// keyScanMax bounds the walk back over a key.
const keyScanMax = 160

func isKeyByte(b byte) bool {
	return b == '_' || b == '-' || b == '.' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// normalizedKeyBefore is keyBefore without the words.
func normalizedKeyBefore(line string, start int) string {
	k, _ := keyBefore(line, start)
	return k
}

// keyBefore returns the key that the value starting at line[start] is assigned to, lower case with
// `_` and `-` removed and a dotted path cut to its last part, or "", and that key's words.
func keyBefore(line string, start int) (string, []string) {
	i := start
	if i > 0 && (line[i-1] == '"' || line[i-1] == '\'') {
		i--
	}
	for i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
		i--
	}
	if i == 0 || (line[i-1] != '=' && line[i-1] != ':') {
		return "", nil
	}
	i--
	for i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
		i--
	}
	if i > 0 && (line[i-1] == '"' || line[i-1] == '\'') {
		i--
	}
	end := i
	for i > 0 && end-i < keyScanMax && isKeyByte(line[i-1]) {
		i--
	}
	return normalizeKey(line[i:end]), splitKeyWords(line[i:end])
}

// splitKeyWords returns the words of a key in lower case: the last part of a dotted path, split at
// `_` and `-`, at a lower-case letter or digit followed by an upper-case one (`tlsSecret`), and
// before the last capital of a run that a lower-case letter follows (`SSLKey` -> ssl, key).
func splitKeyWords(k string) []string {
	if i := strings.LastIndexByte(k, '.'); i >= 0 {
		k = k[i+1:]
	}
	var words []string
	start := 0
	flush := func(end int) {
		if end > start {
			words = append(words, strings.ToLower(k[start:end]))
		}
	}
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c == '_' || c == '-':
			flush(i)
			start = i + 1
		case i > start && isUpper(c) && !isUpper(k[i-1]):
			flush(i)
			start = i
		case i > start && isUpper(c) && isUpper(k[i-1]) && i+1 < len(k) && isLower(k[i+1]):
			flush(i)
			start = i
		}
	}
	flush(len(k))
	return words
}

// normalizedBareKey is normalizeKey of the key of a line that holds nothing but a key: `secrets:`.
func normalizedBareKey(line string) string {
	t := strings.TrimSpace(line)
	t = strings.TrimSuffix(t, ":")
	t = strings.Trim(t, `"'`)
	t = strings.TrimSpace(strings.TrimPrefix(t, "- "))
	if len(t) > keyScanMax {
		return ""
	}
	return normalizeKey(t)
}

func normalizeKey(k string) string {
	if i := strings.LastIndexByte(k, '.'); i >= 0 {
		k = k[i+1:]
	}
	var b strings.Builder
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c == '_' || c == '-' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// bareListItem returns the value of a line that is `- value`, or "".
func bareListItem(line string) string {
	t := strings.TrimLeft(line, " \t")
	rest, ok := strings.CutPrefix(t, "- ")
	if !ok {
		return ""
	}
	return strings.Trim(strings.TrimSpace(rest), `"'`)
}

// ---------------------------------------------------------------- template actions

// lineShapes holds what one line's candidates share, computed once on the first candidate that
// needs it, so a line of K candidates costs one pass over the line and not K.
type lineShapes struct {
	done    bool
	actions [3][]actionSpan // {{ }}, {% %}, <% %>
}

type actionSpan struct{ open, end int } // [open, end): end is past the closer

var actionDelims = [3][2]string{{"{{", "}}"}, {"{%", "%}"}, {"<%", "%>"}}

func (s *lineShapes) compute(line string) {
	s.done = true
	for k, d := range actionDelims {
		pos := 0
		for pos < len(line) {
			o := strings.Index(line[pos:], d[0])
			if o < 0 {
				break
			}
			from := pos + o + len(d[0])
			c := strings.Index(line[from:], d[1])
			if c < 0 {
				break // an opener with no closer on the line is no action; and no later one has one
			}
			s.actions[k] = append(s.actions[k], actionSpan{open: pos + o, end: from + c + len(d[1])})
			pos = from + c + len(d[1])
		}
	}
}

// actionAround returns the action that holds [start, end) whole, if any.
func (s *lineShapes) actionAround(line string, start, end int) (actionSpan, bool) {
	if !s.done {
		s.compute(line)
	}
	for _, spans := range s.actions {
		i := sort.Search(len(spans), func(i int) bool { return spans[i].end > start })
		if i < len(spans) && spans[i].open <= start && end <= spans[i].end {
			return spans[i], true
		}
	}
	return actionSpan{}, false
}

// literalWordHeads are the words an action may put right before a string literal that is the value:
// `{{ .Values.x | default "word" }}`, `{{ print "word" }}`, `{{ "word" | b64enc }}` (nothing before).
var literalWordHeads = map[string]bool{"default": true, "print": true, "quote": true}

// ruleTemplateAction: the candidate lies inside a template action, unless it is a one-word string
// literal that is the value. Gives up a credential written inside an action as anything but such a
// literal (`{{ "a b c d" | b64enc }}` stays reported as a literal only when it is one word).
func ruleTemplateAction(in *shapeInput) bool {
	span, ok := in.shapes.actionAround(in.line, in.start, in.end)
	if !ok {
		return false
	}
	// The quotes must both lie inside the action: a candidate that starts at the opener, or in the
	// opener's second byte, has no text before it.
	if in.start-1 >= span.open+2 && in.end < span.end && in.line[in.start-1] == in.line[in.end] &&
		(in.line[in.end] == '"' || in.line[in.end] == '\'') && !strings.ContainsAny(in.text, " \t") {
		before := strings.Trim(strings.TrimSpace(in.line[span.open+2:in.start-1]), "-")
		before = strings.TrimSpace(before)
		if before == "" {
			return false
		}
		f := strings.Fields(before)
		last := strings.TrimRight(f[len(f)-1], "(")
		if literalWordHeads[last] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- ciphertext and pointers

var (
	reVaultTransit = regexp.MustCompile(`^vault:v[0-9]+:[A-Za-z0-9+/=_-]{8,}$`)
	reSpringCipher = regexp.MustCompile(`^\{cipher\}(?:\{key:[^}\s]+\})?[A-Za-z0-9+/=]{16,}$`)
	reKMSBlob      = regexp.MustCompile(`^AQ[EI]CAH[A-Za-z0-9+/=]{40,}$`)
	reRefStore     = regexp.MustCompile(`^ref\+[a-z0-9]+://\S+$`)
	reOnePassword  = regexp.MustCompile(`^op://[^\s/]+/[^\s/]+(?:/\S+)*$`)
	reVaultPath    = regexp.MustCompile(`^vault:[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+(?:#[A-Za-z0-9_.-]+)?$`)
	// reARNHead is how an ARN starts: `arn:`, a partition (`aws`, `aws-cn`, `aws-us-gov`), a service, a
	// region and an account, each closed by a colon. The region and the account may be empty, a
	// wildcard or a placeholder in upper case (`arn:aws:iam::123456789012:`, `arn:aws:s3:::`,
	// `arn:aws:secretsmanager:REGION:ACCOUNT_ID:`).
	reARNHead = regexp.MustCompile(`^arn:aws(?:-[a-z]+)*:[a-z0-9-]+:[A-Za-z0-9_*-]*:[A-Za-z0-9_*-]*:`)
)

// ruleCiphertext: Jasypt `ENC(...)`, SOPS `ENC[AES256_GCM,...`, Vault transit `vault:v1:...`, Spring
// Cloud `{cipher}...`, a KMS blob `AQICAH...`. Gives up a password that starts with `ENC(` and ends
// with `)`, `ENC[AES256_GCM`, or one of the other prefixes with a body of that shape.
func ruleCiphertext(in *shapeInput) bool {
	v := trimValueContext(in.text)
	switch {
	case strings.HasPrefix(in.text, "ENC("):
		return strings.HasSuffix(in.text, ")") && len(in.text) >= 12
	case strings.HasPrefix(in.text, "ENC[AES256_GCM"):
		return true
	case strings.HasPrefix(v, "vault:v"):
		return reVaultTransit.MatchString(v)
	case strings.HasPrefix(v, "{cipher}"):
		return reSpringCipher.MatchString(v)
	case strings.HasPrefix(v, "AQICAH") || strings.HasPrefix(v, "AQECAH"):
		return reKMSBlob.MatchString(v)
	}
	return false
}

// ruleSecretStorePointer: `ref+vault://...`, `op://vault/item/field`, `vault:secret/data/db#key`, and
// an ARN (`arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf`) or the part of one
// that the word `secret` in it leaves as the value (`prod/db-AbCdEf`): an ARN names a resource. Gives
// up a password with one of these prefixes and the shape of a path, and one written in the same word
// as the head of an ARN.
func ruleSecretStorePointer(in *shapeInput) bool {
	v := trimValueContext(in.text)
	switch {
	case strings.HasPrefix(v, "ref+"):
		return reRefStore.MatchString(v)
	case strings.HasPrefix(v, "op://"):
		return reOnePassword.MatchString(v)
	case strings.HasPrefix(v, "vault:"):
		return reVaultPath.MatchString(v)
	}
	return !strings.ContainsAny(v, " \t") && inARN(in.line, in.start)
}

// inARN reports whether the value that starts at line[start] is an ARN or lies in one: it starts as
// an ARN does (reARNHead), or the nearest `arn:` before it does, within maxURNScan bytes, and no
// blank or quote stands between that head and the value. The `arn:` is the start of a word: after
// a letter or a digit (`barn:`) it is not one. Whatever stands before the ARN does not matter, so
// one in a Markdown code span or in a table is read as one in a quoted string is.
func inARN(line string, start int) bool {
	if start > len(line) {
		return false
	}
	if (start == 0 || !isLetterOrDigit(line[start-1])) && reARNHead.MatchString(line[start:]) {
		return true
	}
	from := max(0, start-maxURNScan)
	p := strings.LastIndex(line[from:start], "arn:")
	if p < 0 {
		return false
	}
	p += from
	if p > 0 && isLetterOrDigit(line[p-1]) {
		return false
	}
	return !strings.ContainsAny(line[p:start], " \t\"'") && reARNHead.MatchString(line[p:])
}

func isLetterOrDigit(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// ---------------------------------------------------------------- one reference and nothing else

var (
	reDollarName   = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)
	reBraceName    = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)
	rePercentName  = regexp.MustCompile(`^%[A-Za-z_][A-Za-z0-9_]*%$`)
	reBacktickOnly = regexp.MustCompile("^`[a-z][a-z0-9_./-]* [^`]+`$")
	// reSymfonyEnv is Symfony's lookup of an environment variable, with its processors:
	// `%env(APP_SECRET)%`, `%env(resolve:DATABASE_URL)%`, `%env(default:fallback:NAME)%`.
	reSymfonyEnv = regexp.MustCompile(`^%env\((?:[a-z0-9_]+:)*[A-Za-z_][A-Za-z0-9_]*\)%$`)
	// reLiteLLMEnv is LiteLLM's: `os.environ/OPENAI_API_KEY`.
	reLiteLLMEnv = regexp.MustCompile(`^os\.environ/[A-Za-z_][A-Za-z0-9_]*$`)
	// reEnvReference is a reference to a name written as an environment variable is, in upper case
	// and of two or more words: `$AWS_SECRET_ACCESS_KEY`, `${CI_JOB_TOKEN}`.
	reEnvReference = regexp.MustCompile(`^\$(?:[A-Z]{2,}(?:_[A-Z]{2,})+|\{[A-Z]{2,}(?:_[A-Z]{2,})+\})$`)
)

// ruleSingleReference: the value is `$NAME`, `${NAME}`, `$(...)` whole, a backtick command whole, or
// `%NAME%`. A backtick pair is a command only when it holds a lower-case command word and an
// argument: in a source file, and in a Markdown code span, it is a string. A word that starts with a
// reference and goes on, `${A:-word}`, `$$` and a reference beside a literal keep the reading #1282
// gives them.
//
// A command substitution is a reference only when the value is not in the file. `$(mktemp)` and
// `$(vault read -field=password secret/db)` are; `$(echo Zx8nB3vM1qW5eR7t)` and
// `$(printf '%s' 'Lm4kJ9hG2fD6sA8p')` carry the value and keep the reading they had
// (substitutionHoldsLiteral).
//
// Two tools write their own lookup of an environment variable, and it is one reference too:
// Symfony's `%env(APP_SECRET)%` and LiteLLM's `os.environ/OPENAI_API_KEY`. Gives up nothing a person
// can write as one reference and mean as a password, except `%NAME%`, a backtick pair and these two.
func ruleSingleReference(in *shapeInput) bool {
	v := in.text
	if v == "" {
		return false
	}
	switch v[0] {
	case '$':
		if reDollarName.MatchString(v) || reBraceName.MatchString(v) {
			return true
		}
		// `$$(...)` is Compose's escaped substitution: the shell in the container runs it.
		if strings.HasPrefix(v, "$$(") {
			v = v[1:]
		}
		return wholeCommandSubstitution(v) && !substitutionHoldsLiteral(v[2:len(v)-1])
	case '%':
		return rePercentName.MatchString(v) || reSymfonyEnv.MatchString(v)
	case '`':
		return reBacktickOnly.MatchString(v) && !substitutionHoldsLiteral(v[1:len(v)-1])
	case 'o':
		return reLiteLLMEnv.MatchString(v)
	}
	return false
}

// ruleLiteralBeforeReference: a reference after a literal that is too short to be reported on its
// own. `AWS4$AWS_SECRET_ACCESS_KEY` is the head of a signing key and the name of the variable that
// holds the secret, `Bearer $(kubectl get secret ...)` the name of a scheme and a command: the file
// holds fewer bytes of the value than generatedWordMin, the shortest value the check reports. The
// reference runs to the end of the value and is one of two kinds:
//
//   - `$NAME` or `${NAME}` whose name is written as an environment variable is, in upper case and of
//     two or more words (reEnvReference). A `$` and a word inside a password (`Pass$Word1`,
//     `Admin$ECRET`) is not that;
//   - a command substitution that starts with a lower-case command word and a blank, whole or cut by
//     a quote, whose command carries no literal (substitutionHoldsLiteral), as for
//     ruleCutCommandSubstitution. `x$(echo Zx8nB3vM1qW5eR7t)` keeps the reading it had.
//
// A literal of generatedWordMin bytes or more before the reference is a value on its own, weak or
// not, and keeps its reading (`hunter22$SUFFIX_NAME`), and so does anything after the reference
// (`a$SOME_NAME-b`). Gives up a password of fewer than eight bytes before a `$` and an upper-case
// name of two or more words, or before `$(`, a command word and a blank.
func ruleLiteralBeforeReference(in *shapeInput) bool {
	v := in.text
	p := strings.IndexByte(v, '$')
	if p <= 0 || p >= generatedWordMin || v[p-1] == '\\' {
		return false
	}
	ref := v[p:]
	// The punctuation a capture carries in from its context (trimValueContext) is not part of the name.
	if reEnvReference.MatchString(strings.TrimRight(ref, "`;,)")) {
		return true
	}
	if !reCutSubstitution.MatchString(ref) {
		return false
	}
	if end := substitutionEnd(ref); end != -1 && end != len(ref) {
		return false // the substitution closes and the value goes on: a literal after a reference
	}
	return !substitutionHoldsLiteral(substitutionOnLine(in.line, in.start+p))
}

var (
	// reShellReference is a reference inside a command: `$NAME`, `${NAME...}`, `$1`, `$@`.
	reShellReference = regexp.MustCompile(`\$(?:\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!$-])`)
	// rePrintfDirective is a printf conversion (`%s`, `%-8d`, `%%`) or a backslash escape (`\n`, `\033`).
	rePrintfDirective = regexp.MustCompile(`%[-+ 0#]*[0-9]*(?:\.[0-9]+)?[A-Za-z%]|\\[A-Za-z0-9]+`)
)

// substitutionHoldsLiteral reports whether the command of a `$(...)` or backtick substitution carries a
// literal into its output, so that the value is in the file after all:
//
//   - a word that looks generated (isGeneratedWord), quoted or not, anywhere in the command:
//     `echo Zx8nB3vM1qW5eR7t`, `printf '%s' 'Lm4kJ9hG2fD6sA8p'`, `base64 -d <<< 'TG00a0o5aEcyZkQ2'`;
//   - an argument of `echo` or `printf`, the two commands that write their arguments, that is not an
//     option, a format or a reference: `echo "admin:hunter2" | base64`.
//
// `echo "$DB_PASSWORD"`, `printf '%s:%s' "$USER" "$PASS"`, `cat /run/secrets/db-password`, `mktemp`,
// `openssl rand -base64 24` and `vault read -field=password secret/db` hold none. One pass over cmd.
func substitutionHoldsLiteral(cmd string) bool {
	return holdsGeneratedWord(cmd) || writesALiteralArgument(cmd)
}

// isCommandWordBreak splits a command into words for isGeneratedWord: blanks, quotes and the shell's
// operators, and `=` and `,`, so that the value of `--from-literal=password=<v>` is a word.
func isCommandWordBreak(r rune) bool {
	switch r {
	case ' ', '\t', '\'', '"', '`', '|', ';', '&', '<', '>', '(', ')', '=', ',':
		return true
	}
	return false
}

// generatedWordMin is the shortest word isGeneratedWord judges, the floor every unquoted value has.
const generatedWordMin = 8

// generatedWordChanges is the least number of places where a generated word goes from one class of
// character to another (lower-case letter, upper-case letter, digit).
const generatedWordChanges = 5

// generatedHexRun and generatedBase32Run are the shortest runs of hex digits and of upper-case base32
// characters that are generated by their alphabet alone, whatever the order of their characters: 80
// bits either way, which is the shortest one-time-password seed in use (16 base32 characters) and
// more than the hex alphabet written out (`0123456789abcdef`, 16) or the identifier of a cloud
// resource (`i-0abcdef1234567890`, 17).
const (
	generatedHexRun    = 20
	generatedBase32Run = 16
)

// isGeneratedWord reports a word of at least generatedWordMin bytes that has the shape of generated
// bytes, not of a command, an option, a path or an identifier: its characters change class often
// (changesClassOften), or it holds a long run of hex digits or of base32 characters
// (holdsEncodedRun). Two passes over the word.
func isGeneratedWord(w string) bool {
	return len(w) >= generatedWordMin && (changesClassOften(w) || holdsEncodedRun(w))
}

// changesClassOften reports a word whose characters change class (lower-case letter, upper-case
// letter, digit) at generatedWordChanges places or more, and at two of every five neighbouring pairs
// or more. Random characters of [A-Za-z0-9] change class at about three pairs of five; a name changes
// at a word boundary only (`Le_PKCS8Password` and `tokenEnvVar` at 4 pairs,
// `copyToStringFromInputStream` at 10 of 26, `secp384r1` at 3 of 8, `ami-0abcdef1234567890` at 2 of
// 18). A byte that is neither a letter nor a digit separates pairs and is no change.
func changesClassOften(w string) bool {
	const other, lower, upper, digit = 0, 1, 2, 3
	pairs, changes, prev := 0, 0, other
	for i := 0; i < len(w); i++ {
		class := other
		switch c := w[i]; {
		case c >= 'a' && c <= 'z':
			class = lower
		case c >= 'A' && c <= 'Z':
			class = upper
		case c >= '0' && c <= '9':
			class = digit
		}
		if class != other && prev != other {
			pairs++
			if class != prev {
				changes++
			}
		}
		prev = class
	}
	return changes >= generatedWordChanges && changes*5 >= pairs*2
}

// holdsEncodedRun reports a word that holds generatedHexRun hex digits in a row, all in one case, or
// generatedBase32Run base32 characters in a row, in upper case (A to Z, 2 to 7), with a letter and a
// digit among them and not written in order.
//
// changesClassOften does not see such a value: hex has two classes of character and upper-case base32
// mostly one, so it reads a random hex key of 32 characters as generated three times in four and a
// random base32 seed of 16 characters one time in three, by where the digits happen to fall. The key
// it did not read was then a name to every rule, and was dropped. The alphabet and the length say it
// instead: a run of hex that long with a letter and a digit was generated, if not always in secret (a
// digest, a commit and a fingerprint were too).
//
// Not read: an alphabet written out or one character repeated (`0123456789abcdef0123456789abcdef`,
// `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`: the bytes of the run go down at one place at most), base32 in
// lower case, which is also how several tools write their identifiers, and a run with no digit or no
// letter (a number, a word). Read as generated, and so keeping the reading it had: an upper-case name
// of sixteen characters or more with a digit from 2 to 7 and no separator in it
// (`SHA256WITHRSAENCRYPTION`).
func holdsEncodedRun(w string) bool {
	var hexLower, hexUpper, base32 encodedRun
	for i := 0; i < len(w); i++ {
		c := w[i]
		isDigit := c >= '0' && c <= '9'
		isUpper := c >= 'A' && c <= 'Z'
		// Each run takes every byte, so no `||` between the three calls.
		a := hexLower.next(c, isDigit || c >= 'a' && c <= 'f', isDigit, generatedHexRun)
		b := hexUpper.next(c, isDigit || c >= 'A' && c <= 'F', isDigit, generatedHexRun)
		d := base32.next(c, isUpper || c >= '2' && c <= '7', isDigit, generatedBase32Run)
		if a || b || d {
			return true
		}
	}
	return false
}

// encodedRunFalls is the least number of places where a byte of an encoded run is lower than the byte
// before it. A value of 16 random characters has about seven; an alphabet written out has none, and
// one written twice has one.
const encodedRunFalls = 2

// encodedRun counts the bytes of one alphabet that follow one another, whether a letter and a digit
// are among them, and the places where a byte is lower than the one before it.
type encodedRun struct {
	n, falls      int
	prev          byte
	letter, digit bool
}

// next takes the next byte c of the word: in says whether it belongs to the alphabet, and isDigit
// whether it is a digit. It reports whether the run now has min bytes or more, a letter, a digit and
// encodedRunFalls falls. A byte outside the alphabet ends the run.
func (r *encodedRun) next(c byte, in, isDigit bool, min int) bool {
	if !in {
		*r = encodedRun{}
		return false
	}
	if r.n > 0 && c < r.prev {
		r.falls++
	}
	r.n, r.prev = r.n+1, c
	if isDigit {
		r.digit = true
	} else {
		r.letter = true
	}
	return r.n >= min && r.letter && r.digit && r.falls >= encodedRunFalls
}

// writesALiteralArgument reports whether cmd starts with `echo` or `printf` and gives it an argument
// that holds a letter or a digit once options, references, nested substitutions, printf conversions
// and backslash escapes are taken away. Only the first command is read, up to its first `|`, `;`, `&`,
// `<` or `>` outside quotes: what comes after is another command's words.
func writesALiteralArgument(cmd string) bool {
	cmd = strings.TrimLeft(cmd, " \t")
	rest, ok := strings.CutPrefix(cmd, "echo")
	if !ok {
		if rest, ok = strings.CutPrefix(cmd, "printf"); !ok {
			return false
		}
	}
	if rest == "" || rest[0] != ' ' && rest[0] != '\t' {
		return false
	}
	args := firstCommandArguments(rest)
	args = reShellReference.ReplaceAllString(args, " ")
	args = rePrintfDirective.ReplaceAllString(args, " ")
	for _, w := range strings.Fields(args) {
		if w[0] == '-' {
			continue // an option
		}
		for i := 0; i < len(w); i++ {
			if c := w[i]; c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				return true
			}
		}
	}
	return false
}

// firstCommandArguments returns the words of the first command of s with the quotes taken off and
// every nested `$(...)` taken out, up to the first operator outside quotes. One pass over s.
func firstCommandArguments(s string) string {
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
				b.WriteByte(' ')
			} else {
				b.WriteByte(c)
			}
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			depth := 0
			j := i + 1
			for ; j < len(s); j++ {
				if s[j] == '(' {
					depth++
				} else if s[j] == ')' {
					if depth--; depth == 0 {
						break
					}
				}
			}
			i = j
			b.WriteByte(' ')
		case quote == '"':
			if c == '"' {
				quote = 0
				b.WriteByte(' ')
			} else {
				b.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote = c
			b.WriteByte(' ')
		case c == '|' || c == ';' || c == '&' || c == '<' || c == '>':
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// wholeCommandSubstitution reports `$(` ... `)` with the parentheses balanced and the first `(`
// closed by the last byte.
func wholeCommandSubstitution(v string) bool {
	return len(v) >= 4 && substitutionEnd(v) == len(v)
}

// substitutionEnd returns the index just past the `)` that closes the `$(` v starts with, or -1 when v
// does not start with `$(` or the substitution is still open where v ends.
func substitutionEnd(v string) int {
	if len(v) < 2 || v[0] != '$' || v[1] != '(' {
		return -1
	}
	depth := 0
	for i := 1; i < len(v); i++ {
		switch v[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// ---------------------------------------------------------------- names

var (
	reUpperIdent    = regexp.MustCompile(`^[A-Z]{2,}(?:_[A-Z]{2,})+$`)
	reKebabName     = regexp.MustCompile(`^[a-z]+(?:[-_][a-z]+)+$`)
	reRootedPath    = regexp.MustCompile(`^/[a-z][a-z0-9_.-]*(?:/[a-z][a-z0-9_.-]*)+$`)
	reURN           = regexp.MustCompile(`^urn:[a-z0-9][a-z0-9-]*(?::[A-Za-z0-9._-]+)+$`)
	reAngleLower    = regexp.MustCompile(`^<[a-z]+(?:[-_][a-z]+)+>$`)
	reAngleUpper    = regexp.MustCompile(`^<[A-Z]+(?:_[A-Z]+)+>$`)
	reUpperHex40    = regexp.MustCompile(`^[0-9A-F]{40}$`)
	reCutCallOpen   = regexp.MustCompile(`^[a-z][a-z_]{2,}\(\$[A-Za-z0-9_]*,?$`)
	reCutCallClose  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{6,}\)$`)
	reQueryFragment = regexp.MustCompile(`^&[A-Za-z_][A-Za-z0-9_.-]*=`)
)

// secretWords are the words that make a lower-case name a name of a secret.
var secretWords = map[string]bool{
	"password": true, "passwd": true, "secret": true, "secrets": true, "token": true, "tokens": true,
	"key": true, "keys": true, "creds": true, "credential": true, "credentials": true, "cert": true,
	"certificate": true, "keystore": true, "truststore": true, "passphrase": true,
}

// referenceKeyKind says what a key holds when it holds a name and not a secret.
type referenceKeyKind int

const (
	// notAReferenceKey: the key holds the secret itself, or nothing says otherwise. `secret`,
	// `client_secret`, `JWT_SECRET`, `SECRET_KEY`, `credentials` and `ADMIN_CREDENTIALS` are all this:
	// a weak or sample secret under them (`my-secret-token` under `client_secret`) is still a secret.
	notAReferenceKey referenceKeyKind = iota
	// namesASecret: the key holds the name of a secret or of a key inside one.
	namesASecret
	// namesACredentialsFile: the key holds the name of a credentials file.
	namesACredentialsFile
)

// keyWordsOfASecret are the words that, right before `secret key` or `credentials` in a key, say
// that the key points at where that secret lives.
var keyWordsOfASecret = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "token": true, "secret": true, "key": true,
	"keystore": true, "truststore": true, "cert": true, "certificate": true,
}

// secretHoldsWords are the words that, right before `secret` at the end of a key, say what a
// Kubernetes Secret holds, where that is no credential: `initScriptsSecret` and
// `startdbScriptsSecret` name the Secret that holds scripts, `certificatesSecret` the one that holds
// certificates, `extraEnvVarsSecret` the one that holds environment variables. `passwords` is not
// here: a key that ends `passwords secret` can be the secret passwords are hashed with.
var secretHoldsWords = map[string]bool{"scripts": true, "certificates": true, "vars": true}

// referenceKey classifies the key before a value, given lower case without separators (key) and as
// words (words):
//
//   - `existing...Secret(s)` (`existingSecret`, `existingPasswordSecret`), `...tlsSecret(s)` and
//     `...<scripts, certificates, vars>Secret(s)` (secretHoldsWords): the name of a Kubernetes Secret;
//   - `<secret word>SecretKey` (`keystorePasswordSecretKey`): the name of the key inside a Secret that
//     holds that password. `SECRET_KEY`, `JWT_SECRET_KEY` and `AWS_SECRET_KEY` hold the secret;
//   - `<secret word>Credentials` or `...Creds` (`KAFKA_SSL_KEYSTORE_CREDENTIALS`): the name of a
//     credentials file. `credentials` and `ADMIN_CREDENTIALS` hold the secret.
func referenceKey(key string, words []string) referenceKeyKind {
	n := len(words)
	if n == 0 {
		return notAReferenceKey
	}
	last := words[n-1]
	lastIsSecret := strings.HasSuffix(last, "secret") || strings.HasSuffix(last, "secrets")
	switch {
	case lastIsSecret && strings.HasPrefix(key, "existing"):
		return namesASecret
	case last == "tlssecret" || last == "tlssecrets":
		return namesASecret
	case n >= 2 && (last == "secret" || last == "secrets") && (words[n-2] == "tls" || secretHoldsWords[words[n-2]]):
		return namesASecret
	case n >= 3 && last == "key" && words[n-2] == "secret" && keyWordsOfASecret[words[n-3]]:
		return namesASecret
	case n >= 2 && (last == "credentials" || last == "creds") && keyWordsOfASecret[words[n-2]]:
		return namesACredentialsFile
	}
	return notAReferenceKey
}

// namesCredentials reports a lower-case kebab or snake name whose last word is `creds` or
// `credentials`: `kafka_keystore_creds`.
func namesCredentials(v string) bool {
	if !reKebabName.MatchString(v) {
		return false
	}
	i := strings.LastIndexAny(v, "-_")
	return v[i+1:] == "creds" || v[i+1:] == "credentials"
}

// holdsSecretWord reports a kebab or snake name in lower case that has a word of secretWords.
func holdsSecretWord(v string) bool {
	if !reKebabName.MatchString(v) {
		return false
	}
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '_' }) {
		if secretWords[w] {
			return true
		}
	}
	return false
}

// ruleUpperIdentifier: `AWS_SECRET_ACCESS_KEY`, `YOUR_APP_SECRET`: two or more upper-case words of
// letters only. Gives up an upper-case password made of letters and underscores, which no generator
// produces.
func ruleUpperIdentifier(in *shapeInput) bool {
	return reUpperIdent.MatchString(trimValueContext(in.text))
}

// ruleNameUnderReferenceKey: a lower-case kebab or snake name under a key that holds a name and not a
// secret (referenceKey): a name with a secret word under `existingSecret`, `tlsSecret`,
// `initScriptsSecret` or `keystorePasswordSecretKey`, and a name that ends in `creds` or `credentials` under
// `..._KEYSTORE_CREDENTIALS`. A kebab word under a key that holds the secret (`password:`,
// `client_secret:`, `JWT_SECRET=`, `SECRET_KEY=`, `credentials:`) is not this: a weak secret is still a
// secret. Gives up a lower-case passphrase of words that holds one of secretWords under one of the
// three key shapes that name a Secret.
func ruleNameUnderReferenceKey(in *shapeInput) bool {
	switch referenceKey(in.key, in.keyWords) {
	case namesASecret:
		return holdsSecretWord(trimValueContext(in.text))
	case namesACredentialsFile:
		return namesCredentials(trimValueContext(in.text))
	}
	return false
}

// listKeyOfSecretNames is the one key whose bare list items are names of secrets: `secrets:`, as a
// Compose service lists the secrets it is given. A list under `passwords:`, `tokens:`, `credentials:`
// or `client_secrets:` is a list of secrets.
const listKeyOfSecretNames = "secrets"

// ruleNameListItem: a lower-case kebab or snake name with a secret word as a bare list item under
// `secrets:` (`- db-password`).
func ruleNameListItem(in *shapeInput) bool {
	if !in.listItem || in.listKey != listKeyOfSecretNames {
		return false
	}
	return holdsSecretWord(trimValueContext(in.text))
}

// ruleRootedPath: `/etc/kafka/secrets`, `/run/secrets/db-password`: a path of two or more segments
// in lower case. A path with a generated-looking segment never reaches this rule (holdsGeneratedWord).
// Gives up a password that is a path of lower-case names.
func ruleRootedPath(in *shapeInput) bool {
	return reRootedPath.MatchString(trimValueContext(in.text))
}

// maxURNScan bounds the walk back to the start of the word a value sits in.
const maxURNScan = 256

// ruleOAuthURN: a URN (`urn:ietf:params:oauth:grant-type:token-exchange`), or the part of one the
// `oauth` stem leaves as the value (`grant-type:token-exchange`). Gives up a password that starts
// `urn:` and has only URN characters.
func ruleOAuthURN(in *shapeInput) bool {
	v := trimValueContext(in.text)
	if reURN.MatchString(v) {
		return true
	}
	i := in.start
	for i > 0 && in.start-i < maxURNScan {
		switch in.line[i-1] {
		case ' ', '\t', '"', '\'', '=', ',', ';', '(', '[', '{':
			goto found
		}
		i--
	}
found:
	return strings.HasPrefix(in.line[i:], "urn:") && strings.HasSuffix(in.line[i:in.start], "oauth:") &&
		!strings.ContainsAny(v, " \t")
}

// ruleURLHost: the host of a URL, read as a value because the user before it is a reference with a
// secret word and the password is empty: `https://$AD_API_KEY:@api.alwaysdata.com/v1` gives
// `@api.alwaysdata.com/v1`. The candidate starts at the `@` that ends the user info, the byte before
// it is the `:` of the empty password, and the user info goes back to `://` with no blank, quote, `/`
// or `@` in it, over maxURNScan bytes at most. What follows the `@` starts a host and holds no
// second `@`, so a password that begins with `@` (`://user:@Passw0rd@host`) is not this, and neither
// is one under a key (`password: @Passw0rd`). Gives up nothing: a URL has no other reading of these
// bytes.
func ruleURLHost(in *shapeInput) bool {
	v := in.text
	if len(v) < 2 || v[0] != '@' || !isLetterOrDigit(v[1]) || strings.ContainsAny(v[1:], "@ \t\"'") {
		return false
	}
	i := in.start
	if i < 4 || i > len(in.line) || in.line[i-1] != ':' {
		return false
	}
	for i--; i > 0 && in.start-i < maxURNScan; i-- {
		switch in.line[i-1] {
		case '/':
			return i >= 3 && in.start-i >= 2 && in.line[i-3:i] == "://"
		case ' ', '\t', '"', '\'', '@':
			return false
		}
	}
	return false
}

// reAngleWord is one word of letters in one case between angle brackets.
var reAngleWord = regexp.MustCompile(`^<(?:[a-z]+|[A-Z]+)>$`)

// ruleAnglePlaceholder: `<my-registration-token>`, `<YOUR_RECAPTCHA_PRIVATE_KEY>`: two or more words
// in one case, or one word that is a secret word (`<PASSWORD>`, `<token>`): the placeholder says what
// kind of value goes there. `<Sup3r-S3cret>` is not one, and neither is one word that is no secret
// word (`<secretvalue>`). Gives up a password that is a secret word between angle brackets.
func ruleAnglePlaceholder(in *shapeInput) bool {
	v := in.text
	if len(v) <= 4 || v[0] != '<' {
		return false
	}
	if reAngleLower.MatchString(v) || reAngleUpper.MatchString(v) {
		return true
	}
	return reAngleWord.MatchString(v) && secretWords[strings.ToLower(v[1:len(v)-1])]
}

// fingerprintKeys are the keys (normalised) under which 40 upper-case hex digits are a key's
// identifier: `key='B97B...'` in a Dockerfile that fetches a package-signing key.
func fingerprintKey(k string) bool {
	return k == "key" || k == "keys" || strings.HasSuffix(k, "fingerprint") || strings.HasSuffix(k, "keyid") || strings.HasSuffix(k, "gpgkey")
}

// ruleKeyFingerprint: 40 upper-case hex digits under a key that names a fingerprint or is `key`.
// Gives up an upper-case 40-digit hex API key under `key=`.
func ruleKeyFingerprint(in *shapeInput) bool {
	return in.key != "" && fingerprintKey(in.key) && reUpperHex40.MatchString(trimValueContext(in.text))
}

// ---------------------------------------------------------------- code

// reCutSubstitution opens a command substitution: `$(`, a lower-case command word and a space.
var reCutSubstitution = regexp.MustCompile(`^\$\([a-z][a-z0-9_./-]* `)

// cutSubstitutionScanMax bounds how far past a cut head the rest of its command is read on the line.
const cutSubstitutionScanMax = 512

// ruleCutCommandSubstitution: the head of a command substitution a quote cut off
// (`$(tr -d '\n' < /shared/token | base64 -w 0)` read up to its first quote as `$(tr -d `). It is what
// is left of a whole substitution when the whole is not reported, because the whole's own finding is
// what used to cover it. The head is cut: the `$(` is still open where the candidate ends. A
// substitution that closes inside the candidate and goes on (`$(cat /etc/hostname)-suffix`) is a
// reference beside a literal and keeps the reading it had. The command is read on from the line, to its
// closing parenthesis or cutSubstitutionScanMax bytes, and one that carries a literal
// (`$(printf '%s' 'Lm4kJ9hG2fD6sA8p')`, substitutionHoldsLiteral) keeps its reading too. Gives up a
// password that starts `$(`, a lower-case word and a space, and does not close the parenthesis.
func ruleCutCommandSubstitution(in *shapeInput) bool {
	if !reCutSubstitution.MatchString(in.text) || substitutionEnd(in.text) != -1 {
		return false
	}
	return !substitutionHoldsLiteral(substitutionOnLine(in.line, in.start))
}

// substitutionOnLine returns the command of the `$(` at line[start], to its closing parenthesis or
// cutSubstitutionScanMax bytes, whichever comes first.
func substitutionOnLine(line string, start int) string {
	from := start + 2
	if from > len(line) {
		return ""
	}
	end := min(len(line), from+cutSubstitutionScanMax)
	depth := 1
	for i := from; i < end; i++ {
		switch line[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return line[from:i]
			}
		}
	}
	return line[from:end]
}

// ruleCutCall: the call `substr($0` the cut left without its closer, the closer `RLENGTH)` left
// without its call, a call cut at the quote of its first argument (`get_secret_value(`,
// cutAtFirstArgument), and a call of a dotted chain of identifier words that holds more `(` than `)` and
// whose arguments are identifier words too (`StreamUtils.copyToString(resource.getInputStream()`): the
// value ends at a `;` inside the call. An undotted callee (`Pa55(word`) is not enough, as for
// isDottedCall, and an argument that is anything but identifier words is not either: a quote or a
// backtick opens a string, and the string can be the credential (`fmt.Sprintf(` and a backtick
// literal). Not applied to a file the #753 gate parses, which decides from the lexer; a value the
// gate kept because it starts inside a literal is text, and is judged here.
func ruleCutCall(in *shapeInput) bool {
	if !in.expressions {
		return false
	}
	if reCutCallOpen.MatchString(in.text) || reCutCallClose.MatchString(in.text) {
		return true
	}
	if cutAtFirstArgument(in) {
		return true
	}
	open := strings.IndexByte(in.text, '(')
	if open <= 0 || !isMemberChain(in.text[:open]) || strings.Count(in.text, "(") <= strings.Count(in.text, ")") {
		return false
	}
	for _, arg := range strings.FieldsFunc(in.text[open:], func(r rune) bool { return r == '(' || r == ')' || r == ',' || r == ' ' }) {
		if !reIdentWord.MatchString(arg) && !isMemberChain(arg) {
			return false
		}
	}
	return true
}

// reCalleeAndParen is a function name of two or more words, in snake case or camel case, and the
// parenthesis that opens its call: `get_secret_value(`, `getSecretValue(`.
var reCalleeAndParen = regexp.MustCompile(`^(?:[a-z]+(?:_[a-z]+)+|[a-z]+(?:[A-Z][a-z]+)+)\($`)

// cutAtFirstArgument reports a call cut at the quote of its first argument:
// `db_password = get_secret_value("hub.db.password", None)` gives `get_secret_value(`. The value is
// such a name and its parenthesis (reCalleeAndParen), it is not inside quotes, and the next byte of
// the line is the quote that opens the argument. A callee of one word is not enough (`secret(`,
// `Pa55(`), and a value in quotes is text: `"get_secret_value("` keeps its reading. Gives up an
// unquoted password that is two or more words in snake or camel case and a `(`, with a quote right
// after it.
func cutAtFirstArgument(in *shapeInput) bool {
	if !reCalleeAndParen.MatchString(in.text) || in.end >= len(in.line) || in.start > len(in.line) {
		return false
	}
	if next := in.line[in.end]; next != '"' && next != '\'' {
		return false
	}
	return in.start == 0 || in.line[in.start-1] != '"' && in.line[in.start-1] != '\''
}

// ruleShellPipeline: a value that holds ` | ` and a word after it (`.Values.x | b64enc | quote`,
// `cat /run/secrets/x | base64 -d`). A pipeline that carries a literal (`$(echo Zx8nB3vM1qW5eR7t |
// base64)`, substitutionHoldsLiteral) keeps the reading it had.
func ruleShellPipeline(in *shapeInput) bool {
	if !in.expressions {
		return false
	}
	i := strings.Index(in.text, " | ")
	if i <= 0 || i+3 >= len(in.text) || in.text[i+3] < 'a' || in.text[i+3] > 'z' {
		return false
	}
	if substitutionThenMore(in.text) {
		return false
	}
	return !substitutionHoldsLiteral(commandText(in.text))
}

// substitutionThenMore reports a value that starts with a `$(...)`, a Compose `$$(...)` or a backtick
// command that closes before the value ends: a reference with text after it, which is not a pipeline
// even when the command inside is one (`$(cat /x | tr -d a)-suffix`).
func substitutionThenMore(v string) bool {
	if rest, ok := strings.CutPrefix(v, "$$("); ok {
		v = "$(" + rest
	}
	if strings.HasPrefix(v, "$(") {
		end := substitutionEnd(v)
		return end != -1 && end != len(v)
	}
	if strings.HasPrefix(v, "`") {
		end := strings.IndexByte(v[1:], '`')
		return end != -1 && end+2 != len(v)
	}
	return false
}

// commandText returns v without the opener of a substitution: `$(`, Compose's `$$(` or a backtick.
func commandText(v string) string {
	for _, opener := range []string{"$$(", "$(", "`"} {
		if rest, ok := strings.CutPrefix(v, opener); ok {
			return rest
		}
	}
	return v
}

// ruleQueryFragment: `&name=value`, the next parameter of a query string cut at its `&`.
func ruleQueryFragment(in *shapeInput) bool {
	return in.expressions && reQueryFragment.MatchString(in.text)
}

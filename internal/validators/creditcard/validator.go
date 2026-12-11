// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package creditcard

import (
	stdctx "context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/tabular"
)

// Pre-compiled regex patterns to avoid repeated compilation in hot paths.
var (
	ccMultiSpacePattern = regexp.MustCompile(`\s{2,}`)
	financialPattern    = regexp.MustCompile(`[A-Z][a-z]+\s+[A-Z][a-z]+\s+\d{4}[\s-]?\d{4}`)
)

// intrinsicValueFloor is the confidence a Luhn-valid candidate keeps even when
// the line's keywords score it to zero. The value is deliberately the same 15.0
// the block below uses as the hard *cap* for known test patterns: a candidate
// whose line says "hash"/"timestamp"/"test" is treated as no more credible than
// the most credible known-suspect value, so it sorts to the bottom of LOW and
// out of any `--confidence high,medium` view — but it is still emitted, which is
// what makes redaction cover it. See the application site for why erasure was a
// leak rather than a low-ranked finding.
const intrinsicValueFloor = 15.0

// bareRunCeiling is the highest confidence a BARE digit run (no group separators) may reach
// when nothing names it as a card: no card word on its line, none inside an identifier on the
// line, none in the header of the column it sits in (#802).
//
// calculateConfidence scores the value alone. It starts at 60 and adds +15 for a known vendor
// prefix, +10 for non-repeating digits and +10 for seven or more distinct digits, so a
// Luhn-valid run with a known prefix and seven distinct digits scored 95 HIGH on its digits
// alone. One random run in ten passes Luhn, so a request counter or a row count reached HIGH
// with no evidence that it was a card. Measured on main: "Row counter reached
// 4145723220667500 by the end of the run." reported VISA 95, and so did 13-, 14-, 15- and
// 19-digit runs on lines with no card word.
//
// A ceiling and not a veto, for the reason intrinsicValueFloor gives: only a reported value is
// redacted, and a PAN pasted into a log line with no label is still a PAN. The value stays
// reported and redacted, ranked MEDIUM. 75 is the value the ipaddress validator holds a
// context-free dotted quad to (ambiguousShapeCap), for the same reason: inside MEDIUM, below
// the HIGH boundary of 90.
//
// What clears it, and why the cases it leaves alone are safe:
//   - Group separators. "4145 7232 2066 7500" and "4145-7232-2066-7500" are written the way
//     cards are printed; a counter is not.
//   - A card word, on the line or in a label for the value (see bareRunLabels). It only
//     clears the ceiling; it raises nothing, so a labelled value keeps exactly today's score.
//   - A negative word on the line (hash, order, test, ...). analyzeContextLower has already
//     scored the value to at most intrinsicValueFloor, and the document bridge's largest
//     adjustment (+50, context.GetConfidenceAdjustment) takes that to 65, under this ceiling,
//     so a bound published there could never bind. Leaving those values out keeps their
//     metadata as it was.
const bareRunCeiling = 75.0

// testValueCeiling is the highest confidence a value that is itself a test value may reach: a
// number a processor publishes for its sandbox (published_test_pans.go), a literal on the
// test-pattern list, or a repeating shape. ValidateContent caps such a value here and publishes
// the cap under confidenceCeilingKey, because a cap kept local was lifted by the document bridge:
// measured on main, a repeating-shape Visa capped at 15 was reported at 35 in a CSV row once the
// bridge's tabular boost (+20) had been applied (#883).
//
// Unlike bareRunCeiling this is a property of the value, so it is published whatever the line
// says. The keyword floor (intrinsicValueFloor) publishes nothing: it is a minimum that the
// line's author chose, not a bound on the value.
const testValueCeiling = 15.0

// confidenceCeilingKey is the Match.Metadata key the document bridge reads to apply
// bareRunCeiling or testValueCeiling again after its own context adjustment
// (validators.ConfidenceCeilingKey).
// The bridge raises confidence AFTER this validator returns, so a cap applied only here is
// lifted straight back. Measured on main: a bare unknown-vendor run in a CSV data row scored
// 70 here, below the ceiling, and was reported at 90 HIGH after the bridge's +20. That is why
// the key is published on every held value, not only on the ones the cap lowered (the #545
// lesson in the ipaddress validator).
//
// The literal is duplicated rather than imported, as the ipaddress, ssn and email validators
// do: importing internal/validators would make this package depend on the bridge it feeds.
// bare_run_ceiling_test.go reads the key under the bridge's spelling, so a drift fails there.
const confidenceCeilingKey = "confidence_ceiling"

// panSentenceEnd is the third way the PAN pattern lets a number end (#1113 E1), after its boundary
// class and the end of the line: a '.', '!' or '?' that ends a sentence. A mark ends a sentence when
// the line ends after it (trailing whitespace allowed, so the '\r' of a CRLF line counts) or when
// whitespace and then a letter or a quotation mark follow it. A card number typed into prose ends its
// sentence as often as not: "My card is <PAN>." and "Is the card <PAN>?" reported nothing, while the
// same line with ", thanks" after the number reported the card.
//
// What may follow the mark is what keeps numbers in code and data out: a decimal ("<PAN>.5"), a file
// name ("<PAN>.pdf") and a query string ("<PAN>?x=1") put no whitespace after it, and a float literal
// divided by an expression ("<PAN>. / (1 << 30)") puts a '/' after the whitespace. A letter is any
// Unicode letter; a quotation mark is an ASCII double or single quote, U+2018 to U+201F, or one of
// « » ‹ ›.
// ValidateContentCtx refuses one shape the class admits: a bare run between '=' and '?', which is the
// tail of a Track 2 frame (see the check there).
const panSentenceEnd = `[.!?](?:\s*$|\s+[\p{L}"'\x{2018}-\x{201F}\x{AB}\x{BB}\x{2039}\x{203A}])`

// Validator implements the detector.Validator interface for detecting
// credit card numbers using optimized regex patterns, contextual analysis, and validation algorithms.
// This is the main validator with improved boundary detection, performance, and reduced false positives.
type Validator struct {
	// Improved regex pattern that handles boundaries better
	pattern string
	regex   *regexp.Regexp

	//  BIN ranges using range checks instead of massive maps
	binRanges []BINRange

	// Pre-compiled test patterns for fast rejection
	testPatterns []*regexp.Regexp

	// publishedTestPANs is publishedTestPANSet (published_test_pans.go). A field rather than a
	// direct read of the package set so a test can scan the same content with and without it.
	publishedTestPANs map[string]struct{}

	// Keywords for context analysis
	positiveKeywords []string
	negativeKeywords []string // hard + soft, combined for help/display

	// Two-tier negative keywords. hardNegativeKeywords denote a fundamentally
	// different mathematical/synthetic object (hashes, timestamps, version
	// strings, test fixtures) that is NEVER a payment card, so they suppress the
	// candidate outright. softNegativeKeywords are identifier/label words
	// (account, order, serial, imei, ...) that legitimately share a line with a
	// real card ("Order 5678 paid with card 4111...", "Account Number: 4111...");
	// they suppress ONLY when no positive card keyword co-occurs, so an explicit
	// card word overrides the label rather than dropping a real card.
	hardNegativeKeywords []string
	softNegativeKeywords []string

	// Pre-compiled word-boundary keyword matchers. Built from the slices above,
	// these match a keyword only as a whole word (\bkw\b) so short tokens like
	// "id"/"tel"/"sha" no longer match inside "david"/"hotel"/"sha256" — a
	// substring match there was forcing Luhn-valid cards to -100 (dropped).
	positiveKeywordRegex     *regexp.Regexp
	hardNegativeKeywordRegex *regexp.Regexp
	softNegativeKeywordRegex *regexp.Regexp
	// anyNegativeKeywordRegex matches hard OR soft negatives in one pass, so the
	// no-positive path (where both tiers suppress identically) costs a single
	// scan instead of two — keeping analyzeContextLower at two scans max.
	anyNegativeKeywordRegex *regexp.Regexp

	// Observability
	observer observability.Observer
}

// BINRange represents a range of valid BIN numbers for efficient lookup
type BINRange struct {
	Start  int
	End    int
	Vendor string
}

// NewValidator creates and returns a new Validator instance
// with predefined patterns, keywords, and validation rules for detecting credit card numbers.
func NewValidator() *Validator {
	v := &Validator{
		// Enhanced regex pattern with multiple format support:
		// 1. More specific boundary detection for tabular data
		// 2. Handles various separator patterns (dashes, spaces, none)
		// 3. Prevents detection within larger numbers
		// 4. Supports 15-digit (Amex) and 14-digit (Diners) cards
		// 5. Fixed boundary issue that was causing false matches across columns
		// 6. Added support for space-only separators and no separators
		// 7. Improved quoted string handling
		// 8. '=' and ':' added to the delimiter classes so PANs in config /
		//    key=value / key:value logs (the dominant leak format) are matched.
		// 9. Added bare \d{13} (legacy Visa) and \d{19} (ISO/IEC 7812 extended)
		//    lengths; \d{19} precedes \d{16} so a 19-digit PAN is not truncated.
		// 10. Sentence punctuation (#1113 E1): '#' before the number, '&' after
		//     it, and '.', '!' or '?' after it when it ends a sentence (see
		//     panSentenceEnd). '-', '.', '/' and '_' before and '/' after stay
		//     refused.
		pattern: `(?:^|[\s\t,;|"'(){}[\]<>=:#])(\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}|\d{4}[\s\-]\d{6}[\s\-]\d{5}|\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{3}|\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{2}|\d{4}\s\d{4}\s\d{4}\s\d{4}|\d{4}\s\d{6}\s\d{5}|\d{4}\s\d{4}\s\d{4}\s\d{3}|\d{4}\s\d{4}\s\d{4}\s\d{2}|\d{19}|\d{16}|\d{15}|\d{14}|\d{13})(?:[\s\t,;|"'(){}[\]<>=:&]|` + panSentenceEnd + `|$)`,

		binRanges: initBINRanges(),

		publishedTestPANs: publishedTestPANSet,

		positiveKeywords: []string{
			"credit", "debit", "card", "visa", "mastercard", "amex", "american express",
			"discover", "jcb", "diners", "cardholder", "payment", "transaction",
			"purchase", "expiration", "expiry", "exp", "cvv", "cvc", "ccv",
			"billing", "checkout", "pay", "paid", "pci", "merchant",
		},

		// hardNegativeKeywords mark a fundamentally different mathematical or
		// synthetic object — a hash, a timestamp, a version string, a test
		// fixture — that a Luhn-valid 13-19 digit run may coincidentally match
		// but that is NEVER a payment card. These suppress outright (-100)
		// regardless of any positive keyword on the line.
		hardNegativeKeywords: []string{
			"timestamp", "unix", "epoch", "phone", "tel",
			// "telephone" is kept as an explicit keyword: with whole-word
			// matching "tel" no longer matches inside "telephone", but a phone
			// label is still a legitimate negative signal.
			"telephone",
			"md5", "sha", "hash", "uuid", "guid", "crc", "checksum",
			"version", "build", "test", "example", "fake", "mock", "sample",
		},

		// softNegativeKeywords are identifier/label words that frequently sit
		// on the SAME line as a real card ("Order 5678 paid with card 4111...",
		// "Account Number: 4111 1111 1111 1111", "serial ... visa 4532..."). They
		// suppress ONLY when no positive card keyword co-occurs on the line — an
		// explicit card word overrides the label — so a genuine card labelled
		// with an account/order/serial number is no longer hard-dropped.
		softNegativeKeywords: []string{
			"account", "id", "identifier", "serial", "tracking", "reference",
			"order", "invoice",
			// Synonym clusters the reranker-benchmark corpus proved walk
			// straight past the list above: "S/N" fired at 95 where "serial"
			// was suppressed; same for shipping/logistics and inventory
			// wording. Whole-word matched like the rest ("s/n" matches the
			// token, not letters inside words). Deliberately NOT included:
			// "batch" — POS settlement receipts print "BATCH NNNN" beside a
			// REAL card (regression-verified against the corpus), and it fired
			// zero decoys, so it is pure false-suppression risk.
			"s/n", "sn#", "nameplate", "waybill", "parcel",
			"booking", "barcode", "asset", "asset tag", "sku",
			"part", "designator", "receipt", "session", "token",
			// Device/loyalty identifiers whose numbers are Luhn-valid and card-
			// shaped, surfacing as FPs today: IMEI (15-digit Luhn), ICCID (SIM,
			// 19-20 digit Luhn), and loyalty/rewards/membership program numbers.
			"imei", "iccid", "loyalty", "rewards", "membership",
		},
	}

	// negativeKeywords is the combined hard+soft list, retained for help/display
	// (help.go) and the NewValidator sanity test.
	v.negativeKeywords = append(append([]string{}, v.hardNegativeKeywords...), v.softNegativeKeywords...)

	// Compile regex once
	v.regex = regexp.MustCompile(v.pattern)

	// Build word-boundary keyword matchers from the slices above.
	v.positiveKeywordRegex = buildKeywordRegex(v.positiveKeywords)
	v.hardNegativeKeywordRegex = buildKeywordRegex(v.hardNegativeKeywords)
	v.softNegativeKeywordRegex = buildKeywordRegex(v.softNegativeKeywords)
	v.anyNegativeKeywordRegex = buildKeywordRegex(v.negativeKeywords) // hard+soft combined

	// Pre-compile test patterns for fast rejection. Each entry must be able to match a Luhn-valid
	// number: the list is read only after the Luhn check, so an entry that cannot is dead (#883
	// removed two such literals, 1234567890123456 and 1212121212121212). Processor-published test
	// numbers do not belong here: they are exact values in published_test_pans.go, which caps them
	// instead of forcing them to 5.
	v.testPatterns = []*regexp.Regexp{
		regexp.MustCompile(`^0{14,16}$|^1{14,16}$|^2{14,16}$|^3{14,16}$|^4{14,16}$|^5{14,16}$|^6{14,16}$|^7{14,16}$|^8{14,16}$|^9{14,16}$`), // All same digit
		regexp.MustCompile(`^1111222233334444$`),
		regexp.MustCompile(`^4111111111111111$`), // Common test Visa
		regexp.MustCompile(`^5555555555554444$`), // Common test MasterCard
		regexp.MustCompile(`^4444444444444448$`), // Obvious test pattern
		regexp.MustCompile(`^4000000000000002$`), // Common test Visa
		regexp.MustCompile(`^5100000000000008$`), // Common test MasterCard
		regexp.MustCompile(`^340000000000009$`),  // Common test Amex
	}

	return v
}

// initBINRanges creates BIN ranges using efficient range checks instead of massive maps
func initBINRanges() []BINRange {
	return []BINRange{
		// Visa: 4xxxxx
		{400000, 499999, "Visa"},

		// MasterCard: 51xxxx-55xxxx, 222100-272099
		{510000, 559999, "MasterCard"},
		{222100, 272099, "MasterCard"},

		// American Express: 34xxxx, 37xxxx
		{340000, 349999, "American Express"},
		{370000, 379999, "American Express"},

		// Discover: 6011xx, 644xxx-649xxx, 65xxxx
		{601100, 601199, "Discover"},
		{644000, 649999, "Discover"},
		{650000, 659999, "Discover"},

		// JCB: 35xxxx
		{350000, 359999, "JCB"},

		// Diners Club: 30xxxx, 36xxxx, 38xxxx
		{300000, 309999, "Diners Club"},
		{360000, 369999, "Diners Club"},
		{380000, 389999, "Diners Club"},

		// UnionPay: 62xxxx
		{620000, 629999, "UnionPay"},

		// Maestro: 50xxxx, 56xxxx-58xxxx
		{500000, 509999, "Maestro"},
		{560000, 589999, "Maestro"},
	}
}

// SetObserver sets the observability component
func (v *Validator) SetObserver(observer observability.Observer) {
	v.observer = observer
}

// ValidateContent validates preprocessed content with optimized performance
func (v *Validator) ValidateContent(content string, originalPath string) ([]detector.Match, error) {
	// Backward-compatible shim: run with a background context (never cancels).
	return v.ValidateContentCtx(stdctx.Background(), content, originalPath)
}

// ValidateContentCtx implements execguard.ContextAwareValidator: the context-aware
// form of ValidateContent, polling ctx once per line so a runaway multi-line scan
// is reclaimed promptly (v2 Phase 3). Returns partial matches + ctx.Err() on
// cancellation.
func (v *Validator) ValidateContentCtx(ctx stdctx.Context, content string, originalPath string) ([]detector.Match, error) {
	var finishTiming func(bool, map[string]interface{})
	if v.observer != nil {
		finishTiming = v.observer.StartTiming("creditcard_validator_optimized", "validate_content", originalPath)
	}

	var matches []detector.Match
	lines := strings.Split(content, "\n")
	// labels answers, lazily, whether a bare run with no keyword on its line is named as a
	// card somewhere else (an identifier on the line, its column header). See bareRunCeiling.
	labels := bareRunLabels{content: content}

	// Card frames and security codes (#905, frames.go and security_code.go). reported holds the
	// spans of the current line's PAN findings, so a frame never reports a PAN twice; cards holds
	// the best card finding of every line that has one, and codes the labelled security codes
	// waiting to be paired with the cards up to codeWindow lines after them.
	var (
		reported []panSpan
		cards    []lineCard
		codes    []codeCandidate
	)

	for lineNum, line := range lines {
		// Cooperative cancellation (v2 Phase 3): bail promptly on deadline/cancel.
		if execguard.LineLoopCancelled(ctx, lineNum) {
			// The codes found so far are genuine findings; pair them with the cards seen so far.
			matches = v.appendSecurityCodes(matches, codes, cards, originalPath)
			if finishTiming != nil {
				finishTiming(false, map[string]interface{}{"cancelled": true, "match_count": len(matches)})
			}
			return matches, ctx.Err()
		}
		// PERFORMANCE: several context operations are a function of the LINE
		// (not the individual match), so a single very long line packed with N
		// PANs previously recomputed each of them O(N) times, giving O(N * len)
		// = O(n^2) behavior and a DoS on a single ~1MB line. These are computed
		// ONCE per line here and reused for every match on the line; the values
		// are identical to what the per-match calls produced, so detection
		// behavior is unchanged.
		//   - lowerLine: case-folded line for keyword matching (analyzeContext)
		//   - contextImpact: keyword-context impact is purely a function of the
		//     line (analyzeContext never inspects the match text), so it is the
		//     same for every match on the line.
		//   - tabularLine: isTabularData inspects only the line, never the match.
		lowerLine := strings.ToLower(line)
		contextImpact := v.analyzeContextLower(lowerLine)
		tabularLine := v.isTabularData(line, "")
		labels.reset(lineNum, line)
		lineStart := len(matches)
		reported = reported[:0]

		// Find potential matches. The pattern requires a delimiter on BOTH sides
		// of the number, so a naive FindAllStringSubmatch (non-overlapping over
		// the FULL match, delimiters included) consumes the single space/comma
		// between two adjacent PANs as card N's trailing delimiter, leaving it
		// unavailable as card N+1's leading delimiter — every even-positioned
		// card in a dump/CSV ("pan1,pan2,pan3") was silently dropped. We instead
		// scan manually and resume from the end of the captured number (group 1)
		// rather than the end of the full match, so a shared delimiter can serve
		// as the next match's leading boundary.
		for pos := 0; pos <= len(line); {
			loc := v.regex.FindStringSubmatchIndex(line[pos:])
			if loc == nil {
				break
			}
			// loc is relative to line[pos:]; group 1 (the number) is loc[2]:loc[3].
			matchStart, matchEnd := pos+loc[2], pos+loc[3]
			match := line[matchStart:matchEnd]

			// Resume scanning from the end of the captured number so the trailing
			// delimiter remains available to the next candidate. Guard against a
			// zero-width advance.
			if matchEnd > pos {
				pos = matchEnd
			} else {
				pos++
			}

			// A bare run between '=' and '?' is the tail of a Track 2 frame: the field
			// separator, the expiry, the service code and the discretionary digits, then the end
			// sentinel. panSentenceEnd admits that '?' when the line ends after it, and the tail
			// is not a PAN; the frame pass below reports the frame and its PAN.
			if matchEnd < len(line) && line[matchEnd] == '?' && matchStart > 0 && line[matchStart-1] == '=' && isBareDigitRun(match) {
				continue
			}

			cleanMatch := v.cleanCreditCardNumber(match)

			// OPTIMIZATION 1: Early rejection for obvious non-credit cards
			if !v.isValidLength(cleanMatch) {
				continue
			}

			// OPTIMIZATION 2: the test-pattern list is not read here. calculateConfidence reads
			// it, after the Luhn check below, so a candidate that fails Luhn costs no regex.

			// OPTIMIZATION 3: Luhn check early (before expensive operations)
			if !v.luhnCheck(cleanMatch) {
				v.logLuhnFailure(match, cleanMatch, lineNum+1, originalPath)
				continue
			}

			// OPTIMIZATION 4: BIN validation using efficient range lookup
			vendor := v.detectCardVendor(cleanMatch)
			// Note: Don't skip unknown vendors for CalculateConfidence compatibility

			// Context analysis. The window slice uses the KNOWN match offset
			// (matchStart/matchEnd) rather than re-running strings.Index over the
			// whole line for every match — both faster and free of the latent
			// first-occurrence bug when a token repeats on the line. The
			// per-line contextImpact/tabularLine values are reused (see above).
			contextInfo := v.buildContextInfoAt(line, matchStart, matchEnd)

			// Bare-run ceiling (#802, see bareRunCeiling): a bare run whose line said nothing
			// either way is held to MEDIUM unless a label elsewhere names it as a card. This is
			// decided on the value's shape and labels, never on its current score, so a value
			// already under the ceiling still publishes it for the bridge to apply after its own
			// raise. The cheap tests run first; labels.namesCard is computed at most once per
			// line and the table once per document.
			capEligible := contextImpact == 0 && isBareDigitRun(match) && !labels.namesCard(v, matchStart)
			confidence, checks := v.scoreCandidate(match, cleanMatch, contextImpact, tabularLine, capEligible)

			cardType := v.getCreditCardType(cleanMatch)
			matches = append(matches, detector.Match{
				Text:       match,
				LineNumber: lineNum + 1,
				Type:       cardType,
				Confidence: confidence,
				Filename:   originalPath,
				Validator:  "creditcard",
				Context:    contextInfo,
				Metadata:   cardMetadata(cardType, vendor, checks, contextImpact, originalPath, capEligible),
			})
			reported = append(reported, panSpan{start: matchStart, end: matchEnd})
		}

		if frames := findFrames(line); len(frames) > 0 {
			matches = v.appendFrameMatches(matches, frames, line, lineNum, lowerLine, contextImpact, tabularLine, &labels, reported, originalPath)
		}
		if card, ok := bestCard(matches[lineStart:], lineNum); ok {
			cards = append(cards, card)
		}
		if mayHoldSecurityCode(lowerLine) {
			codes = v.appendCodeCandidates(codes, line, lineNum, lowerLine)
		}
	}
	matches = v.appendSecurityCodes(matches, codes, cards, originalPath)

	if finishTiming != nil {
		finishTiming(true, map[string]interface{}{
			"match_count":     len(matches),
			"lines_processed": len(lines),
			"content_length":  len(content),
		})
	}

	return matches, nil
}

// panSpan is where a PAN finding sits within its line, in bytes.
type panSpan struct {
	start, end int
}

// scoreCandidate scores a Luhn-valid candidate and returns the validation checks behind the score:
// the value's own score (calculateConfidence), the keyword impact of its line, the tabular boost,
// the test-value caps, the intrinsic floor, the bare-run ceiling when held is true, and the
// published-test-number cap, in that order. ValidateContent scores every PAN through it, and a card
// frame (frames.go) scores its PAN through it with the frame's own impact and held false.
//
// calculateConfidence sets not_test=false for a test-pattern literal.
func (v *Validator) scoreCandidate(match, cleanMatch string, impact float64, tabular, held bool) (float64, map[string]bool) {
	confidence, checks := v.calculateConfidence(match, cleanMatch)
	confidence += impact

	// Check for tabular data and boost confidence
	if tabular {
		confidence += 10 // Boost for tabular data
	}

	// Apply bounds
	if confidence > 100 {
		confidence = 100
	} else if confidence < 0 {
		confidence = 0
	}

	// CRITICAL: Ensure test patterns and suspicious numbers maintain minimum confidence
	// This must happen AFTER context analysis to prevent filtering
	if !checks["not_test"] || !checks["not_repeating"] {
		if confidence > testValueCeiling {
			confidence = testValueCeiling // Hard cap for test patterns
		}
		if confidence < 1.0 {
			confidence = 1.0 // Minimum confidence to ensure detection
		}
	}

	// Value-intrinsic floor.
	//
	// A negative keyword — hard, or soft with no positive card word on the
	// line — contributes -100, which zeroed the score and dropped the
	// candidate at the gate below. For a Luhn-valid number that made the
	// finding INVISIBLE rather than low-ranked: nothing was emitted,
	// stats.suppressed stayed 0, and — because redaction only rewrites
	// what was emitted — the number passed through --enable-redaction in
	// cleartext. Verified: "Payment card 4532015112830366" redacts to
	// "************0366", while the same line with the word "test"
	// appended produced no redacted output at all.
	//
	// Since the keyword is part of the document, anyone who can put a word
	// on the line can suppress the card on it. Luhn validity, by contrast,
	// is intrinsic to the value and not attacker-deniable, so it earns a
	// floor: the keyword may demote the finding as far as the bottom of
	// LOW, but it may not erase it. That is enough for redaction to cover
	// it (confirmed: a 15-confidence VISA is rewritten to
	// ************0366) and low enough to stay out of a
	// `--confidence high,medium` triage view. It does show up in the
	// default `--confidence all` listing, marked [LOW] — the intended
	// trade: a visible low-ranked line beats a silent cleartext pass.
	//
	// This mirrors the forced minimum directly above, which already refuses
	// to let a known test pattern be zeroed away, and is deliberately
	// narrow: the score is unchanged whenever it was going to be positive
	// anyway, so nothing that was already reported is re-ranked. What it
	// does change is the set of *suppressed-to-zero* candidates, which now
	// appear at the floor instead of vanishing — measured over 600 real
	// plain-text files that is +6 findings in 1 file, all LOW, all decoy
	// labels (UUID / MD5 / config-hash), with 0 findings lost and 0
	// confidences changed. Those are FPs the keyword was right about; the
	// trade is deliberate, because the value alone cannot separate them
	// from a real PAN (the "MD5 hash" decoy is a Luhn-valid Mastercard
	// BIN), and the alternative is the cleartext pass above.
	//
	// No Luhn re-check is needed here — a candidate only reaches this point
	// by passing luhnCheck, and known test patterns were already
	// pinned to at least 1.0, so they never fall through to this branch.
	// This replaces the previous `if confidence <= 0 { continue }` drop:
	// with the floor in place no Luhn-valid candidate can reach zero, so
	// that gate became unreachable and kept the misleading appearance that
	// suppression-to-nothing was still possible here.
	if confidence <= 0 {
		confidence = intrinsicValueFloor
	}

	// Bare-run ceiling (#802, see bareRunCeiling).
	if held && confidence > bareRunCeiling {
		confidence = bareRunCeiling
	}

	// Published test number (#883, published_test_pans.go): capped at testValueCeiling
	// and marked not_test=false. This is the LAST score step, after the floor, so the
	// result is exactly min(score, testValueCeiling). It does not go through the
	// test-pattern clamp above, which would take a value whose negative word floored it
	// at 15 down to 1.
	return v.capPublishedTestPAN(cleanMatch, confidence, checks), checks
}

// cardMetadata is the Metadata of a card finding scored by scoreCandidate with the same impact and
// held.
func cardMetadata(cardType, vendor string, checks map[string]bool, impact float64, originalPath string, held bool) map[string]any {
	meta := map[string]any{
		"card_type":         cardType,
		"vendor":            vendor,
		"validation_checks": checks,
		"context_impact":    impact,
		"source":            "preprocessed_content",
		"original_file":     originalPath,
	}
	// The bound the bridge must hold the value to after its own adjustment. A value that
	// is itself a test value (published, on the test-pattern list, or a repeating shape;
	// capPublishedTestPAN has already set not_test=false for a published one) is held at
	// testValueCeiling whatever its line says; otherwise a bare run with no card label is
	// held at bareRunCeiling. The keyword floor publishes nothing (see testValueCeiling).
	if !checks["not_test"] || !checks["not_repeating"] {
		meta[confidenceCeilingKey] = testValueCeiling
	} else if held {
		meta[confidenceCeilingKey] = bareRunCeiling
	}
	return meta
}

// bareRunLabels looks for a card label for a bare run whose own line carried no keyword, in
// the two places machine-written text puts one. Both lookups run on first need and are
// cached, the table once per document and the line state once per line, so content with no
// bare unlabelled run pays nothing and a line packed with runs stays linear
// (TestCreditCardValidator_SingleLineDoSPerformance).
//
//   - An identifier on the line, as in {"cardNumber": "..."} or <CreditCard>...</CreditCard>.
//     Once the line is lower-cased, whole-word matching cannot see "card" inside
//     "cardnumber", so the line is first split at its camelCase boundaries with the rule the
//     header reader uses (tabular.NormalizeHeader, #548). snake_case needs no split: '_' is
//     already a boundary (buildKeywordRegex).
//   - The header of the run's column when the document is a delimited table. A CSV export
//     names the column once, in the header row, and no data row carries the word.
//
// Either one only clears the ceiling. It raises no score, and it is consulted only for a line
// with no negative word, so every value that is not held keeps exactly the score it had.
type bareRunLabels struct {
	content string
	table   *tabular.Table // nil until first needed

	lineNum         int
	line            string
	identifierDone  bool
	identifierLabel bool
	boundsDone      bool
	bounds          *tabular.LineBounds
}

// reset points the cache at a new line and drops the previous line's state.
func (l *bareRunLabels) reset(lineNum int, line string) {
	l.lineNum, l.line = lineNum, line
	l.identifierDone, l.identifierLabel = false, false
	l.boundsDone, l.bounds = false, nil
}

// namesCard reports whether an identifier on the current line, or the header of the column
// holding byte offset matchStart, carries one of the validator's positive card words.
func (l *bareRunLabels) namesCard(v *Validator, matchStart int) bool {
	if v.positiveKeywordRegex == nil {
		return false
	}
	if !l.identifierDone {
		l.identifierDone = true
		// A camelCase boundary needs an upper-case letter, so a line without one is skipped
		// rather than copied rune by rune. An unchanged split adds nothing the line's own
		// keyword scan has not already seen.
		if strings.IndexFunc(l.line, unicode.IsUpper) >= 0 {
			if split := tabular.NormalizeHeader(l.line); split != l.line {
				l.identifierLabel = v.positiveKeywordRegex.MatchString(strings.ToLower(split))
			}
		}
	}
	if l.identifierLabel {
		return true
	}

	if l.table == nil {
		l.table = tabular.Analyze(l.content)
	}
	// The header row holds column names, not values, so it has no header of its own.
	if !l.table.IsTable() || l.lineNum == l.table.HeaderLine() {
		return false
	}
	if !l.boundsDone {
		l.boundsDone = true
		l.bounds = l.table.Bounds(l.line)
	}
	header := l.table.HeaderAt(l.bounds, matchStart)
	return header != "" && v.positiveKeywordRegex.MatchString(header)
}

// isBareDigitRun reports whether a matched candidate is digits only, without the space or
// dash group separators the formatted alternatives of the pattern allow.
func isBareDigitRun(match string) bool {
	if match == "" {
		return false
	}
	for i := 0; i < len(match); i++ {
		if match[i] < '0' || match[i] > '9' {
			return false
		}
	}
	return true
}

// isValidLength checks if the number has a valid credit card length.
// 13 (legacy Visa) and 19 (ISO/IEC 7812 extended, in active use by Visa/Discover/
// Maestro) are valid PAN lengths alongside Diners (14), Amex (15) and standard (16).
// Luhn + BIN validation suppress the extra false-positive surface 13/19 add.
func (v *Validator) isValidLength(number string) bool {
	length := len(number)
	return length == 13 || length == 14 || length == 15 || length == 16 || length == 19
}

// isKnownTestPattern uses pre-compiled regexes for fast test pattern detection
func (v *Validator) isKnownTestPattern(number string) bool {
	for _, pattern := range v.testPatterns {
		if pattern.MatchString(number) {
			return true
		}
	}
	return false
}

// detectCardVendor uses efficient range lookup instead of regex
func (v *Validator) detectCardVendor(cardNumber string) string {
	if len(cardNumber) < 6 {
		return "Unknown"
	}

	// Extract first 6 digits for BIN lookup
	bin, err := strconv.Atoi(cardNumber[:6])
	if err != nil {
		return "Unknown"
	}

	// Efficient range lookup
	for _, binRange := range v.binRanges {
		if bin >= binRange.Start && bin <= binRange.End {
			return binRange.Vendor
		}
	}

	return "Unknown"
}

// calculateConfidence provides faster confidence calculation
func (v *Validator) calculateConfidence(match, cleanMatch string) (float64, map[string]bool) {
	checks := map[string]bool{
		"length":        true, // Already checked
		"digits":        true, // Regex ensures this
		"luhn":          true, // Already checked
		"vendor":        false,
		"not_test":      true, // Will be checked below
		"entropy":       false,
		"not_repeating": false,
	}

	// Start with moderate confidence - we need to prove this is a real card
	confidence := 60.0

	// Check vendor (major confidence factor)
	vendor := v.detectCardVendor(cleanMatch)
	if vendor == "Unknown" {
		confidence -= 20 // Significant penalty for unknown vendors
	} else {
		checks["vendor"] = true
		confidence += 15 // Boost for known vendor
	}

	// Check for test patterns (CRITICAL - these should have very low confidence)
	if v.isKnownTestPattern(cleanMatch) {
		confidence = 5.0 // Force very low confidence for test patterns
		checks["not_test"] = false
		// Don't return early - let other checks run, but cap the final confidence
	} else {
		checks["not_test"] = true
	}

	// Check for repeating patterns (major red flag)
	if v.hasRepeatingPatterns(cleanMatch) {
		confidence -= 35 // Heavy penalty for suspicious patterns
		checks["not_repeating"] = false
	} else {
		checks["not_repeating"] = true
		confidence += 10 // Boost for non-repeating patterns
	}

	// Entropy check (indicator of randomness)
	entropy := v.calculateEntropy(cleanMatch)
	if entropy < 2.5 {
		confidence -= 20 // Heavy penalty for very low entropy
		checks["entropy"] = false
	} else if entropy >= 3.5 {
		confidence += 10 // Boost for good entropy
		checks["entropy"] = true
	} else {
		checks["entropy"] = false
	}

	// Ensure reasonable bounds
	if confidence > 100 {
		confidence = 100
	} else if confidence < 0 {
		confidence = 0
	}

	// CRITICAL: Cap confidence for test patterns and suspicious numbers
	// No amount of context should make obvious test patterns high confidence
	if !checks["not_test"] || !checks["not_repeating"] {
		if confidence > 15.0 {
			confidence = 15.0 // Hard cap for test patterns and repeating numbers
		}
		// Ensure test patterns have at least minimal confidence for detection
		if confidence < 5.0 {
			confidence = 5.0
		}
	}

	return confidence, checks
}

// hasRepeatingPatterns provides faster repeating pattern detection
func (v *Validator) hasRepeatingPatterns(number string) bool {
	// This should catch patterns that are unlikely to be real credit cards

	// Check for excessive consecutive identical digits. The previous threshold of
	// 8 was too aggressive: a genuine Luhn-valid PAN can legitimately contain a
	// run of 8-11 identical digits (4111111111110006 has eleven consecutive 1s),
	// and tripping this hard-capped real cards at confidence 15 (LOW). The
	// all-same / alternating / sequential checks below still reject obvious junk,
	// so we only treat a very long run (12+) as a repeating pattern here. The
	// published Discover test card 6011111111111117 has THIRTEEN consecutive 1s,
	// so this rule still caps it; it is also on the published list
	// (published_test_pans.go), which caps it regardless of shape.
	consecutiveCount := 1
	for i := 1; i < len(number); i++ {
		if number[i] == number[i-1] {
			consecutiveCount++
			if consecutiveCount >= 12 {
				return true
			}
		} else {
			consecutiveCount = 1
		}
	}

	// Check for all same digit (like 0000000000000000)
	allSame := true
	for i := 1; i < len(number); i++ {
		if number[i] != number[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}

	// Check for simple alternating patterns (like 1212121212121212)
	if len(number) >= 8 {
		alternating := true
		for i := 2; i < len(number); i++ {
			if number[i] != number[i-2] {
				alternating = false
				break
			}
		}
		if alternating && number[0] != number[1] {
			return true
		}
	}

	// Check for sequential patterns (like 1234567890123456)
	sequential := true
	for i := 1; i < len(number); i++ {
		expected := (int(number[i-1]-'0') + 1) % 10
		actual := int(number[i] - '0')
		if actual != expected {
			sequential = false
			break
		}
	}
	return sequential
}

// calculateEntropy provides faster entropy calculation
func (v *Validator) calculateEntropy(number string) float64 {
	// Quick entropy approximation using digit distribution
	digitCount := make([]int, 10)
	for _, digit := range number {
		if digit >= '0' && digit <= '9' {
			digitCount[digit-'0']++
		}
	}

	// Count unique digits (simpler than full entropy calculation)
	uniqueDigits := 0
	for _, count := range digitCount {
		if count > 0 {
			uniqueDigits++
		}
	}

	// Approximate entropy based on unique digits
	return float64(uniqueDigits) * 0.5 // Rough approximation
}

// buildKeywordRegex compiles a slice of keywords into a single case-insensitive
// whole-token matcher. Keywords are lowercased and regex-quoted (so multi-word
// entries like "american express" still match, with the space matched
// literally). Matching on token boundaries — rather than strings.Contains —
// prevents short keywords ("id", "tel", "sha") from matching inside unrelated
// words ("david", "hotel", "sha256").
//
// The boundary is deliberately NOT \b: Go's \b uses \w, which includes '_', so
// `\btest\b` does not match "account_number_test" and a negative keyword failed
// to suppress inside a snake_case identifier. Since RE2 has no lookaround, the
// alphanumeric-only boundary is expressed as an optional non-alphanumeric byte
// on each side, anchored to the string edges with ^/$ alternatives. This keeps
// '_' a boundary, matching the kwmatch semantics the other validators
// use.
func buildKeywordRegex(keywords []string) *regexp.Regexp {
	if len(keywords) == 0 {
		return nil
	}
	escaped := make([]string, len(keywords))
	for i, k := range keywords {
		escaped[i] = regexp.QuoteMeta(strings.ToLower(k))
	}
	alts := strings.Join(escaped, "|")
	return regexp.MustCompile(`(?:^|[^0-9a-z])(?:` + alts + `)(?:$|[^0-9a-z])`)
}

// analyzeContext provides faster context analysis with better false positive detection.
//
// Keyword matching is done on WHOLE WORDS (see buildKeywordRegex). The previous
// implementation used strings.Contains, so a negative keyword like "id"/"tel"/"sha"
// matched inside ordinary words ("david", "hotel", "sha256") and returned -100,
// dropping Luhn-valid cards outright even under explicit "credit card" context.
//
// Negatives are tiered (see analyzeContextLower): HARD negatives (hash/version/
// test markers) always suppress; SOFT negatives (account/order/serial-style
// labels that legitimately co-occur with a real card) suppress only when no
// positive card keyword is present, so "Order 5678 paid with card 4111..." is
// no longer dropped while a bare "order id: 4111..." still is.
func (v *Validator) analyzeContext(match string, context detector.ContextInfo) float64 {
	return v.analyzeContextLower(strings.ToLower(context.FullLine))
}

// analyzeContextLower is the keyword-scoring core of analyzeContext, taking an
// ALREADY-lowercased line. analyzeContext never inspects the match text, so the
// result depends only on the line — the per-line hot loop lowercases the line
// ONCE and calls this directly, instead of lowercasing the whole line again for
// every match on the line. Behavior is identical to analyzeContext.
func (v *Validator) analyzeContextLower(lowerLine string) float64 {
	// Two regex scans max (same cost as the pre-tiering implementation). The tier
	// distinction only matters when a positive card word is present: WITHOUT a
	// positive, hard and soft negatives both suppress, so a single combined
	// "any negative" scan settles it; WITH a positive, only a hard negative can
	// still override the card word, so we scan just the hard set.
	positive := v.positiveKeywordRegex != nil && v.positiveKeywordRegex.MatchString(lowerLine)

	if !positive {
		// No positive: any negative (hard OR soft) suppresses.
		if v.anyNegativeKeywordRegex != nil && v.anyNegativeKeywordRegex.MatchString(lowerLine) {
			return -100
		}
		return 0.0
	}

	// Positive present: hard negatives (hash/timestamp/version/test — a different
	// mathematical/synthetic object, never a card) still suppress outright; soft
	// identifier labels (account/order/serial/...) are overridden by the card word.
	if v.hardNegativeKeywordRegex != nil && v.hardNegativeKeywordRegex.MatchString(lowerLine) {
		return -100
	}
	return 15 // Boost for positive context (single boost; avoid over-boosting)
}

// buildContextInfoAt builds context information from the KNOWN byte offset of the
// match within the line (matchStart:matchEnd), avoiding a per-match
// strings.Index rescan of the whole line (the O(n^2) hot-path cost on a single
// long line) and the latent first-occurrence bug when the same token repeats on
// the line. The ±30-char window and clamping are unchanged from the previous
// strings.Index-based implementation, so BeforeText/AfterText are identical on
// normal input.
func (v *Validator) buildContextInfoAt(line string, matchStart, matchEnd int) detector.ContextInfo {
	contextInfo := detector.ContextInfo{
		FullLine: line,
	}

	if matchStart < 0 || matchEnd > len(line) || matchStart > matchEnd {
		return contextInfo
	}

	start := matchStart - 30 // Smaller context window for performance
	if start < 0 {
		start = 0
	}
	end := matchEnd + 30
	if end > len(line) {
		end = len(line)
	}

	contextInfo.BeforeText = line[start:matchStart]
	contextInfo.AfterText = line[matchEnd:end]

	return contextInfo
}

// getCreditCardType provides faster card type detection
func (v *Validator) getCreditCardType(cardNumber string) string {
	if len(cardNumber) < 1 {
		return "CREDIT_CARD"
	}

	// Fast first-digit check
	switch cardNumber[0] {
	case '4':
		return "VISA"
	case '5':
		if len(cardNumber) >= 2 && cardNumber[1] >= '1' && cardNumber[1] <= '5' {
			return "MASTERCARD"
		}
		return "MAESTRO"
	case '3':
		if len(cardNumber) >= 2 {
			second := cardNumber[1]
			if second == '4' || second == '7' {
				return "AMERICAN_EXPRESS"
			}
			if second == '5' {
				return "JCB"
			}
			if second == '0' || second == '6' || second == '8' {
				return "DINERS_CLUB"
			}
		}
		return "CREDIT_CARD"
	case '6':
		if len(cardNumber) >= 2 && cardNumber[1] == '2' {
			return "UNIONPAY"
		}
		return "DISCOVER"
	case '2':
		if len(cardNumber) >= 6 && cardNumber[:6] >= "222100" && cardNumber[:6] <= "272099" {
			return "MASTERCARD"
		}
		return "CREDIT_CARD"
	default:
		return "CREDIT_CARD"
	}
}

// Helper methods (optimized versions of existing methods)
func (v *Validator) cleanCreditCardNumber(number string) string {
	return strings.ReplaceAll(strings.ReplaceAll(number, " ", ""), "-", "")
}

func (v *Validator) luhnCheck(number string) bool {
	sum := 0
	isDouble := false

	for i := len(number) - 1; i >= 0; i-- {
		digit := int(number[i] - '0')

		if isDouble {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}

		sum += digit
		isDouble = !isDouble
	}

	return sum%10 == 0
}

func (v *Validator) logLuhnFailure(originalMatch, cleanMatch string, lineNum int, filePath string) {
	if !v.isDebugEnabled() {
		return
	}

	fmt.Fprintf(os.Stderr, "[DEBUG]  Credit Card Validator: Luhn test failed\n")
	fmt.Fprintf(os.Stderr, "[DEBUG]   - File: %s, Line: %d\n", filePath, lineNum)
	// Never log the candidate digits themselves (BSC4: no card numbers in logs);
	// the length is enough to debug Luhn/separator handling.
	fmt.Fprintf(os.Stderr, "[DEBUG]   - Match: [HIDDEN] (raw len=%d, digits=%d)\n", len(originalMatch), len(cleanMatch))
}

func (v *Validator) isDebugEnabled() bool {
	return os.Getenv("FERRET_DEBUG") != ""
}

// isTabularData checks if the credit card appears to be in a tabular format
func (v *Validator) isTabularData(line, match string) bool {
	// Check for common tabular delimiters
	tabCount := strings.Count(line, "\t")
	commaCount := strings.Count(line, ",")
	semicolonCount := strings.Count(line, ";")
	pipeCount := strings.Count(line, "|")

	// If line has common delimiters, likely tabular
	if tabCount > 0 || commaCount >= 2 || semicolonCount >= 2 || pipeCount >= 2 {
		return true
	}

	// Check for multiple consecutive spaces (common in fixed-width tabular data)
	if len(ccMultiSpacePattern.FindAllString(line, -1)) >= 2 {
		return true
	}

	// Check for common financial data patterns (names/accounts followed by credit cards)
	if financialPattern.MatchString(line) {
		return true
	}

	return false
}

// CalculateConfidence implements the detector.Validator interface. A published test number is
// capped here exactly as ValidateContent caps it, so a caller scoring the value alone agrees
// with the scan (#883).
func (v *Validator) CalculateConfidence(match string) (float64, map[string]bool) {
	cleanMatch := v.cleanCreditCardNumber(match)
	confidence, checks := v.calculateConfidence(match, cleanMatch)
	return v.capPublishedTestPAN(cleanMatch, confidence, checks), checks
}

// capPublishedTestPAN applies the published-test-number cap (#883). When cleanMatch, digits
// only, is on the published list (published_test_pans.go) it sets checks["not_test"] to false
// and returns min(confidence, testValueCeiling). Any other value's confidence comes back
// unchanged. A cap and never a drop: the value stays reported, and so stays redacted.
func (v *Validator) capPublishedTestPAN(cleanMatch string, confidence float64, checks map[string]bool) float64 {
	if _, listed := v.publishedTestPANs[cleanMatch]; !listed {
		return confidence
	}
	checks["not_test"] = false
	return min(confidence, testValueCeiling)
}

// DetectCardVendor implements the existing interface for compatibility
func (v *Validator) DetectCardVendor(cardNumber string) string {
	return v.detectCardVendor(cardNumber)
}

// Additional helper methods for compatibility with original validator

// AnalyzeContext analyzes the context around a match (compatibility method)
func (v *Validator) AnalyzeContext(match string, context detector.ContextInfo) float64 {
	return v.analyzeContext(match, context)
}

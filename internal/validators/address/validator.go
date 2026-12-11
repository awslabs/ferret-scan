// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package address

import (
	stdctx "context"
	"regexp"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/validators/kwmatch"
)

// Pre-compiled regex patterns used across validator methods.
var (
	// streetSuffixAlt is the recognized street-type alternation shared by the
	// primary and directional patterns. Beyond the classic types it includes
	// the common residential-development suffixes (Ridge, Point, Cove, Bend,
	// Landing, Crossing, ...); the list is still a deliberate subset of the
	// ~200 USPS Publication 28 types to bound the false-positive surface.
	streetSuffixAlt = `St|Street|Ave|Avenue|Blvd|Boulevard|Dr|Drive|Ln|Lane|Ct|Court|` +
		`Rd|Road|Way|Pkwy|Parkway|Cir|Circle|Pl|Place|Ter|Terrace|` +
		`Trl|Trail|Loop|Run|Pass|Pike|Hwy|Highway|Sq|Square|` +
		`Ridge|Point|Cove|Bend|Landing|Crossing|Commons|Row|Walk|Green|` +
		`Path|Glen|Hollow|Meadow|Summit|Vista`

	// streetNameWord matches one word of a street name. A word either starts
	// with a letter ("Main", "Evergreen", "O'Brien", "King-Smith") or is an
	// ordinal number ("42nd", "5th") — the ordinal form is what makes numbered
	// streets in NYC-style grid cities ("123 42nd Street") detectable. Internal
	// apostrophes and hyphens are allowed (Irish/hyphenated names) but the word
	// must end with an alphanumeric character — no trailing punctuation. Single
	// letters also match (e.g. the "D" in "D Street"). Bare numbers are NOT
	// street name words (that would make "500 300 Blvd" ambiguous with
	// measurements).
	streetNameWord = `(?:[A-Za-z][A-Za-z0-9'\-]*[A-Za-z0-9]|[A-Za-z]|\d{1,4}(?:st|nd|rd|th|ST|ND|RD|TH))`

	// reStreetAddress matches a US street address: number + street name + street type.
	// Requires at least a street number, one or more name words, and a recognized
	// suffix. Highway suffixes may carry a trailing route number ("1234 US
	// Highway 61") — without it the match span would truncate mid-token and
	// leave the route number un-redacted; other suffixes deliberately don't
	// accept a trailing number ("100 Main St 3 pm" must not swallow the 3).
	reStreetAddress = regexp.MustCompile(
		`\b(\d{1,6})\s+` + // street number (1-6 digits)
			`(` + streetNameWord + `(?:\s+` + streetNameWord + `)*)` + // street name (1+ words)
			`\s+(?:` +
			`(?:Hwy|Highway)\.?(?:\s+\d{1,4})?` + // highway, optional route number
			`|(?:` + streetSuffixAlt + `)\.?` + // any other suffix
			`)\b`,
	)

	// reStreetAddressAnyCase is the case-insensitive form of reStreetAddress,
	// for lowercased text (chat logs, normalized transcripts). It is consulted
	// ONLY on lines that independently carry address context (positive keyword
	// or city/state/ZIP) — unconditionally, lowercase suffix words collide with
	// ordinary prose ("5 people way too many" is number + name + "way").
	reStreetAddressAnyCase = regexp.MustCompile(
		`(?i)\b(\d{1,6})\s+` +
			`(` + streetNameWord + `(?:\s+` + streetNameWord + `)*)` +
			`\s+(?:` +
			`(?:Hwy|Highway)\.?(?:\s+\d{1,4})?` +
			`|(?:` + streetSuffixAlt + `)\.?` +
			`)\b`,
	)

	// rePOBox matches P.O. Box addresses.
	rePOBox = regexp.MustCompile(`(?i)\b(?:P\.?\s*O\.?\s*Box|Post\s+Office\s+Box)\s+(\d{1,10})\b`)

	// reAptSuiteUnit matches apartment/suite/unit indicators (used for context boosting).
	reAptSuiteUnit = regexp.MustCompile(`(?i)\b(?:Apt|Apartment|Ste|Suite|Unit|#)\s*\.?\s*[A-Za-z0-9-]+\b`)

	// reCityStateZip matches a city, 2-letter state abbreviation, and 5 or 5+4 digit ZIP.
	reCityStateZip = regexp.MustCompile(
		`(?i)\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)*),?\s+` + // city
			`(AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|` +
			`MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|` +
			`SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)` + // state abbreviation
			`\s+(\d{5}(?:-\d{4})?)\b`, // ZIP code
	)

	// reZIPAlone matches a standalone 5-digit or 5+4 ZIP (used for context on adjacent lines).
	reZIPAlone = regexp.MustCompile(`\b\d{5}(?:-\d{4})?\b`)

	// reStateAbbrev matches a standalone 2-letter US state abbreviation.
	reStateAbbrev = regexp.MustCompile(
		`\b(AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|` +
			`MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|` +
			`SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\b`,
	)

	// reDirectionalAddr matches addresses with directional abbreviations (N., S., E., W., etc.)
	// before the street name, which the primary regex cannot handle due to the period.
	reDirectionalAddr = regexp.MustCompile(
		`\b(\d{1,6})\s+` + // street number
			`([NSEW]\.?\s+|(?:N[EW]|S[EW])\.?\s+)` + // directional prefix with optional dot
			`(` + streetNameWord + `(?:\s+` + streetNameWord + `)*)` + // street name
			`\s+(` + streetSuffixAlt + `)` +
			`\.?` + // optional trailing dot
			`\b`,
	)

	// reRuralRoute matches US rural route / highway contract route addresses.
	// Full forms ("Rural Route 3", "Star Route 1 Box 88") are unambiguous;
	// abbreviated forms ("RR 4", "HC 72") require the "Box NNN" continuation
	// or external address context to avoid false positives. Case-insensitive.
	reRuralRoute = regexp.MustCompile(
		`(?i)\b(?:` +
			`(?:Rural\s+Route|Star\s+Route)\s+\d{1,4}(?:\s*,?\s*Box\s+\d{1,6})?` +
			`|(?:RR|R\.R\.|HC)\s+\d{1,4}\s*,?\s*Box\s+\d{1,6}` +
			`)\b`,
	)

	// reRuralRouteShort matches abbreviated rural-route forms WITHOUT the Box
	// continuation (e.g. "RR 4", "HC 72"). These need positive address context
	// (ZIP, state, mailing keyword) to reach actionable confidence.
	reRuralRouteShort = regexp.MustCompile(
		`(?i)\b(?:RR|R\.R\.|HC)\s+\d{1,4}\b`,
	)

	// reAPOAddress matches US military mail addresses: PSC/CMR/Unit + number,
	// optional Box, followed by APO/FPO/DPO + military state code + ZIP.
	// The compound structure is extremely specific (near-zero FP).
	reAPOAddress = regexp.MustCompile(
		`(?i)\b(?:PSC|CMR|Unit)\s+\d{1,5}(?:\s*,?\s*Box\s+\d{1,6})?\s*,?\s*(?:APO|FPO|DPO)\s+(?:AA|AE|AP)\s+\d{5}(?:-\d{4})?\b`,
	)

	// False positive patterns
	reIPAddress     = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	reVersion       = regexp.MustCompile(`\b\d+\.\d+\.\d+\b`)
	reCodeLineRef   = regexp.MustCompile(`\b\d+\s+\w+\.(go|py|js|ts|java|rb|rs|c|cpp|h|cs|swift|kt)\b`)
	reNumberedList  = regexp.MustCompile(`^\s*\d+[\.\)]\s+`)
	reMathExpr      = regexp.MustCompile(`\b\d+\s*[+\-*/=<>]+\s*\d+\b`)
	reAllDigitsLine = regexp.MustCompile(`^\s*\d+\s*$`)

	// Independent evidence that a line is an address, established WITHOUT looking
	// at the street name's own words. Either an explicit address label, or the
	// ", City ST ZIP" tail that ends a written US address.
	//
	// This is what lets the month/stopword heuristics below be overruled: those
	// heuristics inspect the street NAME, so on their own they cannot tell "1420
	// May Street" (a real street in several US cities) from "Due 15 January Road".
	// A label or a city/state/ZIP tail is orthogonal to the name, so it can
	// arbitrate between them.
	//
	// reCityStateZIP deliberately requires the comma and a capitalized city
	// before the state and ZIP. A bare "IL 62704" occurs in ordinary log text
	// ("Error IL 62704 returned by 3 processes on Server Way") and matching it
	// would hand the rescue to lines that are not addresses at all.
	reAddressLabel = regexp.MustCompile(
		`(?i)\b(?:mailing|home|business|billing|shipping|street|physical|postal|residence|work)\s+address\b|(?i)\baddress\s*:`)
	reCityStateZIP = regexp.MustCompile(
		`,\s*[A-Z][A-Za-z.'-]*(?:\s+[A-Z][A-Za-z.'-]*)*\s+[A-Z]{2}\s+\d{5}(?:-\d{4})?\b`)

	// Month names and day names that should not be street names by themselves.
	monthNames = map[string]bool{
		"january": true, "february": true, "march": true, "april": true,
		"may": true, "june": true, "july": true, "august": true,
		"september": true, "october": true, "november": true, "december": true,
		"jan": true, "feb": true, "mar": true, "apr": true,
		"jun": true, "jul": true, "aug": true, "sep": true,
		"oct": true, "nov": true, "dec": true,
		"monday": true, "tuesday": true, "wednesday": true, "thursday": true,
		"friday": true, "saturday": true, "sunday": true,
	}

	// Words unlikely to appear in real street names (prepositions, articles, common nouns).
	// Used to detect when the regex is being too greedy and matching non-address phrases.
	unlikelyStreetWords = map[string]bool{
		"on": true, "in": true, "at": true, "the": true, "of": true,
		"for": true, "to": true, "from": true, "with": true, "by": true,
		"is": true, "are": true, "was": true, "were": true, "be": true,
		"an": true, "and": true, "or": true, "not": true, "but": true,
		"connections": true, "processes": true, "items": true, "records": true,
		"entries": true, "requests": true, "events": true, "sessions": true,
	}
)

// containsKeyword reports whether lower contains keyword as a whole word/phrase. The caller
// lowercases its text ONCE with strings.ToLower; kwmatch.Contains did it per keyword (#1114).
//
// ModeAlnum treats '_' as a word boundary, so a keyword is found inside a
// snake_case identifier ("customer_ssn", "TEST_VALUE") exactly as it is
// between spaces. Code and config — where those identifiers dominate — are
// primary scan targets for this tool.
func containsKeyword(lower, keyword string) bool {
	return kwmatch.ContainsLower(lower, keyword)
}

// Validator implements the detector.Validator interface for detecting
// physical addresses using regex patterns and contextual analysis.
type Validator struct {
	positiveKeywords []string
	negativeKeywords []string
	regex            *regexp.Regexp
	observer         observability.Observer
}

// NewValidator creates and returns a new Validator instance for physical addresses.
func NewValidator() *Validator {
	v := &Validator{
		positiveKeywords: []string{
			"address", "street", "mailing", "shipping", "billing",
			"residence", "home", "office", "deliver", "apt", "suite",
			"unit", "floor", "location", "postal", "mail to",
			"ship to", "send to", "located at",
		},
		negativeKeywords: []string{
			"ip", "version", "line", "page", "step", "item",
			"chapter", "section", "figure", "table", "equation",
			"test", "example", "sample", "placeholder", "fake",
			"mock", "demo", "lorem", "foo", "bar",
		},
	}

	v.regex = reStreetAddress

	return v
}

// SetObserver sets the observability component.
func (v *Validator) SetObserver(observer observability.Observer) {
	v.observer = observer
}

// ValidateContent validates preprocessed content for physical addresses.
func (v *Validator) ValidateContent(content string, originalPath string) ([]detector.Match, error) {
	return v.ValidateContentCtx(stdctx.Background(), content, originalPath)
}

// ValidateContentCtx is the context-aware form of ValidateContent, polling ctx
// once per line for cooperative cancellation.
func (v *Validator) ValidateContentCtx(ctx stdctx.Context, content string, originalPath string) ([]detector.Match, error) {
	var matches []detector.Match

	lines := strings.Split(content, "\n")

	for lineNum, line := range lines {
		if execguard.LineLoopCancelled(ctx, lineNum) {
			return matches, ctx.Err()
		}

		// Skip lines that look like false positive sources
		if v.isFalsePositiveLine(line) {
			continue
		}

		// Per-line invariants, hoisted out of the per-match loops. The confidence functions and
		// hasNegativeKeywords scan only the line (and adjacent lines) and ignore the match, so
		// their results are identical for every match on this line. Computing them once per line
		// keeps scanning O(line length) rather than O(matches × line length), a single-long-line
		// CPU-exhaustion DoS (a 48KB line otherwise took ~63s; see the timing regression test).
		// The keyword scans read the line lowercased once, not once per keyword (#1114).
		lower := strings.ToLower(line)
		lineHasNegative := v.hasNegativeKeywords(lower)
		var negativePenalty float64
		if lineHasNegative {
			negativePenalty = 25
		}
		// Keyword sets for ContextInfo, computed once per line (see buildContextInfo).
		linePositiveKeywords := v.keywordsPresent(lower, v.positiveKeywords)
		lineNegativeKeywords := v.keywordsPresent(lower, v.negativeKeywords)

		// Detect PO Box addresses
		poMatches := rePOBox.FindAllStringIndex(line, -1)
		var poConfidence float64
		if len(poMatches) > 0 {
			poConfidence = v.calculatePOBoxConfidence(line, lines, lineNum) - negativePenalty
		}
		for i, loc := range poMatches {
			if execguard.LineLoopCancelled(ctx, i) {
				return matches, ctx.Err()
			}
			matchText := line[loc[0]:loc[1]]

			confidence := poConfidence

			if confidence <= 0 {
				continue
			}
			if confidence > 100 {
				confidence = 100
			}

			contextInfo := v.buildContextInfo(line, loc[0], len(matchText), linePositiveKeywords, lineNegativeKeywords)

			matches = append(matches, detector.Match{
				Text:       matchText,
				LineNumber: lineNum + 1,
				Type:       "PO_BOX",
				Confidence: confidence,
				Filename:   originalPath,
				Validator:  "physical_address",
				Context:    contextInfo,
				Metadata: map[string]any{
					"source":        "preprocessed_content",
					"original_file": originalPath,
				},
			})
		}

		// Detect rural route addresses (RR N Box N, HC N Box N, Rural Route N, Star Route N).
		ruralMatches := reRuralRoute.FindAllStringIndex(line, -1)
		var ruralConfidence float64
		if len(ruralMatches) > 0 {
			ruralConfidence = v.calculateRuralRouteConfidence(line, lines, lineNum) - negativePenalty
		}
		for i, loc := range ruralMatches {
			if execguard.LineLoopCancelled(ctx, i) {
				return matches, ctx.Err()
			}
			matchText := line[loc[0]:loc[1]]

			confidence := ruralConfidence
			if confidence <= 0 {
				continue
			}
			if confidence > 100 {
				confidence = 100
			}

			contextInfo := v.buildContextInfo(line, loc[0], len(matchText), linePositiveKeywords, lineNegativeKeywords)

			matches = append(matches, detector.Match{
				Text:       matchText,
				LineNumber: lineNum + 1,
				Type:       "US_RURAL_ROUTE",
				Confidence: confidence,
				Filename:   originalPath,
				Validator:  "physical_address",
				Context:    contextInfo,
				Metadata: map[string]any{
					"source":        "preprocessed_content",
					"original_file": originalPath,
				},
			})
		}

		// Short-form rural routes (RR 4, HC 72) without Box — only match when
		// the full-form regex above did NOT already match and positive address
		// context is present on this or adjacent lines.
		if len(ruralMatches) == 0 {
			ruralShortMatches := reRuralRouteShort.FindAllStringIndex(line, -1)
			var ruralShortConfidence float64
			if len(ruralShortMatches) > 0 {
				ruralShortConfidence = v.calculateRuralRouteShortConfidence(line, lines, lineNum) - negativePenalty
			}
			for i, loc := range ruralShortMatches {
				if execguard.LineLoopCancelled(ctx, i) {
					return matches, ctx.Err()
				}
				matchText := line[loc[0]:loc[1]]

				confidence := ruralShortConfidence
				if confidence <= 0 {
					continue
				}
				if confidence > 100 {
					confidence = 100
				}

				contextInfo := v.buildContextInfo(line, loc[0], len(matchText), linePositiveKeywords, lineNegativeKeywords)

				matches = append(matches, detector.Match{
					Text:       matchText,
					LineNumber: lineNum + 1,
					Type:       "US_RURAL_ROUTE",
					Confidence: confidence,
					Filename:   originalPath,
					Validator:  "physical_address",
					Context:    contextInfo,
					Metadata: map[string]any{
						"source":        "preprocessed_content",
						"original_file": originalPath,
						"short_form":    true,
					},
				})
			}
		}

		// Detect military APO/FPO/DPO addresses.
		apoMatches := reAPOAddress.FindAllStringIndex(line, -1)
		var apoConfidence float64
		if len(apoMatches) > 0 {
			apoConfidence = v.calculateAPOConfidence(line, lines, lineNum) - negativePenalty
		}
		for i, loc := range apoMatches {
			if execguard.LineLoopCancelled(ctx, i) {
				return matches, ctx.Err()
			}
			matchText := line[loc[0]:loc[1]]

			confidence := apoConfidence
			if confidence <= 0 {
				continue
			}
			if confidence > 100 {
				confidence = 100
			}

			contextInfo := v.buildContextInfo(line, loc[0], len(matchText), linePositiveKeywords, lineNegativeKeywords)

			matches = append(matches, detector.Match{
				Text:       matchText,
				LineNumber: lineNum + 1,
				Type:       "US_MILITARY_ADDRESS",
				Confidence: confidence,
				Filename:   originalPath,
				Validator:  "physical_address",
				Context:    contextInfo,
				Metadata: map[string]any{
					"source":        "preprocessed_content",
					"original_file": originalPath,
				},
			})
		}

		// Detect street addresses (primary pattern). The street confidence is a
		// per-line invariant too (base 50 plus line/adjacent-line signals; it
		// ignores the match), so compute it once and reuse for every match on the
		// line. streetStartSet indexes the primary-match start offsets so the
		// directional loop's "already matched" check is O(1) instead of O(matches).
		streetMatches := reStreetAddress.FindAllStringIndex(line, -1)
		var streetFP *streetFPContext
		var streetConfidence float64
		if len(streetMatches) > 0 {
			streetFP = v.newStreetFPContext(line)
			streetConfidence = v.calculateStreetConfidence("", line, lines, lineNum)
		}
		for i, loc := range streetMatches {
			if execguard.LineLoopCancelled(ctx, i) {
				return matches, ctx.Err()
			}
			matchText := line[loc[0]:loc[1]]

			// Validate this is not a false positive (uses per-line precomputed
			// FP locus sets; only the offset-overlap test is per match).
			if streetFP.isFalsePositive(matchText, loc[0]) {
				continue
			}

			confidence := streetConfidence

			// Check negative keywords (per-line invariant)
			if lineHasNegative {
				confidence -= 25
			}

			if confidence <= 0 {
				continue
			}
			if confidence > 100 {
				confidence = 100
			}

			contextInfo := v.buildContextInfo(line, loc[0], len(matchText), linePositiveKeywords, lineNegativeKeywords)

			matches = append(matches, detector.Match{
				Text:       matchText,
				LineNumber: lineNum + 1,
				Type:       "US_STREET_ADDRESS",
				Confidence: confidence,
				Filename:   originalPath,
				Validator:  "physical_address",
				Context:    contextInfo,
				Metadata: map[string]any{
					"source":        "preprocessed_content",
					"original_file": originalPath,
					// Without these, --explain rendered "Flagged as a US street address.
					// (confidence 100%, high)" and nothing else — no mention of the
					// street-type suffix requirement that is this validator's primary
					// false-positive defence, and the single most useful thing to tell a
					// reviewer looking at a number-plus-words match (#363).
					//
					// Both values were already decided above: the street pattern only matches
					// with a recognised street-type suffix, and isFalsePositive was consulted
					// as a `continue` gate. Recording, not scoring — and metadata is not a
					// suppression-hash input, so existing rules keep matching.
					"validation_checks": map[string]bool{
						"street_type_suffix":  true,
						"not_false_positive":  true,
						"no_negative_context": !lineHasNegative,
					},
				},
			})
		}

		// Case-insensitive fallback for lowercased text ("742 evergreen
		// terrace"). Only consulted when the line independently signals an
		// address (positive keyword, or city/state/ZIP shape which
		// reCityStateZip already matches case-insensitively) — without that
		// gate, lowercase suffix words are ordinary prose. Spans already
		// matched case-sensitively are skipped; the small confidence penalty
		// reflects the weaker evidence of a case-mismatched suffix.
		if len(linePositiveKeywords) > 0 || reCityStateZip.MatchString(line) {
			anyCase := reStreetAddressAnyCase.FindAllStringIndex(line, -1)
			if len(anyCase) > 0 && streetFP == nil {
				streetFP = v.newStreetFPContext(line)
				streetConfidence = v.calculateStreetConfidence("", line, lines, lineNum)
			}
			for i, loc := range anyCase {
				if execguard.LineLoopCancelled(ctx, i) {
					return matches, ctx.Err()
				}
				if spanContains(streetMatches, loc[0]) {
					continue
				}
				matchText := line[loc[0]:loc[1]]
				if streetFP.isFalsePositive(matchText, loc[0]) {
					continue
				}

				confidence := streetConfidence - 10
				if lineHasNegative {
					confidence -= 25
				}
				if confidence <= 0 {
					continue
				}
				if confidence > 100 {
					confidence = 100
				}

				contextInfo := v.buildContextInfo(line, loc[0], len(matchText), linePositiveKeywords, lineNegativeKeywords)

				matches = append(matches, detector.Match{
					Text:       matchText,
					LineNumber: lineNum + 1,
					Type:       "US_STREET_ADDRESS",
					Confidence: confidence,
					Filename:   originalPath,
					Validator:  "physical_address",
					Context:    contextInfo,
					Metadata: map[string]any{
						"source":        "preprocessed_content",
						"original_file": originalPath,
						// Without these, --explain rendered "Flagged as a US street address.
						// (confidence 100%, high)" and nothing else — no mention of the
						// street-type suffix requirement that is this validator's primary
						// false-positive defence, and the single most useful thing to tell a
						// reviewer looking at a number-plus-words match (#363).
						//
						// Both values were already decided above: the street pattern only matches
						// with a recognised street-type suffix, and isFalsePositive was consulted
						// as a `continue` gate. Recording, not scoring — and metadata is not a
						// suppression-hash input, so existing rules keep matching.
						"validation_checks": map[string]bool{
							"street_type_suffix":  true,
							"not_false_positive":  true,
							"no_negative_context": !lineHasNegative,
						},
						"case_relaxed": true,
					},
				})
			}
			// Re-collect spans so the directional loop below also skips
			// anything the fallback just reported.
			streetMatches = mergeSpans(streetMatches, anyCase)
		}

		// Detect street addresses with directional prefixes (N., S., E., W.)
		// These are missed by the primary regex due to the period in "N."
		dirMatches := reDirectionalAddr.FindAllStringIndex(line, -1)
		if len(dirMatches) > 0 && streetFP == nil {
			streetFP = v.newStreetFPContext(line)
			streetConfidence = v.calculateStreetConfidence("", line, lines, lineNum)
		}
		for i, loc := range dirMatches {
			if execguard.LineLoopCancelled(ctx, i) {
				return matches, ctx.Err()
			}
			matchText := line[loc[0]:loc[1]]

			// Skip if already matched by primary pattern. streetMatches is sorted
			// by start offset (FindAllStringIndex returns left-to-right), so a
			// binary search for the span containing loc[0] is O(log matches)
			// instead of the O(matches) linear scan that made this loop quadratic.
			if spanContains(streetMatches, loc[0]) {
				continue
			}

			if streetFP.isFalsePositive(matchText, loc[0]) {
				continue
			}

			confidence := streetConfidence

			if lineHasNegative {
				confidence -= 25
			}

			if confidence <= 0 {
				continue
			}
			if confidence > 100 {
				confidence = 100
			}

			contextInfo := v.buildContextInfo(line, loc[0], len(matchText), linePositiveKeywords, lineNegativeKeywords)

			matches = append(matches, detector.Match{
				Text:       matchText,
				LineNumber: lineNum + 1,
				Type:       "US_STREET_ADDRESS",
				Confidence: confidence,
				Filename:   originalPath,
				Validator:  "physical_address",
				Context:    contextInfo,
				Metadata: map[string]any{
					"source":        "preprocessed_content",
					"original_file": originalPath,
					// Without these, --explain rendered "Flagged as a US street address.
					// (confidence 100%, high)" and nothing else — no mention of the
					// street-type suffix requirement that is this validator's primary
					// false-positive defence, and the single most useful thing to tell a
					// reviewer looking at a number-plus-words match (#363).
					//
					// Both values were already decided above: the street pattern only matches
					// with a recognised street-type suffix, and isFalsePositive was consulted
					// as a `continue` gate. Recording, not scoring — and metadata is not a
					// suppression-hash input, so existing rules keep matching.
					"validation_checks": map[string]bool{
						"street_type_suffix":  true,
						"not_false_positive":  true,
						"no_negative_context": !lineHasNegative,
					},
				},
			})
		}
	}

	return matches, nil
}

// calculateStreetConfidence computes confidence for a street address match.
func (v *Validator) calculateStreetConfidence(match, line string, lines []string, lineNum int) float64 {
	// Base confidence: street number + name + recognized type
	confidence := 50.0

	// Check for city/state/ZIP on same line
	if reCityStateZip.MatchString(line) {
		confidence += 30
	} else {
		// Check adjacent lines for city/state/ZIP
		adjacentContext := v.getAdjacentLines(lines, lineNum, 2)
		if reCityStateZip.MatchString(adjacentContext) {
			confidence += 25
		} else {
			// Check for state abbreviation or ZIP alone on adjacent lines
			if reStateAbbrev.MatchString(adjacentContext) && reZIPAlone.MatchString(adjacentContext) {
				confidence += 20
			} else if reZIPAlone.MatchString(adjacentContext) {
				confidence += 10
			}
		}
	}

	// Check for apt/suite/unit on same line or adjacent
	if reAptSuiteUnit.MatchString(line) {
		confidence += 10
	} else {
		adjacentContext := v.getAdjacentLines(lines, lineNum, 1)
		if reAptSuiteUnit.MatchString(adjacentContext) {
			confidence += 5
		}
	}

	// Positive keyword boost
	keywordBoost := v.calculateKeywordBoost(strings.ToLower(line), lines, lineNum)
	confidence += keywordBoost

	return confidence
}

// calculatePOBoxConfidence computes confidence for a PO Box match.
func (v *Validator) calculatePOBoxConfidence(line string, lines []string, lineNum int) float64 {
	// PO Box is a strong signal on its own
	confidence := 60.0

	// Check for city/state/ZIP on same line
	if reCityStateZip.MatchString(line) {
		confidence += 25
	} else {
		// Check adjacent lines
		adjacentContext := v.getAdjacentLines(lines, lineNum, 2)
		if reCityStateZip.MatchString(adjacentContext) {
			confidence += 20
		} else if reZIPAlone.MatchString(adjacentContext) {
			confidence += 10
		}
	}

	// Positive keyword boost
	keywordBoost := v.calculateKeywordBoost(strings.ToLower(line), lines, lineNum)
	confidence += keywordBoost

	return confidence
}

// calculateRuralRouteConfidence computes confidence for a full-form rural route
// match (contains "Box" or spells out "Rural Route" / "Star Route").
func (v *Validator) calculateRuralRouteConfidence(line string, lines []string, lineNum int) float64 {
	confidence := 55.0

	// City/state/ZIP on same line
	if reCityStateZip.MatchString(line) {
		confidence += 20
	} else {
		adjacentContext := v.getAdjacentLines(lines, lineNum, 2)
		if reCityStateZip.MatchString(adjacentContext) {
			confidence += 20
		} else if reStateAbbrev.MatchString(adjacentContext) && reZIPAlone.MatchString(adjacentContext) {
			confidence += 15
		} else if reZIPAlone.MatchString(adjacentContext) {
			confidence += 10
		}
	}

	// Positive keyword boost
	keywordBoost := v.calculateKeywordBoost(strings.ToLower(line), lines, lineNum)
	confidence += keywordBoost

	return confidence
}

// calculateRuralRouteShortConfidence computes confidence for abbreviated rural
// routes without the Box continuation (e.g. "RR 4", "HC 72"). These are only
// actionable when address context is independently present.
func (v *Validator) calculateRuralRouteShortConfidence(line string, lines []string, lineNum int) float64 {
	confidence := 40.0

	// Require city/state/ZIP or positive keyword to reach actionable threshold.
	if reCityStateZip.MatchString(line) {
		confidence += 20
	} else {
		adjacentContext := v.getAdjacentLines(lines, lineNum, 2)
		if reCityStateZip.MatchString(adjacentContext) {
			confidence += 20
		} else if reStateAbbrev.MatchString(adjacentContext) && reZIPAlone.MatchString(adjacentContext) {
			confidence += 15
		} else if reZIPAlone.MatchString(adjacentContext) {
			confidence += 10
		}
	}

	// Positive keyword boost
	keywordBoost := v.calculateKeywordBoost(strings.ToLower(line), lines, lineNum)
	confidence += keywordBoost

	return confidence
}

// calculateAPOConfidence computes confidence for a military APO/FPO/DPO match.
// The compound pattern (PSC/CMR/Unit + APO/FPO/DPO + AA/AE/AP + ZIP) is
// self-guarding — near-zero false positive rate — so the base is very high.
func (v *Validator) calculateAPOConfidence(line string, lines []string, lineNum int) float64 {
	confidence := 80.0

	// Positive keyword boost (minor — pattern is already decisive)
	keywordBoost := v.calculateKeywordBoost(strings.ToLower(line), lines, lineNum)
	confidence += keywordBoost

	return confidence
}

// calculateKeywordBoost returns positive keyword confidence boost. lower is the line lowercased.
func (v *Validator) calculateKeywordBoost(lower string, lines []string, lineNum int) float64 {
	boost := 0.0

	for _, kw := range v.positiveKeywords {
		if containsKeyword(lower, kw) {
			boost += 15
			break // Only count once for same-line keywords
		}
	}

	// Check adjacent lines for keywords (weaker boost), lowercased once for every keyword
	if boost == 0 {
		adjacentContext := strings.ToLower(v.getAdjacentLines(lines, lineNum, 2))
		for _, kw := range v.positiveKeywords {
			if containsKeyword(adjacentContext, kw) {
				boost += 8
				break
			}
		}
	}

	return boost
}

// hasNegativeKeywords checks if lower, the line lowercased, contains negative keywords.
func (v *Validator) hasNegativeKeywords(lower string) bool {
	for _, kw := range v.negativeKeywords {
		if containsKeyword(lower, kw) {
			return true
		}
	}
	return false
}

// isFalsePositiveLine checks if the entire line is a known false positive pattern.
func (v *Validator) isFalsePositiveLine(line string) bool {
	trimmed := strings.TrimSpace(line)

	// Skip empty lines
	if trimmed == "" {
		return true
	}

	// Skip lines that are just a number (line numbers, list items)
	if reAllDigitsLine.MatchString(trimmed) {
		return true
	}

	// Skip numbered list items where the number is the "address number"
	if reNumberedList.MatchString(trimmed) {
		// Only skip if the rest doesn't look like an address
		afterNum := reNumberedList.ReplaceAllString(trimmed, "")
		if !reStreetAddress.MatchString(afterNum) {
			return false // Let it through if the rest has a real address
		}
	}

	return false
}

// isStreetFalsePositive checks whether a street address match is actually a false positive.
// streetFPContext holds the per-line false-positive locus sets (IP, version,
// code-ref, math-expression spans) computed ONCE per line. The original
// isStreetFalsePositive re-ran four whole-line regex scans for every match,
// which is O(matches × line length) — the single-long-line DoS. Building the
// locus sets once and only doing the cheap offset-overlap test per match keeps
// it O(line length). newStreetFPContext runs the regexes lazily: FindAllStringIndex
// is only called when MatchString reports the pattern is present.
type streetFPContext struct {
	line     string
	ipLocs   [][]int
	verLocs  [][]int
	codeLocs [][]int
	mathLocs [][]int

	// addrEvidence is whether the line carries independent evidence that it is an
	// address (see reAddressLabel / reCityStateZIP). It is a per-LINE property, so
	// it is computed lazily at most once and reused for every match on the line --
	// evaluating it per match would put two whole-line regex scans back inside the
	// per-match path, which is the O(matches x line length) shape this type exists
	// to remove.
	addrEvidence     bool
	addrEvidenceDone bool
}

// hasAddressEvidence reports whether this line looks like an address for reasons
// independent of the street name's own words: an explicit address label, or the
// ", City ST ZIP" tail. Memoized per line.
func (c *streetFPContext) hasAddressEvidence() bool {
	if !c.addrEvidenceDone {
		c.addrEvidence = reAddressLabel.MatchString(c.line) || reCityStateZIP.MatchString(c.line)
		c.addrEvidenceDone = true
	}
	return c.addrEvidence
}

func (v *Validator) newStreetFPContext(line string) *streetFPContext {
	c := &streetFPContext{line: line}
	if reIPAddress.MatchString(line) {
		c.ipLocs = reIPAddress.FindAllStringIndex(line, -1)
	}
	if reVersion.MatchString(line) {
		c.verLocs = reVersion.FindAllStringIndex(line, -1)
	}
	if reCodeLineRef.MatchString(line) {
		c.codeLocs = reCodeLineRef.FindAllStringIndex(line, -1)
	}
	if reMathExpr.MatchString(line) {
		c.mathLocs = reMathExpr.FindAllStringIndex(line, -1)
	}
	return c
}

func overlapsAny(locs [][]int, matchStart int) bool {
	for _, loc := range locs {
		if matchStart >= loc[0] && matchStart < loc[1] {
			return true
		}
	}
	return false
}

// mergeSpans merges two span lists (each sorted by start offset, as
// FindAllStringIndex returns them) into one sorted list, preserving the
// sorted-by-start invariant spanContains relies on for its binary search.
func mergeSpans(a, b [][]int) [][]int {
	if len(b) == 0 {
		return a
	}
	if len(a) == 0 {
		return b
	}
	out := make([][]int, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i][0] <= b[j][0] {
			out = append(out, a[i])
			i++
		} else {
			out = append(out, b[j])
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}

// spanContains reports whether pos falls inside any [start,end) span in locs.
// locs must be sorted by start offset (as FindAllStringIndex returns them),
// enabling an O(log n) binary search instead of an O(n) scan — this is what
// removes the quadratic "already matched by the primary pattern" check in the
// directional-address loop.
func spanContains(locs [][]int, pos int) bool {
	lo, hi := 0, len(locs)
	for lo < hi {
		mid := (lo + hi) / 2
		switch {
		case pos < locs[mid][0]:
			hi = mid
		case pos >= locs[mid][1]:
			lo = mid + 1
		default:
			return true // locs[mid][0] <= pos < locs[mid][1]
		}
	}
	return false
}

// isFalsePositive is the per-match test. It uses the precomputed per-line locus
// sets (no whole-line regex rescans) plus the genuinely match-local checks
// (file-extension trailing dot, street-name word heuristics).
func (c *streetFPContext) isFalsePositive(match string, matchStart int) bool {
	line := c.line

	// Part of an IP address / version string / code file ref / math expression?
	if overlapsAny(c.ipLocs, matchStart) ||
		overlapsAny(c.verLocs, matchStart) ||
		overlapsAny(c.codeLocs, matchStart) ||
		overlapsAny(c.mathLocs, matchStart) {
		return true
	}

	// Check if the trailing dot of the match is actually part of a file extension
	// e.g., "100 North Dr.go" — the "Dr." is part of "Dr.go"
	//
	// The word after the dot must actually BE a source-file extension. Testing
	// only "is it alphabetic" also swallowed the abbreviation-plus-unit form that
	// real addresses use when the space is omitted: "4821 Maple Dr.Suite 200" and
	// "1 Oak St.Apt 4" reported nothing, while the same lines with a space
	// reported a finding. That is a leak, not a scoring nit -- an unreported
	// address is never handed to the redactor, and a file with no findings has no
	// redacted output written at all.
	matchEnd := matchStart + len(match)
	if matchEnd < len(line) && line[matchEnd-1] == '.' {
		if isSourceFileExtension(line[matchEnd:]) {
			return true
		}
	}
	// Also check: match without dot but next char after match is a dot then alpha
	if matchEnd < len(line) && line[matchEnd] == '.' {
		if isSourceFileExtension(line[matchEnd+1:]) {
			return true
		}
	}

	// Reject very short street names with common code words
	// e.g., "1 Main Dr" is fine, but single-char names are suspicious
	parts := strings.Fields(match)
	if len(parts) >= 3 {
		// Street name is everything between number and type
		streetName := strings.Join(parts[1:len(parts)-1], " ")
		if len(streetName) <= 1 {
			return true // Single-character street names are suspicious
		}

		// Reject if the street name is a month/day name (e.g., "12 January Dr"),
		// UNLESS the line carries independent address evidence.
		//
		// May Street, March Street, August Avenue and June Court are all real US
		// streets, so this heuristic deleted real addresses: "Mailing address: 1420
		// May Street, Springfield IL 62704" reported nothing while the identical
		// line with "Oak" reported a finding. Because only reported findings are
		// handed to the redactor -- and a file with no findings has no redacted
		// output written at all -- the whole address stayed in cleartext.
		nameWords := strings.Fields(streetName)
		if len(nameWords) == 1 {
			if monthNames[strings.ToLower(nameWords[0])] && !c.hasAddressEvidence() {
				return true
			}
		}

		// Reject if the street name contains unlikely words (prepositions, common nouns)
		// that indicate the regex is greedily matching a non-address phrase.
		// Only apply this heuristic when the name has multiple words and one of them
		// is clearly a non-street word, suggesting a phrase like "connections on Main".
		hasUnlikely := false
		hasRealName := false
		for _, w := range nameWords {
			lower := strings.ToLower(w)
			if unlikelyStreetWords[lower] {
				hasUnlikely = true
			} else {
				hasRealName = true
			}
		}
		// If the name part has unlikely words and the overall structure looks like
		// "N things preposition Name Suffix", reject it -- UNLESS the line carries
		// independent address evidence.
		//
		// The exemption matters because articles are ordinary in real street names:
		// "The Meadows Drive", "The Oaks Boulevard", "Isle of Wight Road", "Avenue
		// of the Americas". Those all begin (or contain) a word in
		// unlikelyStreetWords, so "Mailing address: 88 The Meadows Drive,
		// Springfield IL 62704" reported nothing while "88 Meadows Drive" reported
		// a finding.
		//
		// "100 connections on Main Loop" has neither a label nor a city/state/ZIP
		// tail, so it stays suppressed and the heuristic keeps doing its job.
		if hasUnlikely && hasRealName && len(nameWords) >= 2 {
			// Check if the first word of the street name is an unlikely word
			// Pattern: "100 connections on Main Loop" — "connections" is first, unlikely
			if unlikelyStreetWords[strings.ToLower(nameWords[0])] && !c.hasAddressEvidence() {
				return true
			}
		}
	}

	return false
}

// sourceFileExtensions are the extensions that make "<StreetType>.<word>" a code
// reference rather than an address. Kept in sync with reCodeLineRef, which does
// the same job for the whole-line form ("42 handler.go").
var sourceFileExtensions = map[string]bool{
	"go": true, "py": true, "js": true, "ts": true, "java": true, "rb": true,
	"rs": true, "c": true, "cpp": true, "h": true, "cs": true, "swift": true,
	"kt": true, "php": true, "scala": true, "m": true, "mm": true,
}

// isSourceFileExtension reports whether rest BEGINS with a source-file extension
// as a complete token, i.e. the text after a dot really is an extension and not
// the next word of an address.
//
// "Dr.go handler"    -> "go"    -> true  (a code reference)
// "Dr.Suite 200"     -> "suite" -> false (an address with the space omitted)
// "St.Apt 4"         -> "apt"   -> false
//
// The token must END at a non-word byte, so "Dr.gopher Lane" is not read as ".go".
func isSourceFileExtension(rest string) bool {
	if rest == "" {
		return false
	}
	end := 0
	for end < len(rest) && isWordByteASCII(rest[end]) {
		end++
	}
	if end == 0 {
		return false
	}
	return sourceFileExtensions[strings.ToLower(rest[:end])]
}

// isWordByteASCII reports whether b is a letter, digit or underscore.
func isWordByteASCII(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') || b == '_'
}

// getAdjacentLines returns concatenated text from lines adjacent to lineNum.
func (v *Validator) getAdjacentLines(lines []string, lineNum, radius int) string {
	var parts []string
	for i := lineNum - radius; i <= lineNum+radius; i++ {
		if i >= 0 && i < len(lines) && i != lineNum {
			parts = append(parts, lines[i])
		}
	}
	return strings.Join(parts, " ")
}

// buildContextInfo constructs context info for a match.
// buildContextInfo builds the ContextInfo for a match. posKW/negKW are the
// per-line keyword sets, computed ONCE per line in ValidateContentCtx and passed
// in — the original scanned every positive and negative keyword over the whole
// line for every match, which is O(matches × line length × keywords), the
// dominant cost of the single-long-line DoS. Only the ±50-char before/after
// slice is genuinely per match.
func (v *Validator) buildContextInfo(line string, matchStart, matchLen int, posKW, negKW []string) detector.ContextInfo {
	contextInfo := detector.ContextInfo{
		FullLine:         line,
		PositiveKeywords: posKW,
		NegativeKeywords: negKW,
	}

	start := matchStart - 50
	if start < 0 {
		start = 0
	}
	end := matchStart + matchLen + 50
	if end > len(line) {
		end = len(line)
	}

	contextInfo.BeforeText = line[start:matchStart]
	contextInfo.AfterText = line[matchStart+matchLen : end]

	return contextInfo
}

// keywordsPresent returns the subset of keywords present in lower, the line lowercased,
// computed once per line (see buildContextInfo).
func (v *Validator) keywordsPresent(lower string, keywords []string) []string {
	var found []string
	for _, kw := range keywords {
		if containsKeyword(lower, kw) {
			found = append(found, kw)
		}
	}
	return found
}

// CalculateConfidence calculates the confidence score for a potential address match.
func (v *Validator) CalculateConfidence(match string) (float64, map[string]bool) {
	checks := map[string]bool{
		"has_street_number":  false,
		"has_street_name":    false,
		"has_street_type":    false,
		"has_city_state":     false,
		"has_zip":            false,
		"not_false_positive": true,
	}

	confidence := 50.0

	// Check street address components
	if reStreetAddress.MatchString(match) {
		checks["has_street_number"] = true
		checks["has_street_name"] = true
		checks["has_street_type"] = true
		confidence = 50.0
	} else if rePOBox.MatchString(match) {
		checks["has_street_number"] = true
		confidence = 60.0
	}

	// Check for city/state/ZIP
	if reCityStateZip.MatchString(match) {
		checks["has_city_state"] = true
		checks["has_zip"] = true
		confidence += 30
	}

	if confidence > 100 {
		confidence = 100
	}

	return confidence, checks
}

// AnalyzeContext analyzes the context around a match and returns a confidence adjustment.
func (v *Validator) AnalyzeContext(match string, context detector.ContextInfo) float64 {
	var impact float64

	fullContext := strings.ToLower(context.BeforeText + " " + context.FullLine + " " + context.AfterText)

	// Positive keywords boost
	for _, kw := range v.positiveKeywords {
		if containsKeyword(fullContext, kw) {
			impact += 15
			break
		}
	}

	// Negative keywords penalty
	for _, kw := range v.negativeKeywords {
		if containsKeyword(fullContext, kw) {
			impact -= 20
			break
		}
	}

	// Cap impact
	if impact > 30 {
		impact = 30
	} else if impact < -30 {
		impact = -30
	}

	return impact
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ssn

import (
	stdctx "context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/tabular"
	"github.com/awslabs/ferret-scan/v2/internal/validators/kwmatch"
)

// Pre-compiled regex patterns used across validator methods.
var (
	reEmail          = regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)
	rePhoneEnhanced  = regexp.MustCompile(`\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}`)
	reDate           = regexp.MustCompile(`\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2}`)
	reSSNEnhanced    = regexp.MustCompile(`\d{3}[-\s]?\d{2}[-\s]?\d{4}`)
	reNameEnhanced   = regexp.MustCompile(`\b[A-Z][a-z]+\s+[A-Z][a-z]+\b`)
	reMultiSpace3    = regexp.MustCompile(`\s{3,}`)
	reAllDigits      = regexp.MustCompile(`^\d+$`)
	reNumber         = regexp.MustCompile(`\d+`)
	reSSNStrict      = regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)
	reCreditCard     = regexp.MustCompile(`\d{4}-\d{4}-\d{4}-\d{4}`)
	rePhoneStrict    = regexp.MustCompile(`\d{3}-\d{3}-\d{4}`)
	reMultiSpace2    = regexp.MustCompile(`\s{2,}`)
	reNameSSN        = regexp.MustCompile(`[A-Z][a-z]+\s+[A-Z][a-z]+\s+\d{3}-\d{2}-\d{4}`)
	reCSV            = regexp.MustCompile(`"[^"]*",\s*"[^"]*"`)
	reDigitSequences = regexp.MustCompile(`\b\d{18}\b`)
)

// containsKeyword reports whether text contains keyword as a whole word/phrase,
// case-insensitively. Whole-word matching stops short keywords from firing
// inside unrelated words — "hr" in "Christopher", "ein" in "Einstein", "ext" in
// "next", "code" in "barcode" — which both fabricated context boosts on non-SSN
// lines and spuriously penalized real SSNs.
//
// ModeAlnum treats '_' as a word boundary, so a keyword is found inside a
// snake_case identifier ("customer_ssn", "TEST_VALUE") exactly as it is
// between spaces. Code and config — where those identifiers dominate — are
// primary scan targets for this tool.
func containsKeyword(text, keyword string) bool {
	return kwmatch.Contains(text, keyword)
}

// Penalty and floor for a line that isEncodedData judges to be a dense numeric
// blob rather than prose or a table.
//
// The pair replaces a hard `continue`. Choosing them is a choice about which
// mistake to make, so both directions are stated:
//
//   - too small a penalty and dense machine output regains the confidence the
//     heuristic exists to remove;
//   - too large a penalty, or no floor, and the change is the old veto wearing a
//     number — a value that has already passed structural validation disappears
//     from the report and therefore from the redacted output.
//
// 40 is the size of the existing globalTestPatterns penalty, so a line that looks
// like encoded data costs about what a line that looks like test data costs. A
// bare 9-digit candidate on such a line lands in LOW and is filtered out of the
// default review surface without being erased.
//
// The floor is 60, the MEDIUM boundary, and it applies only to the canonical
// hyphenated form with a valid area number — the one shape the validator already
// treats as strong enough to stand without a keyword (see isStrongHyphenatedSSN).
// That value is what an SSN looks like, so no quantity of surrounding digits
// should push it out of the default view. Anything weaker keeps the full penalty.
const (
	encodedDataPenalty     = 40.0
	encodedDataStrongFloor = 60.0
)

// confidenceCeilingKey is the Match.Metadata key a validator sets to declare a hard
// upper bound that downstream adjustment stages must respect.
//
// Clamping inside the validator is NOT sufficient on its own. The dual-path bridge
// applies a document-level context adjustment AFTER the validator returns —
// tabular_boost is +20 for a CSV — which took a value capped at 55 back to 75, above
// the MEDIUM bar the cap exists to put it below. Measured end to end before this:
// validator 55, CLI 75.
//
// The bridge calls clampToCeiling immediately after that adjustment, so publishing
// the bound here is what makes it hold. The secrets validator already does exactly
// this for unlabelled hex identifiers, and its comment records the same 55 -> 80
// surprise.
//
// The string must match validators.ConfidenceCeilingKey. It is duplicated rather
// than imported because internal/validators imports this package, so depending on it
// here would be a cycle — the same reason the secrets validator duplicates it.
const confidenceCeilingKey = "confidence_ceiling"

// buildSSNMetadata assembles a match's metadata, publishing a confidence ceiling
// when the column header contradicted the finding.
func buildSSNMetadata(checks map[string]bool, contextImpact float64, originalPath string, capByHeader bool) map[string]any {
	meta := map[string]any{
		"validation_checks": checks,
		"context_impact":    contextImpact,
		"source":            "preprocessed_content",
		"original_file":     originalPath,
	}
	if capByHeader {
		meta[confidenceCeilingKey] = contradictingHeaderCap
	}
	return meta
}

// contradictingHeaderCap bounds a tabular match whose own column header names the
// column as something other than an identifier.
//
// 55 sits below the MEDIUM boundary of 60, so the value leaves the default review
// surface and stops blocking a pre-commit hook, while remaining REPORTED and
// therefore redacted. It matches what the same keywords already produce inline
// ("tracking_number 130-07-5728" scores 55), so a value is not judged differently
// according to whether its label sits beside it or above it — which was the entire
// defect this addresses.
const contradictingHeaderCap = 55.0

// headerContradicts reports whether a column header names the column as something
// that is not an identifier.
func (v *Validator) headerContradicts(header string) bool {
	for _, kw := range v.negativeKeywords {
		if containsKeyword(header, kw) {
			return true
		}
	}
	return false
}

// headerSupports reports whether a column header names the column as an identifier.
//
// Checked so a header carrying BOTH signals is not capped: "employee_ssn" contains
// "employee id"-adjacent vocabulary in some exports, and a column that says "ssn"
// must never be demoted for also matching a negative token.
func (v *Validator) headerSupports(header string) bool {
	for _, kw := range v.positiveKeywords {
		if containsKeyword(header, kw) {
			return true
		}
	}
	return false
}

// identifierHeaderSuffixes are the trailing tokens that make a column header the NAME
// OF AN IDENTIFIER for something.
//
// A header is an identifier column if its last token is one of these. That is a
// structural test on the header's shape, not a vocabulary lookup, which is the whole
// point: the negative list can only demote a qualifier somebody thought to add.
var identifierHeaderSuffixes = map[string]bool{
	"id": true, "ids": true, "identifier": true,
	"no": true, "num": true, "number": true,
	"code": true, "key": true, "ref": true, "reference": true,
}

// headerNamesAnotherIdentifier reports whether a column header has the SHAPE of an
// identifier column for something that is not a person's SSN.
//
// This is the second arm of the header cap, and it exists because the first arm —
// headerContradicts — can only fire on a fixed ~45-word negative list. A header naming a
// DIFFERENT identifier that nobody added to that list got no demotion at all, so a whole
// column of business IDs was reported at HIGH. Measured on 500-row CSVs of SSN-shaped
// values, one column each:
//
//	header             before        after
//	tracking_number    500 @ 55      unchanged  (already on the negative list)
//	permit_number      500 @ 55      unchanged  (already on the negative list)
//	parcel_id          500 @ 100     500 @ 55
//	meter_number       498 @ 100     498 @ 55
//	record_id          495 @ 100     495 @ 55   (undashed \d{9}, swept in by the pattern)
//	ssn                500 @ 100     unchanged  (headerSupports wins)
//	employee_id        500 @ 100     unchanged  (headerSupports wins)
//
// The QUALIFIER is consulted, and a first version of this that ignored it was wrong.
// Measuring one column per header showed the omission produced exactly the inconsistency
// this issue is about — the same concept judged differently by its suffix:
//
//	employee_id      100      employee_number   55   <- same thing, two spellings
//
// So the qualifier is tested against the positive vocabulary as a PREFIX: a header
// qualifies as SSN-adjacent when some positive keyword begins with it. "employee" opens
// "employee id" and "employee record", so employee_number now matches employee_id at 100.
// "tax" opens "tax id", so tax_number holds. "record" opens nothing ("employee record"
// begins with "employee"), so record_id is still capped, which is one of the reported
// cases. Prefix rather than substring for that reason: substring matching would let
// record_id off via "employee record" and lose the defect.
//
// This CAPS, it never vetoes: contradictingHeaderCap is 55, so the value stays REPORTED
// and therefore still reaches the redactor. Nothing leaves the sink — what changes is
// whether a column of parcel numbers occupies the default review surface and fails a
// HIGH-gated pre-commit hook.
//
// Residual, measured and stated rather than hidden: member_number, member_id and
// patient_id are capped. That is deliberate — a membership or patient identifier is
// normally exactly that, and the medical-identifier validator is what claims those
// columns. Each is still reported at 55 and still redacted, so the only change is which
// review surface it lands on.
func (v *Validator) headerNamesAnotherIdentifier(header string) bool {
	// Split on non-alphanumerics: real exports use parcel_id, "Parcel ID" and parcel-id
	// interchangeably.
	fields := strings.FieldsFunc(header, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if len(fields) < 2 {
		// A bare "id" or "number" column names no particular thing, so it is not evidence
		// EITHER way and must not be capped on shape alone — that is a column an export
		// may well use for an SSN.
		return false
	}
	if !identifierHeaderSuffixes[strings.ToLower(fields[len(fields)-1])] {
		return false
	}

	qualifier := strings.ToLower(strings.Join(fields[:len(fields)-1], " "))
	return !v.qualifierIsSSNAdjacent(qualifier)
}

// identityQualifiers are qualifiers naming an identity DOCUMENT or a PERSON, so a column
// called "<qualifier>_id" is a plausible home for a person's SSN and must not be capped.
//
// The distinction this encodes is person-qualified versus thing-qualified. A parcel, a
// meter, an asset and a shipment are not people, so an identifier for one is not a
// plausible SSN; a member, a participant and an employee are, and US benefits and payroll
// exports really do key on the SSN itself.
//
// The list is not invented, and two earlier versions of it were wrong in opposite
// directions — both caught by tests already in the tree rather than by review:
//
//   - Ignoring the qualifier demoted employee_number while employee_id stayed at 100, the
//     same concept split by its suffix.
//   - Excluding "member" and "participant" on the theory that they belong to the medical
//     validator contradicted the scorecorpus, which labels c19_honest_member_id and
//     c20_honest_participant_id BandHigh with the rationale "Real-world layout that must
//     not hide an SSN from the redactor". The corpus is the authority on that question.
//
// The abbreviations are here because no positive keyword spells them out, and
// TestSupportingHeaderIsUnaffected already requires govt_id, sin, nino, socsec and
// personnummer to stay HIGH.
var identityQualifiers = map[string]bool{
	// Identity documents, including the non-US ones the corpus and tests already name.
	"ssn": true, "sin": true, "nino": true, "socsec": true, "personnummer": true,
	"codice fiscale": true, "tin": true, "ein": true, "itin": true, "nid": true,
	"govt": true, "government": true, "national": true, "federal": true,
	"tax": true, "taxpayer": true, "social": true, "social security": true,
	"national insurance": true, "social insurance": true,

	// Words naming a PERSON. A column identifying a person is where an SSN legitimately
	// lives; this is the half that separates member_id from parcel_id.
	"employee": true, "personnel": true, "payroll": true, "personal": true,
	"member": true, "participant": true, "patient": true, "beneficiary": true,
	"subscriber": true, "enrollee": true, "dependent": true, "retiree": true,
	"applicant": true, "student": true, "customer": true, "client": true,
	"individual": true, "person": true, "worker": true, "staff": true,
}

// genericIdentifierTokens are the words that name an identifier and nothing else.
//
// A qualifier made only of these — "id" in id_number, "no" in no_id — names no particular
// thing, so there is no evidence to demote on, exactly as for a bare "id" column. The
// scorecorpus labels c17_honest_id_number BandHigh for this reason.
var genericIdentifierTokens = map[string]bool{
	"id": true, "ids": true, "identifier": true, "no": true,
	"num": true, "number": true, "code": true, "key": true, "ref": true, "reference": true,
}

// qualifierIsSSNAdjacent reports whether a header's qualifier names something a person's
// SSN could legitimately be filed under.
//
// Two sources, so the rule follows the vocabulary instead of freezing a copy of it:
//
//  1. the identityQualifiers set above, for abbreviations and non-US documents;
//  2. any positive keyword this qualifier OPENS — "employee" opens "employee id", "tax"
//     opens "tax id" — so a keyword added to positiveKeywords later is honoured here
//     without a second edit.
//
// Prefix on a word boundary rather than substring, and that choice is load-bearing:
// substring matching would let "record" through via "employee record" and lose record_id,
// which is one of the reported cases.
func (v *Validator) qualifierIsSSNAdjacent(qualifier string) bool {
	if qualifier == "" {
		return false
	}
	if identityQualifiers[qualifier] {
		return true
	}
	// A qualifier made only of identifier words names nothing in particular — "id" in
	// id_number — so it is no more evidence than a bare "id" column.
	allGeneric := true
	for _, tok := range strings.Fields(qualifier) {
		if !genericIdentifierTokens[tok] {
			allGeneric = false
			break
		}
	}
	if allGeneric {
		return true
	}
	for _, kw := range v.positiveKeywords {
		if kw == qualifier || strings.HasPrefix(kw, qualifier+" ") {
			return true
		}
	}
	return false
}

// Validator implements the detector.Validator interface for detecting
// Social Security Numbers using regex patterns and contextual analysis.
type Validator struct {
	pattern string
	regex   *regexp.Regexp

	// Keywords that suggest an SSN context
	positiveKeywords []string

	// Keywords that suggest this is not an SSN
	negativeKeywords []string

	// Enhanced domain-specific keywords for better context analysis
	hrKeywords         []string
	taxKeywords        []string
	healthcareKeywords []string

	// Global test patterns for enhanced false positive detection
	globalTestPatterns []string

	// Observability
	observer observability.Observer
}

// NewValidator creates and returns a new Validator instance
// with predefined patterns and keywords for detecting Social Security Numbers.
func NewValidator() *Validator {
	v := &Validator{
		// SSN patterns: XXX-XX-XXXX, XXX XX XXXX, XXXXXXXXX only
		pattern: `\b(?:\d{3}-\d{2}-\d{4}|\d{3}\s\d{2}\s\d{4}|\d{9})\b`,
		positiveKeywords: []string{
			"ssn", "social security", "social security number", "social", "ein",
			"tax id", "taxpayer id", "identification number", "employee id",
			"federal id", "government id", "national id", "personal id",
			"identity", "benefits", "medicare", "medicaid", "irs", "w2", "w-2",
			"1099", "tax return", "tax form", "employment", "payroll",
			"hr", "human resources", "personnel", "employee record",
		},
		negativeKeywords: []string{
			"phone", "telephone", "fax", "zip", "postal", "area code",
			"extension", "ext", "routing", "account", "credit card", "card",
			"test", "example", "sample", "dummy", "fake", "mock", "demo",
			"template", "placeholder", "000-00-0000", "123-45-6789",
			"111-11-1111", "222-22-2222", "333-33-3333", "444-44-4444",
			"555-55-5555", "666-66-6666", "777-77-7777", "888-88-8888",
			"999-99-9999", "serial", "model", "version", "build",
			"encoded", "numeric", "code", "hash", "uuid", "guid",
			// Procurement/operations vocabulary: SSN-shaped tokens labeled as
			// any of these scored 60 MEDIUM (displayed by default) in the
			// reranker-benchmark corpus — part/lot/requisition numbers in the
			// XXX-XX-XXXX shape are common in ERP exports. The per-keyword
			// -15 same-line penalty pushes them below the display bar while
			// keyword-anchored real SSNs stay at 100.
			"part number", "part no", "requisition", "lot", "batch",
			"work order", "invoice", "rma", "asset tag", "asset",
			"case", "ticket", "sku", "purchase order", "docket",
			"tracking", "shipment", "order number",
			"po", "permit", "reservation", "bin",
			"accession", "specimen", "contract", "txn", "transaction",
			// "policy" and "grant" are intentionally NOT listed as bare words:
			// insurance-policy and grant/benefit documents legitimately carry
			// SSNs on the same line ("policy holder SSN:", "grant recipient SSN"),
			// and "Grant" is a common surname — a bare "grant" penalty demoted
			// real SSNs near a person named Grant. Only the ID-number forms, which
			// share the SSN shape in ERP/grants-management exports, suppress.
			"policy number", "policy no", "grant number", "grant no",
		},
		hrKeywords: []string{
			"payroll", "hr", "human resources", "employee", "personnel", "staff",
			"employment", "hire", "onboarding", "benefits", "compensation",
			"employee record", "employee file", "personnel file", "hr system",
		},
		taxKeywords: []string{
			"tax", "w2", "w-2", "1099", "irs", "tax return", "tax form", "tax document",
			"tax filing", "tax preparation", "tax year", "tax id", "taxpayer",
			"federal tax", "state tax", "income tax", "tax liability",
		},
		healthcareKeywords: []string{
			"medical", "medicare", "medicaid", "insurance", "patient", "healthcare",
			"health record", "medical record", "patient record", "health plan",
			"medical insurance", "health insurance", "patient id", "medical id",
		},
		globalTestPatterns: []string{
			// Strong test-data indicators. Generic doc/config words
			// ("documentation", "readme", "template", "default", "tutorial") were
			// intentionally removed: they commonly appear on legitimate doc/config
			// lines that may also carry a real SSN, and a -40 penalty on their mere
			// presence pushed genuine SSNs below the surfacing threshold.
			"test", "example", "sample", "demo", "placeholder", "mock", "fake",
			"lorem ipsum", "john doe", "jane smith", "foo bar", "qwerty",
			"111111111", "222222222", "333333333", "444444444", "555555555",
			"777777777", "888888888", "999999999", "123456789", "987654321",
		},
	}

	// Compile the regex pattern once at initialization
	v.regex = regexp.MustCompile(v.pattern)

	return v
}

// SetObserver sets the observability component
func (v *Validator) SetObserver(observer observability.Observer) {
	v.observer = observer
}

// lineContext holds per-line analysis results that are identical for every match
// on the same line. Computing these once per line (instead of once per match)
// turns the previous O(matches * lineLength) hot path into O(lineLength + matches):
// none of these values depend on the individual match, so recomputing them for
// every match on a long, match-dense line was the source of the O(n^2) blowup.
type lineContext struct {
	lower         string          // strings.ToLower(line), reused for all keyword scans
	isTabular     bool            // v.isTabularData(line, ...) — match arg is unused
	isEnhancedTab bool            // v.isEnhancedTabularData(line, ...) — value arg is unused
	isEncoded     bool            // v.isEncodedData(line, ...) — match arg is unused
	keywordOnLine map[string]bool // per keyword: whole-word, or as a label for a positive list (labels.go)

	// columnHeader is the header cell naming THIS match's column, lowercased, or
	// "" when the document is not a delimited table.
	//
	// Unlike every field above it varies per MATCH rather than per line, because
	// the column changes along a row. It exists because keyword scanning is
	// per-LINE, so a CSV header row is invisible to it — and that single fact was
	// the whole bug. Measured on identical text:
	//
	//	"Phone: 130-07-5728"          -> 55  (negative keyword seen)
	//	"a,phone,c" / "x,130-07-5728" -> 100 (header on another line, unseen)
	//
	// Same word, same validator, 45 points apart. The keyword list already covers
	// tracking/invoice/sku/serial/account/phone/zip; it simply never got to read
	// the header. Nothing here adds a new suppression mechanism.
	columnHeader string

	// passportLabel is set when the line, or a field label on the line above it, names its
	// values as passport numbers (#939, namesAPassport).
	passportLabel bool
}

// newLineContext precomputes the per-line-global analysis values once. Every map
// entry and boolean below is a pure function of the line text alone, so a match's
// position on the line never changes the result.
func (v *Validator) newLineContext(line string) *lineContext {
	lc := &lineContext{
		lower:         strings.ToLower(line),
		isTabular:     v.isTabularData(line, ""),
		isEnhancedTab: v.isEnhancedTabularData(line, ""),
		isEncoded:     v.isEncodedData(line, ""),
		keywordOnLine: make(map[string]bool),
	}

	// Cache whole-line keyword presence for every keyword the per-match analysis
	// consults. containsKeyword lowercases internally, so we pass the original
	// line here to keep results byte-for-byte identical to the previous code.
	cache := func(keywords []string) {
		for _, kw := range keywords {
			if _, ok := lc.keywordOnLine[kw]; !ok {
				lc.keywordOnLine[kw] = containsKeyword(line, kw)
			}
		}
	}
	// The lists that lower a finding, and the ITIN keywords, keep that whole-word match.
	// They are cached FIRST, and cacheLabels leaves a keyword already cached as it is, so
	// a keyword that is ever in a positive list too keeps the whole-word match there as
	// well (wholeWordLists, labels.go).
	for _, list := range v.wholeWordLists() {
		cache(list)
	}
	// The positive lists are matched as labels, so a camelCase or concatenated key counts
	// as its spaced spelling does (#1113 part F, labels.go). urlVetoLabels is one of them:
	// labelsTheIdentifier reads it, and every entry is a positive keyword today, so it adds
	// no scan; it is listed so a label added to that list alone is still cached.
	v.cacheLabels(lc)

	return lc
}

// ValidateContent validates preprocessed content for SSNs
func (v *Validator) ValidateContent(content string, originalPath string) ([]detector.Match, error) {
	// Backward-compatible shim: run with a background context (never cancels).
	return v.ValidateContentCtx(stdctx.Background(), content, originalPath)
}

// ValidateContentCtx implements execguard.ContextAwareValidator: it is the
// context-aware form of ValidateContent, polling ctx once per line so a runaway
// scan of a large multi-line input is reclaimed promptly (v2 Phase 3). On
// cancellation it returns the matches gathered so far plus ctx.Err(), so a
// timed-out scan surfaces partial findings rather than discarding them.
func (v *Validator) ValidateContentCtx(ctx stdctx.Context, content string, originalPath string) ([]detector.Match, error) {
	var matches []detector.Match

	// Split content into lines for processing
	lines := strings.Split(content, "\n")

	// Whether this file's text extraction can GLUE two adjacent numeric fields into one digit run,
	// which is the only condition under which findSSNsInConcatenatedNumbers has anything real to find.
	//
	// Was `strings.Contains(originalPath, ".docx")`, which was wrong in BOTH directions (#460):
	// too loose, because any path containing that substring qualified -- `sheet.docx.csv`, a directory
	// named `docx-exports/`, `report.docx.bak` -- and too narrow in a way that turned out not to
	// matter, for a reason worth recording rather than guessing at.
	//
	// MEASURED, two adjacent fields each holding a bare 9-digit number, read back with
	// --preprocess-only:
	//
	//	.docx  two <w:r> runs        -> "449874100130075728"    GLUED
	//	.pptx  two <a:r> runs        -> "449874100 130075728"   space
	//	.xlsx  two adjacent cells    -> "449874100	130075728"  tab
	//
	// So the Word run path is the only extractor here that produces the shape. The issue's premise
	// that "`.xlsx` extraction concatenates cells by construction" does not hold for this codebase --
	// it separates them -- so widening to spreadsheets would add reach the rule cannot use.
	//
	// And widening to EVERYTHING was measured and rejected outright. Forcing the gate on:
	//
	//	3,000 real text/code/doc files (22MB)   145 -> 147 findings   (+2, both LOW, both false)
	//	one 125KB log, 2,000 18-digit runs        0 -> 3,114 findings
	//
	// An 18-digit run is ordinary in a log (an id pair, an epoch pair), and `couldBeSSN` on both
	// halves is far too weak to carry that load on its own.
	isConcatenatingExtractor := gluesAdjacentFields(originalPath)

	// Recognise a delimited table ONCE per document, so each match can be resolved
	// to the header cell naming its column.
	//
	// tabular.Analyze is conservative by construction — it requires >=3 fields, a
	// header whose cells look like column names, and >=80% of sampled rows agreeing
	// on the field count. Ragged rows, unbalanced quotes, or a comma-rich sentence
	// all yield a non-table, which leaves every score exactly as it was. That is
	// why this can be wired into the keyword path without a new suppression rule.
	table := tabular.Analyze(content)

	for lineNum, line := range lines {
		// Cooperative cancellation: stop promptly if the scan's deadline fired
		// or it was cancelled, returning what we have plus the reason.
		if execguard.LineLoopCancelled(ctx, lineNum) {
			return matches, ctx.Err()
		}
		// Use FindAllStringIndex so we enumerate matches with their byte offsets in a
		// single regex pass (FindAllString already did one pass; this is equivalent).
		// We deliberately compute the context window from the FIRST occurrence of each
		// distinct token (cached below), preserving the exact behavior of the previous
		// strings.Index(line, match) call while removing its O(lineLength)-per-match
		// rescan — the source of the O(n^2) blowup on a long, match-dense single line.
		idxMatches := v.regex.FindAllStringIndex(line, -1)

		type matchSpan struct {
			text      string
			start, at int // start: text's first offset on the line (the old strings.Index); at: its own
		}
		var foundMatches []matchSpan
		var firstIndex map[string]int

		// standalone[txt] is true when at least ONE occurrence of txt on this line is
		// neither the fractional tail of a decimal number nor a URL path component (see
		// urlPath below).
		//
		// Decided per OCCURRENCE and then reduced per text, because matchSpan.start is the
		// FIRST occurrence's offset shared by every duplicate. Judging from that shared
		// offset would let a decimal fraction earlier on the line delete a real SSN later
		// on it: in "ratio 0.130075728 and SSN: 130075728" the first occurrence is the
		// fraction, so an offset-keyed guard would suppress both — a cleartext leak, and
		// the precise aliasing an earlier attempt at this fix was refuted for.
		//
		// A value is therefore only dropped when EVERY place it appears is a fraction
		// tail. One standalone occurrence keeps the finding, which is the safe polarity:
		// the cost of being wrong is a false positive, not a lost SSN.
		var standalone map[string]bool

		// urlPath[txt] is true when at least one occurrence of txt is a component of a web URL's
		// path, the tail of a profile slug such as ".../in/michael-o-291135150" (#804). Such an
		// occurrence is not standalone either, under the same per-occurrence rule, so one bare
		// occurrence elsewhere on the line still keeps the finding. Unlike a fraction tail, the drop
		// below yields to a label naming the identifier: see isPathComponent and
		// labelsTheIdentifier.
		var urlPath map[string]bool

		// notQuantity[txt] is true when at least one occurrence of txt on this line is NOT
		// followed by a byte unit (#939, isByteQuantityAt). Reduced per text for the reason
		// standalone is: the context window is the first occurrence's, so a value is held to
		// quantityCeiling only when every place it appears is a byte count.
		var notQuantity map[string]bool

		if len(idxMatches) > 0 {
			firstIndex = make(map[string]int)
			standalone = make(map[string]bool, len(idxMatches))
			notQuantity = make(map[string]bool, len(idxMatches))
			urls := newURLPathScanner(line) // nil unless the line holds "://"
			for _, loc := range idxMatches {
				txt := line[loc[0]:loc[1]]
				if _, seen := firstIndex[txt]; !seen {
					firstIndex[txt] = loc[0]
				}
				if !isByteQuantityAt(line, loc[1]) {
					notQuantity[txt] = true
				}
				switch {
				case kwmatch.IsDecimalFractionTail(line, loc[0]),
					// A field of an ARN is not standalone either, same per-occurrence rule (#1093).
					kwmatch.InsideARNToken(line, loc[0], loc[1]):
				case urls != nil && urls.isPathComponent(loc[0], loc[1]):
					if urlPath == nil {
						urlPath = make(map[string]bool)
					}
					urlPath[txt] = true
				default:
					standalone[txt] = true
				}
				// The context window and the column header read the first occurrence, as they always
				// have; only the column reads this occurrence's own offset, since the line can hold
				// the same digits earlier inside a token the pattern does not match (#1206).
				foundMatches = append(foundMatches, matchSpan{text: txt, start: firstIndex[txt], at: loc[0]})
			}
		}

		// For preprocessed content, also look for SSN patterns in concatenated number sequences
		if len(foundMatches) == 0 && isConcatenatingExtractor {
			// This handles cases where text extraction concatenates SSNs with other data.
			// These synthesized candidates have no real offset on the line; mark with
			// start = -1 so the context window falls back to strings.Index (the prior
			// behavior for this branch).
			for _, m := range v.findSSNsInConcatenatedNumbers(line) {
				foundMatches = append(foundMatches, matchSpan{text: m, start: -1, at: -1})
			}
		}

		// Precompute the per-line-global analysis once; reused for every match below.
		var lc *lineContext
		if len(foundMatches) > 0 {
			lc = v.newLineContext(line)
			// Whether this line's values are labelled as passport numbers, on the line or by a
			// field label on the line above (#939, namesAPassport).
			lc.passportLabel = namesAPassport(line, lineNum, lines)
		}

		// Field offsets for THIS line, computed once and reused for every match on
		// it, so resolving a match to its column stays a binary search rather than a
		// per-match rescan — this validator has been audited for exactly that
		// O(matches x lineLength) shape. Nil when the document is not tabular, and
		// on the header row itself, where a cell is a label rather than a value.
		var lineBounds *tabular.LineBounds
		if len(foundMatches) > 0 && table.IsTable() && lineNum != table.HeaderLine() {
			lineBounds = table.Bounds(line)
		}

		for _, ms := range foundMatches {
			match := ms.text

			// Resolve THIS match's column header. Set per match because the column
			// changes along a row.
			//
			// ms.start is -1 for the synthesized concatenated-number candidates, which
			// have no real offset on the line; those stay headerless rather than being
			// attributed to whatever column offset 0 happens to be.
			if lc != nil {
				lc.columnHeader = ""
				if lineBounds != nil && ms.start >= 0 {
					lc.columnHeader = table.HeaderAt(lineBounds, ms.start)
				}
			}
			// Clean the SSN for validation
			cleanMatch := v.cleanSSN(match)

			// Decide which identifier this is, if either. An SSN is decided exactly as before.
			// A value isValidSSN rejects is an ITIN when the shared predicate accepts its
			// digits AND it is in a form an ITIN may be reported in: separated, or bare under
			// an ITIN label (see itinFormAdmits). isValidSSN still rejects every 9xx area, so
			// no value is both.
			itin := false
			if !v.isValidSSN(cleanMatch) {
				if !isITIN(cleanMatch) || !v.itinFormAdmits(match, lc) {
					continue
				}
				itin = true
			}

			// Drop a value that is only ever a decimal fraction or a URL path component on
			// this line.
			//
			// standalone is nil for the synthesized concatenated-number candidates, which
			// have no offsets; those are unaffected. A text absent from the map appeared
			// only as a fraction tail or inside a URL's path. The URL veto alone yields when
			// the line or the column header names the identifier, and the value is then
			// scored exactly as before. It always yields for an ITIN: the veto reads only the
			// bare nine-digit form, and a bare ITIN got past the gate above only because its
			// line or header names it.
			//
			// This runs after the validity decision rather than before it. Both are filters
			// with no side effect, so the order changes nothing for an SSN.
			if standalone != nil && ms.start >= 0 && !standalone[match] {
				if !urlPath[match] || !(itin || v.labelsTheIdentifier(lc)) {
					continue
				}
			}

			// Calculate confidence
			confidence, checks := v.calculateConfidence(match, itin)

			// "This line looks like encoded data" DEMOTES; it no longer deletes.
			//
			// It used to `continue`, and because both of isEncodedData's tests are
			// LINE-GLOBAL and count things anywhere on the line, that made the veto
			// reachable by anything appended near a real SSN. Two measured examples on
			// the version before this change, each a valid SSN behind an explicit
			// label:
			//
			//	"Employee SSN: 130-07-5728 1 2 ... 12"   -> HIGH 100
			//	"Employee SSN: 130-07-5728 1 2 ... 13"   -> NO FINDINGS   (>15 groups)
			//	"Employee SSN: 130-07-5728"              -> HIGH 100
			//	"130-07-5728 1 2 3 4"                    -> NO FINDINGS   (>85% numeric)
			//
			// One extra number is the entire difference. A finding that is never
			// reported is never handed to the redactor, so the value stayed in
			// cleartext in the "redacted" output — the most serious failure this tool
			// has, and it needed no attacker: a log line, a CSV row of counters, or an
			// ID printed beside a few figures all reach it.
			//
			// Demoting keeps the value reported, visible and redacted while still
			// expressing low confidence, which is what the heuristic was for. This is
			// the same veto-to-demote rule the repository has already applied to
			// adjacency vetoes and reserved example values: a line-global,
			// author-controlled signal must never be able to erase a value that has
			// already passed structural validation.
			//
			// The floor matters as much as the penalty. A structurally strong value —
			// the canonical hyphenated form with a valid area number — keeps enough
			// confidence to stay in MEDIUM and therefore stays visible under the
			// default confidence filter, because no amount of surrounding text should
			// be able to hide a value that looks exactly like an SSN.
			if lc.isEncoded {
				confidence -= encodedDataPenalty
				if v.isStrongHyphenated(match, itin) && confidence < encodedDataStrongFloor {
					confidence = encodedDataStrongFloor
				}
				checks["encoded_data_line"] = true
			}

			// For preprocessed content, create a simpler context info
			contextInfo := detector.ContextInfo{
				FullLine: line,
			}

			// Extract some context around the match in the line. Prefer the known
			// offset from FindAllStringIndex; fall back to strings.Index only for the
			// synthesized docx-concatenation candidates (start == -1).
			matchIndex := ms.start
			if matchIndex < 0 {
				matchIndex = strings.Index(line, match)
			}
			if matchIndex >= 0 {
				start := matchIndex - 50
				if start < 0 {
					start = 0
				}
				end := matchIndex + len(match) + 50
				if end > len(line) {
					end = len(line)
				}

				contextInfo.BeforeText = line[start:matchIndex]
				contextInfo.AfterText = line[matchIndex+len(match) : end]
			}

			// Analyze context and adjust confidence
			contextImpact := v.analyzeContextWithLine(match, contextInfo, lc, itin)
			confidence += contextImpact

			// Store keywords found in context. An ITIN also reads its own labels, so
			// "ITIN: 912-70-3456" is a labelled value rather than an unlabelled one.
			contextInfo.PositiveKeywords = v.findKeywordsCached(lc, v.positiveKeywords)
			if itin {
				contextInfo.PositiveKeywords = append(contextInfo.PositiveKeywords,
					v.findKeywordsCached(lc, itinKeywords)...)
			}
			contextInfo.NegativeKeywords = v.findKeywordsCached(lc, v.negativeKeywords)
			contextInfo.ConfidenceImpact = contextImpact

			// Check if this is tabular data first - this is more reliable than keyword detection
			isTabular := lc.isTabular

			// capByHeader records that this match's own column header contradicted it,
			// so the ceiling can be published in Metadata below and survive the
			// document-level adjustment applied after this validator returns.
			capByHeader := false

			// Adjust confidence based on context, prioritizing tabular data detection
			if isTabular {
				// For tabular data, don't cap confidence regardless of keywords
				// Only apply mild penalty for negative keywords
				if len(contextInfo.NegativeKeywords) > 0 {
					confidence -= 10 // Very mild penalty for negative context in tabular data
				}
				// Don't cap confidence for tabular data - let the base confidence stand

				// A COLUMN HEADER naming the column as something other than an
				// identifier is a stronger signal than an incidental word elsewhere on
				// the row, so it gets a ceiling rather than only the -10 above.
				//
				// This is an ACCURACY judgement, not a safety one: a value under
				// "tracking_number" genuinely is weaker evidence for "this is an SSN"
				// than the same value under "ssn". The inline path already scores it that
				// way — "tracking_number 130-07-5728" is 55 — so a value should not be
				// judged differently according to whether its label sits beside it or
				// above it. That inconsistency was the entire defect.
				//
				// The -10 alone is not enough. It is deliberately gentle ("don't cap
				// confidence for tabular data"), which is right for a word that merely
				// shares a row; measured, it leaves a contradicted column at 92, still
				// HIGH and still blocking a pre-commit hook.
				//
				// headerSupports is checked too, so a header carrying BOTH signals is
				// never demoted: a column that says "ssn" must win over a coincidental
				// negative token.
				// Two arms, and headerSupports gates both: a header that names an SSN wins
				// outright. The first arm is the negative vocabulary; the second is the
				// header's SHAPE, which is what catches an identifier column nobody added
				// to that list — parcel_id, meter_number, record_id (#389).
				capByHeader = lc.columnHeader != "" && !v.headerSupports(lc.columnHeader) &&
					(v.headerContradicts(lc.columnHeader) ||
						v.headerNamesAnotherIdentifier(lc.columnHeader))
				if capByHeader && confidence > contradictingHeaderCap {
					confidence = contradictingHeaderCap
				}
			} else if len(contextInfo.PositiveKeywords) == 0 {
				// For non-tabular data without positive keywords, be more restrictive.
				if len(contextInfo.NegativeKeywords) > 0 {
					confidence -= 25 // Stronger penalty for negative context in non-tabular data
				} else {
					// The strongly-formatted hyphenated XXX-XX-XXXX form (which has
					// already passed all structural checks) is high-quality evidence
					// on its own, so allow it to reach the 60 MEDIUM threshold even
					// without a keyword (L45). The riskier separator-less / spaced
					// forms keep the stricter LOW cap of 50.
					capValue := 50.0
					if v.isStrongHyphenated(match, itin) {
						capValue = 60.0
					}
					if confidence > capValue {
						confidence = capValue
					}
				}
			}

			// Drop known denylisted test SSNs (123-45-6789, 123-45-4321, all-same
			// digits, etc.). These are not real PII, yet a nearby positive keyword
			// like "ssn"/"employee" could previously push them to HIGH (100) — a
			// maximum-confidence false positive on a value the validator itself
			// flags as test data. The decision is made here, after context
			// analysis, so it is not defeated by keyword boosts. This is the
			// false-positive-minimizing behavior and matches the validator's own
			// denylist intent.
			if v.isTestSSN(v.cleanSSN(match)) {
				continue
			}

			// A bare nine-digit run followed by a byte unit is a quantity, and a value labelled
			// as a passport number with no SSN label on its line is the passport's (#939). Both
			// are applied last so neither a keyword nor the tabular boost lifts them back. See
			// other_meaning.go for why the first publishes its ceiling whenever it applies and
			// the second only when it lowered the value.
			byteQuantity := notQuantity != nil && ms.start >= 0 && !notQuantity[match] &&
				isBareNineDigits(match)
			if byteQuantity && confidence > otherMeaningCeiling {
				confidence = otherMeaningCeiling
			}
			cappedByPassportLabel := lc.passportLabel && len(contextInfo.PositiveKeywords) == 0 &&
				confidence > otherMeaningCeiling
			if cappedByPassportLabel {
				confidence = otherMeaningCeiling
			}

			// Ensure confidence stays within bounds
			if confidence > 100 {
				confidence = 100
			} else if confidence < 0 {
				confidence = 0
			}

			// Skip matches with 0% confidence - they are false positives
			if confidence <= 0 {
				continue
			}

			m := detector.AtLineOffset(detector.Match{
				Text:       match,
				LineNumber: lineNum + 1, // 1-based line numbering
				Type:       "SSN",
				Confidence: confidence,
				Filename:   originalPath,
				Validator:  "ssn",
				Context:    contextInfo,
				Metadata: buildSSNMetadata(checks, contextImpact, originalPath,
					capByHeader || byteQuantity || cappedByPassportLabel),
			}, ms.at)
			if itin {
				// Its own type, from this validator, as CREDIT_CARD reports VISA. A 9xx value
				// was never reported before #884, so no existing finding changes type.
				m.Type = "ITIN"
			}
			matches = append(matches, m)
		}
	}

	return matches, nil
}

// AnalyzeContext analyzes the context around a match and returns a confidence
// adjustment. It is retained for external callers and computes a fresh per-line
// context on each call; ValidateContent uses analyzeContextWithLine to share that
// work across all matches on a line.
func (v *Validator) AnalyzeContext(match string, context detector.ContextInfo) float64 {
	return v.analyzeContextWithLine(match, context, v.newLineContext(context.FullLine), false)
}

// junctionWindowLen bounds how far a multi-word keyword can reach across the
// synthetic " " joins that AnalyzeContext inserts between BeforeText/FullLine and
// FullLine/AfterText. The longest keyword/test pattern is "social security
// number" (22 bytes); 64 is a comfortable upper bound so junction scanning stays
// O(1) per match instead of O(lineLength).
const junctionWindowLen = 64

// keywordInFullContext reports whether keyword appears in the lowercased
// concatenation BeforeText + " " + FullLine + " " + AfterText, exactly matching
// the original AnalyzeContext behavior — but without rescanning the whole line per
// match. Because BeforeText and AfterText are substrings of FullLine, a keyword is
// present in the full context iff it is present on the line (precomputed in lc) OR
// it straddles one of the two synthetic spaces. Only those bounded junction
// regions need scanning here.
func (v *Validator) keywordInFullContext(keyword, before, after string, lc *lineContext) bool {
	if lc.keywordOnLine[keyword] {
		return true
	}
	// The header cell naming this match's column is context for the value even
	// though it sits on a different line. Scoped to THIS column's header, never
	// the whole header row, so a "zip_code" column cannot suppress the
	// "employee_ssn" column beside it.
	if lc.columnHeader != "" && containsKeyword(lc.columnHeader, keyword) {
		return true
	}
	// A SINGLE-WORD keyword absent from the line cannot appear in
	// before+" "+line+" "+after either: before/after are substrings of the
	// line, and a token with no internal space can only span the synthetic
	// " " joins if it itself contains a space. So single-word keywords are
	// fully decided by keywordOnLine — skip the two junction scans entirely.
	// This is the dominant per-match cost on a dense single long line
	// (O(matches × keywords) junction scans); restricting it to the few
	// multi-word keywords keeps behavior byte-identical while removing the
	// bulk of the work. (Whitespace check is cheap and allocation-free.)
	if !strings.Contains(keyword, " ") {
		return false
	}
	// Scan the tiny regions around each synthetic space join. before/after are
	// already substrings of the line, so any match not already covered above must
	// span "before + ' ' + line" or "line + ' ' + after".
	tail := func(s string) string {
		if len(s) > junctionWindowLen {
			return s[len(s)-junctionWindowLen:]
		}
		return s
	}
	head := func(s string) string {
		if len(s) > junctionWindowLen {
			return s[:junctionWindowLen]
		}
		return s
	}
	// junction 1: end-of-before + " " + start-of-line
	j1 := tail(before) + " " + head(lc.lower)
	if containsKeyword(j1, keyword) {
		return true
	}
	// junction 2: end-of-line + " " + start-of-after
	j2 := tail(lc.lower) + " " + head(after)
	return containsKeyword(j2, keyword)
}

// analyzeContextWithLine is the per-match context analysis that reuses the shared
// per-line context lc, eliminating the per-match whole-line rescans that caused the
// O(n^2) blowup. Its result is identical to the original AnalyzeContext.
//
// itin is set for an ITIN candidate, which also reads itinKeywords at the weight a
// positive keyword has. An SSN candidate never reads them, so its score is unchanged.
func (v *Validator) analyzeContextWithLine(match string, context detector.ContextInfo, lc *lineContext, itin bool) float64 {
	before := strings.ToLower(context.BeforeText)
	after := strings.ToLower(context.AfterText)

	var confidenceImpact float64 = 0

	// Enhanced domain-specific analysis (domain keywords are checked against the
	// full context; reuse the cached line/junction logic).
	confidenceImpact += v.validateSSNByDomainCached(before, after, lc)

	// Check for positive keywords (increase confidence)
	confidenceImpact += v.positiveKeywordImpact(v.positiveKeywords, before, after, lc)
	if itin {
		confidenceImpact += v.positiveKeywordImpact(itinKeywords, before, after, lc)
	}

	// Check for negative keywords (decrease confidence)
	for _, keyword := range v.negativeKeywords {
		if v.keywordInFullContext(keyword, before, after, lc) {
			// Give more weight to keywords that are closer to the match
			if lc.keywordOnLine[keyword] {
				confidenceImpact -= 15 // -15% for negative keywords in the same line
			} else {
				confidenceImpact -= 8 // -8% for negative keywords in surrounding context
			}
		}
	}

	// Enhanced tabular data detection (line-global; precomputed once per line)
	if lc.isEnhancedTab {
		confidenceImpact += 25 // Higher boost for enhanced tabular detection
	} else if lc.isTabular {
		confidenceImpact += 15 // Standard boost for basic tabular detection
	}

	// Check for global test patterns
	if v.isEnhancedTestPatternCached(match, before, after, lc) {
		confidenceImpact -= 40 // Strong penalty for test patterns
	}

	// Cap the impact to reasonable bounds
	if confidenceImpact > 50 {
		confidenceImpact = 50 // Maximum +50% boost
	} else if confidenceImpact < -50 {
		confidenceImpact = -50 // Maximum -50% reduction
	}

	return confidenceImpact
}

// positiveKeywordImpact sums the boost the given positive keywords give a match: +25 for one on the
// match's own line, +10 for one only in the surrounding context.
func (v *Validator) positiveKeywordImpact(keywords []string, before, after string, lc *lineContext) float64 {
	impact := 0.0
	for _, keyword := range keywords {
		if v.keywordInFullContext(keyword, before, after, lc) {
			// Give more weight to keywords that are closer to the match
			if lc.keywordOnLine[keyword] {
				impact += 25 // +25% for keywords in the same line
			} else {
				impact += 10 // +10% for keywords in surrounding context
			}
		}
	}
	return impact
}

// validateSSNByDomainCached mirrors validateSSNByDomain but evaluates each domain
// keyword against the full context via the cached per-line context instead of
// rescanning the whole line for every match. Result is identical.
func (v *Validator) validateSSNByDomainCached(before, after string, lc *lineContext) float64 {
	boost := 0.0

	for _, keyword := range v.hrKeywords {
		if v.keywordInFullContext(keyword, before, after, lc) {
			boost += 20
			break
		}
	}

	for _, keyword := range v.taxKeywords {
		if v.keywordInFullContext(keyword, before, after, lc) {
			boost += 25
			break
		}
	}

	for _, keyword := range v.healthcareKeywords {
		if v.keywordInFullContext(keyword, before, after, lc) {
			boost += 18
			break
		}
	}

	return boost
}

// isEnhancedTabularData provides enhanced detection of tabular data structures
func (v *Validator) isEnhancedTabularData(line, value string) bool {
	// Count structured elements in the line
	structuredCount := 0

	// Email patterns
	structuredCount += len(reEmail.FindAllString(line, -1))

	// Phone patterns
	structuredCount += len(rePhoneEnhanced.FindAllString(line, -1))

	// SSN patterns
	ssnSpans := reSSNEnhanced.FindAllStringIndex(line, -1)
	structuredCount += len(ssnSpans)

	// Date patterns — excluding matches INSIDE an SSN span: the tail of every
	// XXX-XX-XXXX parses as \d{1,2}-\d{2}-\d{4}, so a line with one SSN would
	// otherwise self-count as SSN+date. Combined with a single Title Case
	// name ("Judge Hollis", "Nordvik Tooling") that reached the 3-element
	// bar and awarded the +25 tabular boost to ordinary PROSE — the same
	// self-counting bug fixed in isTabularData (#155), in its enhanced
	// sibling. Two-pointer walk: both index slices are sorted.
	si := 0
	for _, d := range reDate.FindAllStringIndex(line, -1) {
		for si < len(ssnSpans) && ssnSpans[si][1] < d[1] {
			si++
		}
		if si < len(ssnSpans) && d[0] >= ssnSpans[si][0] && d[1] <= ssnSpans[si][1] {
			continue
		}
		structuredCount++
	}

	// Name patterns (Title Case words)
	structuredCount += len(reNameEnhanced.FindAllString(line, -1))

	// If we have 3+ structured elements, it's likely tabular
	if structuredCount >= 3 {
		return true
	}

	// Check for common delimiters
	tabCount := strings.Count(line, "\t")
	commaCount := strings.Count(line, ",")
	pipeCount := strings.Count(line, "|")

	if tabCount >= 2 || commaCount >= 3 || pipeCount >= 2 {
		return true
	}

	// Check for multiple consecutive spaces (fixed-width tables)
	if len(reMultiSpace3.FindAllString(line, -1)) >= 2 {
		return true
	}

	return false
}

// isEnhancedTestPatternCached mirrors isEnhancedTestPattern but uses the cached
// per-line context for the whole-word context check, avoiding a per-match
// whole-line rescan. The value-based checks remain O(len(value)) per match.
// Result is identical to isEnhancedTestPattern.
func (v *Validator) isEnhancedTestPatternCached(value, before, after string, lc *lineContext) bool {
	lowerValue := strings.ToLower(value)

	for _, pattern := range v.globalTestPatterns {
		// Value match: an actual test value embedded in the candidate.
		if strings.Contains(lowerValue, pattern) {
			return true
		}
		// Context match: require the pattern to appear as a whole word in the
		// full context (line + bounded before/after windows).
		if v.keywordInFullContext(pattern, before, after, lc) {
			return true
		}
	}

	// Check for obvious test sequences
	cleanValue := v.cleanSSN(value)
	return v.isObviousTestSequence(cleanValue)
}

// isObviousTestSequence checks for obvious test number sequences
func (v *Validator) isObviousTestSequence(value string) bool {
	if len(value) != 9 {
		return false
	}

	// Check for repeating digits (e.g., 111111111)
	for i := 0; i < len(value)-3; i++ {
		if value[i] == value[i+1] && value[i] == value[i+2] && value[i] == value[i+3] {
			return true
		}
	}

	// Check for ascending/descending sequences
	if len(value) >= 6 {
		ascending := true
		descending := true

		for i := 0; i < len(value)-1; i++ {
			curr := int(value[i] - '0')
			next := int(value[i+1] - '0')

			if next != (curr+1)%10 {
				ascending = false
			}
			if next != (curr+9)%10 {
				descending = false
			}
		}

		if ascending || descending {
			return true
		}
	}

	return false
}

// findKeywordsCached mirrors findKeywords (whole-line, whole-word keyword
// presence) but reads the precomputed per-line cache instead of rescanning the
// line for each keyword on every match. Result is identical.
func (v *Validator) findKeywordsCached(lc *lineContext, keywords []string) []string {
	var found []string
	for _, keyword := range keywords {
		if lc.keywordOnLine[keyword] {
			found = append(found, keyword)
			continue
		}
		// See lineContext.columnHeader: a CSV header row is on a different line
		// than the value it labels, so per-line scanning alone never sees it.
		if lc.columnHeader != "" && containsKeyword(lc.columnHeader, keyword) {
			found = append(found, keyword)
		}
	}
	return found
}

// CalculateConfidence calculates the confidence score for a potential SSN
func (v *Validator) CalculateConfidence(match string) (float64, map[string]bool) {
	return v.calculateConfidence(match, false)
}

// calculateConfidence is CalculateConfidence for either identifier this validator reports.
//
// itin scores an ITIN on the SSN's own curve with one difference: its 9xx area is the area an ITIN is
// issued from, so it takes the +15 a valid SSN area takes rather than the -15 an invalid one costs.
// Every other term is the SSN's, including the penalties for sequential, repeating and common
// patterns, so an ITIN and an SSN of the same shape and context score the same.
func (v *Validator) calculateConfidence(match string, itin bool) (float64, map[string]bool) {
	checks := map[string]bool{
		"format":             true,
		"digits":             true,
		"valid_area":         false,
		"not_test_number":    true,
		"not_sequential":     true,
		"not_repeating":      true,
		"not_common_pattern": true,
	}

	cleanMatch := v.cleanSSN(match)
	confidence := 70.0 // Start with higher base confidence for properly formatted SSNs

	// Check format (already validated in isValidSSN)
	if len(cleanMatch) != 9 {
		confidence -= 20
		checks["format"] = false
	}

	// Check if all digits
	if !reAllDigits.MatchString(cleanMatch) {
		confidence -= 20
		checks["digits"] = false
		return confidence, checks
	}

	// Check area number (first 3 digits). For an ITIN the caller has already confirmed it
	// with isITIN, which reads the area and the group together.
	if len(cleanMatch) >= 3 {
		area := cleanMatch[0:3]
		if itin || v.isValidAreaNumber(area) {
			checks["valid_area"] = true
			confidence += 15 // Increased boost for valid area numbers
		} else {
			confidence -= 15
		}
	}

	// Boost confidence for properly formatted SSNs (XXX-XX-XXXX pattern)
	hasSeparator := strings.ContainsAny(match, "- ")
	if strings.Contains(match, "-") && len(strings.Split(match, "-")) == 3 {
		parts := strings.Split(match, "-")
		if len(parts[0]) == 3 && len(parts[1]) == 2 && len(parts[2]) == 4 {
			confidence += 10 // Boost for proper formatting
		}
	}

	// Penalize the separator-less 9-digit form. Any standalone 9-digit token
	// (order/serial/ZIP9/product IDs) matches \d{9}, so on its own it is much
	// weaker evidence of an SSN than the dashed/spaced forms. It still surfaces
	// (lower base + context can lift it), but a bare 9-digit number no longer
	// reaches HIGH without corroboration. The dashed form is unaffected.
	if !hasSeparator {
		confidence -= 15
	}

	// Check for test numbers. ValidateContent drops known test SSNs outright
	// (after context analysis); here we record the failed check and apply the
	// historical penalty so CalculateConfidence remains meaningful for callers
	// that score a value directly.
	if v.isTestSSN(cleanMatch) {
		confidence -= 25
		checks["not_test_number"] = false
	}

	// Check for sequential numbers
	if v.isSequential(cleanMatch) {
		confidence -= 15
		checks["not_sequential"] = false
	}

	// Check for repeating patterns
	if v.hasRepeatingPatterns(cleanMatch) {
		confidence -= 15
		checks["not_repeating"] = false
	}

	// Check for common invalid patterns
	if v.matchesCommonPattern(cleanMatch) {
		confidence -= 20
		checks["not_common_pattern"] = false
	}

	if confidence < 0 {
		confidence = 0
	}
	return confidence, checks
}

// Helper methods
func (v *Validator) cleanSSN(ssn string) string {
	return strings.ReplaceAll(strings.ReplaceAll(ssn, "-", ""), " ", "")
}

// isStrongHyphenatedSSN reports whether match is the canonical hyphenated
// XXX-XX-XXXX form with a valid area number — the highest-quality SSN shape.
// Such a value is strong enough evidence to reach MEDIUM without a nearby
// keyword (L45), unlike the riskier bare/space-separated forms.
func (v *Validator) isStrongHyphenatedSSN(match string) bool {
	parts := strings.Split(match, "-")
	if len(parts) != 3 || len(parts[0]) != 3 || len(parts[1]) != 2 || len(parts[2]) != 4 {
		return false
	}
	return v.isValidAreaNumber(parts[0])
}

// isStrongHyphenated is isStrongHyphenatedSSN for either identifier. A hyphenated ITIN is the same
// strong shape as a hyphenated SSN: its 9xx area fails isValidAreaNumber only because that rule is
// the SSN's, and isITIN has already accepted the area and the group. The spaced and bare forms keep
// the stricter cap, as they do for an SSN.
func (v *Validator) isStrongHyphenated(match string, itin bool) bool {
	if !itin {
		return v.isStrongHyphenatedSSN(match)
	}
	return isSeparatedITINForm(match) && match[3] == '-'
}

func (v *Validator) isValidSSN(ssn string) bool {
	if len(ssn) != 9 {
		return false
	}

	// Check for all zeros
	if ssn == "000000000" {
		return false
	}

	// Check area number (first 3 digits)
	area := ssn[0:3]
	if area == "000" || area == "666" {
		return false
	}

	// Check for 900-999 area numbers (invalid)
	if areaNum, err := strconv.Atoi(area); err == nil {
		if areaNum >= 900 {
			return false
		}
	}

	// Check group number (middle 2 digits)
	group := ssn[3:5]
	if group == "00" {
		return false
	}

	// Check serial number (last 4 digits)
	serial := ssn[5:9]
	return serial != "0000"
}

func (v *Validator) isValidAreaNumber(area string) bool {
	areaNum, err := strconv.Atoi(area)
	if err != nil {
		return false
	}

	// Valid area numbers are 001-665, 667-899
	return (areaNum >= 1 && areaNum <= 665) || (areaNum >= 667 && areaNum <= 899)
}

func (v *Validator) isTestSSN(ssn string) bool {
	testSSNs := map[string]bool{
		// 078-05-1120 was printed on the specimen card in Woolworth wallets from
		// 1938; around 40,000 people went on to file it as their own and the SSA
		// voided it. It identifies nobody and is still the most widely copied
		// example SSN, so it belongs with the entries below — but note the
		// difference in kind: the rest of this map is shape-based (repdigits,
		// sequences), while this is an individually enumerated fact.
		//
		// Two neighbours deliberately left out:
		//   - 987-65-4320..4329, which the SSA reserves for advertising, need no
		//     entry here. As an SSN, area 987 is outside the valid 001-665/667-899
		//     range, so isValidSSN rejects them. As an ITIN their group, 65, is
		//     an ITIN group, so isITIN drops the block explicitly rather than
		//     relying on a rule about something else (#884); with that drop
		//     removed, "SSN: 987-65-4325" reports ITIN 100. "987654321" below is
		//     in that block and is left alone rather than quietly removed.
		//   - 219-09-9999, also described as voided, is this suite's canonical
		//     REAL-SSN fixture, and validator_test.go asserts isTestSSN returns
		//     false for it. Suppressing it is a separate call with a much larger
		//     fixture migration behind it, so it is tracked in #364 rather than
		//     bundled in here.
		"078051120": true,

		"123456789": true,
		"111111111": true,
		"222222222": true,
		"333333333": true,
		"444444444": true,
		"555555555": true,
		"777777777": true,
		"888888888": true,
		"999999999": true,
		"987654321": true,
		"123454321": true,
	}
	return testSSNs[ssn]
}

func (v *Validator) isSequential(ssn string) bool {
	// Check for ascending sequence
	ascending := true
	for i := 0; i < len(ssn)-1; i++ {
		curr := int(ssn[i] - '0')
		next := int(ssn[i+1] - '0')
		if next != (curr+1)%10 {
			ascending = false
			break
		}
	}

	// Check for descending sequence
	descending := true
	for i := 0; i < len(ssn)-1; i++ {
		curr := int(ssn[i] - '0')
		next := int(ssn[i+1] - '0')
		if next != (curr+9)%10 {
			descending = false
			break
		}
	}

	return ascending || descending
}

func (v *Validator) hasRepeatingPatterns(ssn string) bool {
	// Check for 3+ consecutive identical digits
	for i := 0; i < len(ssn)-2; i++ {
		if ssn[i] == ssn[i+1] && ssn[i] == ssn[i+2] {
			return true
		}
	}

	// Check for repeating blocks
	if len(ssn) == 9 {
		// Check for XXX-XX-XXXX where all parts are the same
		area := ssn[0:3]
		group := ssn[3:5]
		serial := ssn[5:9]

		if area == group+group[0:1] || area == serial[0:3] {
			return true
		}
	}

	return false
}

func (v *Validator) matchesCommonPattern(ssn string) bool {
	// Check for patterns like 123-45-6789
	if ssn == "123456789" {
		return true
	}

	// Check for all same digits
	firstDigit := ssn[0]
	allSame := true
	for i := 1; i < len(ssn); i++ {
		if ssn[i] != firstDigit {
			allSame = false
			break
		}
	}

	return allSame
}

// isEncodedData checks if the match appears to be part of encoded data or numeric sequences
func (v *Validator) isEncodedData(line, match string) bool {
	// First check if this looks like tabular data - if so, don't reject it
	if v.isTabularData(line, match) {
		return false
	}

	// Count total numbers in the line
	numbers := reNumber.FindAllString(line, -1)

	// For non-tabular data, if line has many numbers (>15), it's likely encoded data
	if len(numbers) > 15 {
		// But check if the numbers are structured (like SSNs, credit cards, phone numbers)
		structuredNumbers := 0

		// Count SSN patterns
		structuredNumbers += len(reSSNStrict.FindAllString(line, -1))

		// Count credit card patterns
		structuredNumbers += len(reCreditCard.FindAllString(line, -1))

		// Count phone patterns
		structuredNumbers += len(rePhoneStrict.FindAllString(line, -1))

		// If we have structured numbers, it's likely legitimate data
		if structuredNumbers >= 2 {
			return false
		}

		return true
	}

	// Check if the line contains mostly numbers and spaces (but not tabs - tabs suggest tabular data)
	numericChars := 0
	spaceChars := 0
	tabChars := 0
	totalChars := len(line)

	for _, char := range line {
		if char >= '0' && char <= '9' {
			numericChars++
		} else if char == ' ' {
			spaceChars++
		} else if char == '\t' {
			tabChars++
		}
	}

	// If line has tabs, it's likely tabular data, so don't reject
	if tabChars > 0 {
		return false
	}

	// If more than 85% of the line is numbers and spaces (and no tabs), it's likely encoded.
	if totalChars > 0 && float64(numericChars+spaceChars)/float64(totalChars) > 0.85 {
		// Guard against dropping a line that IS essentially a single SSN. A bare
		// SSN ("219099999" = 9/9 chars) or a space-separated one ("219 09 9999"
		// = 11/11) trivially exceeds 85% numeric, so the heuristic was silently
		// discarding two of the three SSN formats the validator advertises
		// whenever they appeared alone (CSV cell, log column, one value per line).
		// The 85% rule is meant to catch dense multi-number blobs; the caller has
		// already confirmed `match` is a valid SSN on this line, so a line with
		// only a few distinct number groups is that SSN, not encoded data. A
		// space-separated SSN tokenizes into 3 groups, so allow up to 3.
		if len(numbers) <= 3 {
			return false
		}
		return true
	}

	return false
}

// isTabularData checks if the SSN appears to be in a tabular format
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
	multiSpaceMatches := reMultiSpace2.FindAllString(line, -1)
	if len(multiSpaceMatches) >= 2 {
		return true
	}

	// Check for common tabular patterns (names followed by SSNs)
	if reNameSSN.MatchString(line) {
		return true
	}

	// Check for CSV-style patterns (comma-separated values with quotes)
	if reCSV.MatchString(line) {
		return true
	}

	// Check if line contains multiple structured data elements
	structuredElements := 0

	// Count SSN-like patterns
	ssnSpans := reSSNStrict.FindAllStringIndex(line, -1)
	structuredElements += len(ssnSpans)

	// Count credit card-like patterns
	structuredElements += len(reCreditCard.FindAllString(line, -1))

	// Count phone-like patterns
	structuredElements += len(rePhoneStrict.FindAllString(line, -1))

	// Count email-like patterns
	structuredElements += len(reEmail.FindAllString(line, -1))

	// Count date-like patterns (MM/DD/YYYY, YYYY-MM-DD, etc.) — but not date
	// matches that sit INSIDE an SSN span: the tail of every XXX-XX-XXXX SSN
	// itself parses as \d{1,2}-\d{2}-\d{4}, so without this exclusion a line
	// holding a single bare SSN self-counts as two "structured elements" and
	// EVERY SSN line gets the +15 tabular boost — which is what flattened all
	// context discrimination (real vs decoy context both re-clamped to 100).
	//
	// Both index slices are sorted by start offset (FindAllStringIndex returns
	// left-to-right, non-overlapping), so a two-pointer merge walk keeps this
	// O(dates + ssns). The first version nested the span test — O(dates×ssns),
	// which on a 1MB single line of ~87K SSNs (the DoS regression shape) is
	// ~7.6 billion comparisons and pushed the perf test from ~2s to ~180s.
	si := 0
	for _, d := range reDate.FindAllStringIndex(line, -1) {
		for si < len(ssnSpans) && ssnSpans[si][1] < d[1] {
			si++
		}
		if si < len(ssnSpans) && d[0] >= ssnSpans[si][0] && d[1] <= ssnSpans[si][1] {
			continue // date is the tail of an SSN token
		}
		structuredElements++
	}

	// If multiple structured elements, likely tabular data
	return structuredElements >= 2
}

// findSSNsInConcatenatedNumbers looks for SSN patterns in concatenated number sequences
// This is specifically for preprocessed content where text extraction may concatenate numbers
func (v *Validator) findSSNsInConcatenatedNumbers(line string) []string {
	var matches []string

	// Look for sequences of exactly 18 digits (two 9-digit numbers concatenated)
	// This is much more restrictive than looking for any 9+ digit sequence
	digitSequences := reDigitSequences.FindAllString(line, -1)
	if len(digitSequences) == 0 {
		return matches
	}

	// A glued half is bare digits, so it may be an ITIN only under an ITIN label, exactly as a
	// bare nine-digit candidate on the regex path. Read once per line, and only for a line that
	// holds an 18-digit run at all.
	itinLabelled := hasITINLabel(line)

	for _, seq := range digitSequences {
		// Split into two 9-digit candidates
		candidate1 := seq[0:9]
		candidate2 := seq[9:18]

		// Only accept if both halves could be valid SSNs
		if v.couldBeSSN(candidate1, itinLabelled) && v.couldBeSSN(candidate2, itinLabelled) {
			matches = append(matches, candidate1, candidate2)
		}
	}

	return matches
}

// couldBeSSN reports whether one half of a glued 18-digit run could be an identifier this validator
// reports: an SSN, or, when the line names one, an ITIN.
//
// It used to be a copy of isValidSSN's rules, area veto included, so the regex path and this one each
// enforced the 900-999 rejection on their own (#884). It now calls the same two predicates the regex
// path calls, so the two paths cannot disagree about a value again.
func (v *Validator) couldBeSSN(candidate string, itinLabelled bool) bool {
	return v.isValidSSN(candidate) || (itinLabelled && isITIN(candidate))
}

// wordRunExtensions are the file types whose text extraction concatenates adjacent runs with no
// separator, which is the shape findSSNsInConcatenatedNumbers exists to read.
//
// Word only, and measured rather than assumed -- see the comment at the call site. `.docm` is the
// macro-enabled form of the same format and the same extractor, so it belongs here for the same reason
// `.docx` does; it is admitted to the pipeline by #497.
//
// Deliberately NOT `.xlsx`/`.pptx`: their extractors insert a tab and a space respectively, so an
// 18-digit run cannot arise there from field adjacency, and admitting them would widen the rule's reach
// without giving it anything to find. Deliberately not the legacy `.doc` either: whether its OLE
// extraction glues has not been measured, and a gate is the wrong place to guess.
var wordRunExtensions = map[string]bool{
	".docx": true,
	".docm": true,
}

// gluesAdjacentFields reports whether a path's TYPE is one whose extraction can glue numeric fields.
//
// filepath.Ext rather than strings.Contains, which is the whole point: `sheet.docx.csv` is a CSV and
// must not take this path, and a directory named `docx-exports/` must not put every file under it on it.
func gluesAdjacentFields(originalPath string) bool {
	return wordRunExtensions[strings.ToLower(filepath.Ext(originalPath))]
}

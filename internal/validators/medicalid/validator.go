// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package medicalid

import (
	stdctx "context"
	"regexp"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/tabular"
	"github.com/awslabs/ferret-scan/v2/internal/validators/kwmatch"
)

// intrinsicValueFloor is the confidence a checksum-valid identifier keeps even
// when the line's keywords score it to zero. It applies to NPI and DEA only —
// the two subtypes here with a value-intrinsic check (CMS NPI-Luhn, DEA
// checksum). MRN and insurance member IDs have no such check, so context is the
// only evidence they have and suppressing them to nothing stays correct; that
// residual is documented in THREAT_MODEL.md §4.7.
const intrinsicValueFloor = 15.0

// deaRegistrantLetters is every first character a DEA registration number can carry: the DEA's
// registrant-type codes, A-M for practitioners, hospitals, teaching institutions, manufacturers,
// distributors, researchers, analytical labs, importers, exporters, reverse distributors and
// mid-level practitioners, P-U for narcotic treatment programs, and X for the buprenorphine
// prescribing program (the waiver ended in 2023; historical records still carry it). It is the one
// list reDEA, deaChecksumValid and the help text read, so they cannot disagree about a letter.
//
// Until #858 each of those hard-coded only the seven in deaUngatedRegistrantLetters, so 11 of the
// 18 letters (including X) never matched and a labelled, checksum-valid `XR1234563` went through
// --enable-redaction in cleartext at exit 0.
const deaRegistrantLetters = "ABCDEFGHJKLMPRSTUX"

// deaUngatedRegistrantLetters are the seven letters the validator has reported on the value alone
// since its first commit. A value starting with any other registrant letter, or carrying the
// business-address '9' as its second character, needs DEA context (classifyDEA). Measured on random
// decoys with no DEA context on the line, ungated, 79 of 800 patent numbers (EP/US/JP/KR + 7 digits)
// and 16 of 3,000 passport numbers (a letter + 8 digits) became DEA_NUMBER; with the gate, none do.
const deaUngatedRegistrantLetters = "ABCDFGM"

// mbiAlpha is the MBI letter set, A-Z without S, L, O, I, B and Z, in BOTH cases. CMS converts a
// lowercase MBI to uppercase rather than rejecting it, so a lowercase one is the same identifier
// (#858). The lowercase ranges are spelled out instead of using (?i): RE2 case folding maps 'k' to
// U+212A KELVIN SIGN, and an identifier class must not match a non-ASCII rune.
const mbiAlpha = `AC-HJ-KM-NP-RT-Yac-hj-km-np-rt-y`

// Pre-compiled regex patterns for medical identifier detection.
var (
	// NPI: exactly 10 digits starting with 1 or 2
	reNPI = regexp.MustCompile(`\b[12]\d{9}\b`)

	// DEA: a registrant letter, then a letter (the registrant's last-name initial) or '9' (a
	// registration at a business address), then 7 digits, in either case. Which of these forms
	// may be reported on the value alone is decided by classifyDEA, not here.
	reDEA = regexp.MustCompile(`\b[` + deaRegistrantLetters + strings.ToLower(deaRegistrantLetters) +
		`][A-Za-z9]\d{7}\b`)

	// Medicare Beneficiary Identifier (MBI): 11 chars, specific positional format
	// Pos1=C(1-9), Pos2=A, Pos3=AN, Pos4=N, Pos5=A, Pos6=AN, Pos7=N, Pos8=A, Pos9=A, Pos10=N, Pos11=N
	// C = digit 1-9; A = alpha excluding S,L,O,I,B,Z; N = digit 0-9; AN = A or N.
	// Either case matches; a candidate carrying a lowercase letter is gated in classifyMBI.
	reMBI = regexp.MustCompile(`\b[1-9][` + mbiAlpha + `][0-9` + mbiAlpha + `][0-9][` + mbiAlpha +
		`][0-9` + mbiAlpha + `][0-9][` + mbiAlpha + `][` + mbiAlpha + `][0-9][0-9]\b`)

	// Medicare cards print the MBI with dashes in a 4-3-4 grouping
	// (e.g. 1EG4-TE5-MK73). Same positional character rules as reMBI with
	// dashes at the card positions; the match is normalized (dashes stripped)
	// and re-validated against reMBI before being reported, and the reported
	// span is the original dashed text so redaction covers the whole token.
	reMBIDashed = regexp.MustCompile(`\b[1-9][` + mbiAlpha + `][0-9` + mbiAlpha + `][0-9][ -][` +
		mbiAlpha + `][0-9` + mbiAlpha + `][0-9][ -][` + mbiAlpha + `][` + mbiAlpha + `][0-9][0-9]\b`)

	// MRN: 6-10 digits (very generic, requires strong medical context)
	reMRN = regexp.MustCompile(`\b\d{6,10}\b`)

	// Insurance member ID: alphanumeric 8-20 chars (letters and digits mixed)
	reInsuranceID = regexp.MustCompile(`\b[A-Za-z0-9]{8,20}\b`)
)

// containsKeyword reports whether text contains keyword as a whole word/phrase,
// case-insensitively.
//
// ModeAlnum treats '_' as a word boundary, so a keyword is found inside a
// snake_case identifier ("customer_ssn", "TEST_VALUE") exactly as it is
// between spaces. Code and config — where those identifiers dominate — are
// primary scan targets for this tool.
func containsKeyword(text, keyword string) bool {
	return kwmatch.Contains(text, keyword)
}

// containsLabel is containsKeyword for a keyword that LABELS the value beside it, letting its
// spaces match zero separators so "member id" also finds "memberId" — the camelCase spelling
// JSON and ORM exports use (#372).
//
// ONLY positive gates use it (the insurance, medical, MRN, provider, DEA and Medicare lists), and
// that restriction is load-bearing. This package's suppressor "ip address" matched "ipAddress"
// when the widening was the default, and nonInsuranceKeywordPresent is an unconditional veto, so
// {"member_id": "W1234567801", "ipAddress": "10.11.12.13"} lost its finding and was written
// back with the member ID in cleartext. Suppressors, and the hasPhoneContext veto, keep
// containsKeyword.
func containsLabel(text, keyword string) bool {
	return kwmatch.ContainsLabel(text, keyword)
}

// Validator implements the detector.Validator interface for detecting
// medical identifiers (NPI, DEA, MRN, Insurance Member ID, Medicare MBI).
type Validator struct {
	positiveKeywords []string
	negativeKeywords []string
	observer         observability.Observer
}

// NewValidator creates and returns a new Validator instance.
func NewValidator() *Validator {
	return &Validator{
		positiveKeywords: []string{
			"medical record", "mrn", "patient id", "member id", "insurance",
			"npi", "provider", "medicare", "medicaid", "beneficiary",
			"subscriber", "policy number", "group number", "dea", "prescriber",
			"pharmacy", "hospital", "clinic", "health plan", "health insurance",
			"patient", "physician", "doctor", "medical", "healthcare",
			"health record", "enrollment", "covered", "copay", "deductible",
			"claims", "formulary", "prior authorization", "referral",
			// Legacy Medicare identifier + pharmacy-benefit card fields.
			"hicn", "rxbin", "rxpcn", "rxgrp",
		},
		negativeKeywords: []string{
			"phone", "ssn", "account", "order", "invoice", "tracking",
			"serial", "model", "version", "ip address", "zip",
			"test", "example", "sample", "placeholder", "fake", "mock", "demo",
			"lorem", "foo", "bar", "todo", "fixme",
		},
	}
}

// SetObserver sets the observability component.
func (v *Validator) SetObserver(observer observability.Observer) {
	v.observer = observer
}

// ValidateContent validates preprocessed content for medical identifiers.
func (v *Validator) ValidateContent(content string, originalPath string) ([]detector.Match, error) {
	return v.ValidateContentCtx(stdctx.Background(), content, originalPath)
}

// ValidateContentCtx is the context-aware form of ValidateContent.
func (v *Validator) ValidateContentCtx(ctx stdctx.Context, content string, originalPath string) ([]detector.Match, error) {
	var matches []detector.Match

	lines := strings.Split(content, "\n")

	// In a CSV export the LABEL is the header row, one or more lines above the
	// value, and the keyword search stops at the newline — so a member_id column
	// produced no finding at all while the identical value written inline as
	// "Member ID: W9998887776" is reported. An unreported value is never handed to
	// the redactor: measured on a 3-column export, the redacted copy still held
	// every member ID and driver's licence in cleartext.
	//
	// tabular.Analyze is conservative by construction (>=3 fields, a consistent
	// delimiter, a header row of words), so a non-table document produces a nil
	// table and behaviour is unchanged. Analyzed ONCE per document, not per line.
	table := tabular.Analyze(content)

	// Whether ANY column header on this table is medical is a property of the DOCUMENT, not
	// of a line, so it is computed once here rather than per row. Evaluating it per line
	// re-walks every header against ~20 keywords for every row; measured on a 40-column,
	// 16,000-row table, hoisting it is 3.10s -> 2.96s. Modest, but this validator has been
	// audited for exactly the per-line-times-per-keyword shape and should not reacquire it.
	//
	// The cost that is NOT overhead: the same file with its medical header removed runs in
	// 2.33s against the parent's 2.35s. So a document this arm does not apply to pays
	// nothing, and the remaining difference on the medical file is the work of finding and
	// emitting 16,000 findings the parent missed entirely.
	tableHasMedicalHeader := v.tableHasMedicalHeader(table)

	for lineNum, line := range lines {
		if execguard.LineLoopCancelled(ctx, lineNum) {
			return matches, ctx.Err()
		}

		prevLine := ""
		if lineNum > 0 {
			prevLine = lines[lineNum-1]
		}
		lineMatches := v.scanLine(ctx, line, lineNum, originalPath, table, prevLine, tableHasMedicalHeader)
		matches = append(matches, lineMatches...)
	}

	return matches, nil
}

// medicalLineContext holds the per-line-invariant context predicates and
// keyword sets, computed once per line in scanLine and passed to every
// evaluator. Every field is a pure function of the line, so computing them
// per match (as the evaluators used to) was the source of the O(n^2) blowup
// on a dense line.
type medicalLineContext struct {
	// table and bounds resolve the header cell naming a match's own column. Held
	// rather than pre-flattened because the header varies ALONG the row: folding
	// every column's header into one per-line string would let a member_id column
	// lend insurance context to a notes column, which is a false positive the
	// per-match lookup avoids. HeaderAt is a binary search over the row's field
	// bounds, so the per-match cost is logarithmic rather than a rescan.
	table  *tabular.Table
	bounds *tabular.LineBounds

	lineImpact float64
	posKW      []string
	negKW      []string
	phone      bool // hasPhoneContext
	provider   bool // hasProviderContext
	dea        bool // hasDEAContext
	medicare   bool // hasMedicareContext
	mbiLabel   bool // hasMBILabel: the narrow list, the only context that admits a lowercase MBI
	medical    bool // hasMedicalContext
	mrnKeyword bool // hasMRNKeyword
	insKeyword bool // hasInsuranceKeyword
	// MRN suppressor keywords, split into two tiers (see the eval in
	// evaluateMRN). nonMedHardKW marks a different NUMBER TYPE (phone/ssn/zip/
	// postal/fax/extension) that a bare 6-10 digit run is far likelier to be
	// than an MRN — always suppresses. nonMedSoftKW marks identifier LABELS
	// (account/order/invoice/tracking/serial) that legitimately sit beside a
	// real MRN in hospital records ("Patient account number: 1234567"); it
	// suppresses only when NO strong MRN keyword is present, so a labelled MRN
	// is not hard-dropped.
	// testData marks a line carrying a test/placeholder indicator. It is the SAME
	// strongNegativeKeywords list analyzeContext already scores on (-25 each, with a
	// guarantee the net impact stays negative), surfaced as a boolean so it can be recorded
	// in validation_checks. Not a new judgement: the validator already made it, it was
	// simply folded into a number and unavailable to --explain.
	//
	// Kept on the line context rather than recomputed per match because that is where every
	// other line-level predicate lives, and because the keyword scan is per line.
	testData bool

	nonMedHardKW bool
	nonMedSoftKW bool
	nonInsKW     bool // nonInsuranceKeywordPresent (different NUMBER TYPE; always suppresses)
	nonInsSoftKW bool // nonInsuranceSoftKeywordPresent (identifier LABELS; suppress only without an insurance keyword)
}

// scanLine scans a single line for all medical ID types.
func (v *Validator) scanLine(ctx stdctx.Context, line string, lineNum int, originalPath string, table *tabular.Table, prevLine string, tableHasMedicalHeader bool) []detector.Match {
	var matches []detector.Match

	lowerLine := strings.ToLower(line)

	// ctxLine is lowerLine plus a bare field LABEL from the line above, used ONLY for
	// the keyword predicates below. lowerLine itself is left alone because match offsets
	// are computed against it.
	//
	// Same defect as the column header in a different layout: MEDICAL_ID is label-gated
	// and the keyword search stops at the newline, so
	//
	//	Member ID
	//	W9998887776
	//
	// reported nothing and the value was left in cleartext. Gated on
	// kwmatch.LooksLikeFieldLabel rather than on a keyword being present, because a
	// keyword alone admits prose — "Send the member the insurance packet today" carries
	// two keywords and vouches for nothing. Bounded to exactly one line back, mirroring
	// the +/-1 window the secrets validator already uses for AWS keys.
	ctxLine := lowerLine
	if kwmatch.LooksLikeFieldLabel(prevLine, v.positiveKeywords) {
		ctxLine = lowerLine + " " + strings.ToLower(strings.TrimSpace(prevLine))
	}

	// Column bounds for this row, resolved once. Only for a DATA row: the header
	// row itself is not a value-bearing line.
	var lineBounds *tabular.LineBounds
	if table.IsTable() && lineNum != table.HeaderLine() {
		lineBounds = table.Bounds(line)
	}

	// Per-line invariants, hoisted out of the per-match loop. analyzeContext and
	// the keyword-collection in buildContext scan only lowerLine (they ignore the
	// match string), so their results are identical for every match on this line.
	// Computing them ONCE per line instead of once per match is what keeps
	// scanning O(line length) rather than O(matches × line length) — the latter
	// is a single-long-line CPU-exhaustion DoS. See the timing regression test.
	// TWO asymmetries, on different axes, and they compose. #369/#370 widened the SCOPE the
	// positives read — ctxLine folds in a previous line that looks like a field label, while
	// suppressors keep reading the value's own line. #372 widens the SPELLINGS a positive
	// keyword matches — containsLabel admits "memberId", while suppressors keep requiring a
	// separator. Both point the same way, and for the same reason: a positive keyword may
	// reach further because that can only add findings, a suppressor may not because that
	// silences them.
	lineImpact := v.analyzeContext("", ctxLine)
	linePositiveKeywords := v.keywordsPresent(ctxLine, v.positiveKeywords, containsLabel)
	lineNegativeKeywords := v.keywordsPresent(lowerLine, v.negativeKeywords, containsKeyword)

	// Per-line context predicates, hoisted out of the per-match evaluators.
	// Each hasXContext scans the whole lowerLine and ignores the match, so its
	// result is identical for every match on the line. The evaluators
	// previously called them per match — with ~5000 matches on a dense
	// digit line (MRN \d{6,10} + NPI) that is O(matches × line length), the
	// medicalid O(n^2) the expanded complexity guard caught. Computed once
	// here and passed down via lc.
	lc := medicalLineContext{
		table:      table,
		bounds:     lineBounds,
		lineImpact: lineImpact,
		posKW:      linePositiveKeywords,
		negKW:      lineNegativeKeywords,
		phone:      v.hasPhoneContext(ctxLine),
		provider:   v.hasProviderContext(ctxLine),
		dea:        v.hasDEAContext(ctxLine),
		medicare:   v.hasMedicareContext(ctxLine),
		mbiLabel:   v.hasMBILabel(ctxLine),
		medical:    v.hasMedicalContext(ctxLine),
		// POSITIVE context reads ctxLine, so a bare label on the line above counts.
		mrnKeyword: v.hasMRNKeyword(ctxLine),
		insKeyword: v.hasInsuranceKeyword(ctxLine),
		// The SUPPRESSORS below deliberately keep reading lowerLine only. A label above
		// should be able to vouch FOR the value beneath it, but must not be able to
		// suppress it: "Invoice number" above an unrelated line would otherwise silence a
		// real member ID sitting on that line. Asymmetric on purpose — the sink rule makes
		// a wrong suppression costlier than a wrong admission.
		// Reads lowerLine, not ctxLine: a "test" label on the line ABOVE should not mark this
		// line's value as test data, matching the asymmetry the suppressors below describe.
		testData: v.strongNegativePresent(lowerLine),

		nonMedHardKW: v.nonMedicalHardKeywordPresent(lowerLine),
		nonMedSoftKW: v.nonMedicalSoftKeywordPresent(lowerLine),
		nonInsKW:     v.nonInsuranceKeywordPresent(lowerLine),
		nonInsSoftKW: v.nonInsuranceSoftKeywordPresent(lowerLine),
	}

	// scanMatches runs one regex over the line, polling ctx between matches so a
	// single pathological line stays interruptible, and hands each candidate to
	// the evaluator with the hoisted per-line context. The match byte offset from
	// FindAllStringIndex is passed through so buildContext never re-scans the
	// line with strings.Index.
	scanMatches := func(re *regexp.Regexp, eval func(match, line, lowerLine string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool)) bool {
		for i, loc := range re.FindAllStringIndex(line, -1) {
			if execguard.LineLoopCancelled(ctx, i) {
				return false
			}
			// The digits after a decimal point are not an identifier. Applied at this
			// chokepoint rather than inside each evaluator, so NPI, DEA, MBI and anything
			// added later are covered by one line instead of by remembering.
			//
			// Measured at main @ 0610b7e: "0.1234567893" reported MEDICAL_ID NPI LOW 40.
			// It is the third instance of one predicate — PHONE (#443) and SSN (#446) were
			// the first two, fixed separately by hand — and was found only by testing the
			// class rather than waiting for a report.
			//
			// Harmless for the alphanumeric forms: a decimal fraction cannot produce a DEA
			// or MBI, so the guard never fires for them.
			if kwmatch.IsDecimalFractionTail(line, loc[0]) {
				continue
			}
			// A field of an ARN (a 10-digit resource id that passes the NPI Luhn check) is not an
			// identifier either (#1093). Same chokepoint, same reason: NPI, DEA and MBI are all covered.
			if kwmatch.InsideARNToken(line, loc[0], loc[1]) {
				continue
			}

			match := line[loc[0]:loc[1]]
			if m, ok := eval(match, line, lowerLine, lc, loc[0], lineNum, originalPath); ok {
				matches = append(matches, detector.AtLineOffset(m, loc[0])) // its own offset (#1206)
			}
		}
		return true
	}

	// Check for NPI numbers
	if !scanMatches(reNPI, v.evaluateNPI) {
		return matches
	}

	// Check for DEA numbers
	if !scanMatches(reDEA, v.evaluateDEA) {
		return matches
	}

	// Check for Medicare MBI (contiguous and card-printed dashed forms)
	if !scanMatches(reMBI, v.evaluateMBI) {
		return matches
	}
	if !scanMatches(reMBIDashed, v.evaluateDashedMBI) {
		return matches
	}

	// Check for MRN (only if medical context is present).
	//
	// The header-row arm is what admits a CSV export, for the same reason as the
	// insurance scan below: the keyword sits one or more lines above the value, so
	// hasMedicalContext(lowerLine) is false for every data row and this scan never ran.
	// Admission is per ROW; whether a given candidate actually has MRN context is
	// decided per COLUMN in evaluateMRN via mrnContextFor/medicalContextFor.
	if v.hasMedicalContext(lowerLine) || (lc.bounds != nil && tableHasMedicalHeader) {
		if !scanMatches(reMRN, v.evaluateMRN) {
			return matches
		}
	}

	// Check for Insurance Member IDs (only if insurance context is present).
	//
	// The header-row arm is what admits a CSV export: the keyword sits one or more
	// lines above the value, so hasInsuranceContext(lowerLine) is false for every
	// data row and this scan never ran. Admission is per ROW; whether a given
	// candidate actually has insurance context is decided per COLUMN in
	// evaluateInsuranceID via insuranceContextFor.
	if v.hasInsuranceContext(ctxLine) || v.headerRowHasInsuranceContext(lc) {
		if !scanMatches(reInsuranceID, v.evaluateInsuranceID) {
			return matches
		}
	}

	// UK NHS and Scottish CHI numbers, each bound to its own label (#859). See nhs_chi.go.
	matches = append(matches, v.scanUKHealthNumbers(ctx, line, prevLine, lc, lineNum, originalPath)...)

	return matches
}

// columnHeaderAt returns the lowercased header cell naming the column that the byte
// offset off falls in, or "" when the document is not tabular or this is the header
// row itself.
func (lc medicalLineContext) columnHeaderAt(off int) string {
	if lc.table == nil || lc.bounds == nil {
		return ""
	}
	return lc.table.HeaderAt(lc.bounds, off)
}

// tableHasMedicalHeader reports whether ANY column header on this table carries a medical
// keyword.
//
// Takes the table rather than a line context because the answer is a property of the
// DOCUMENT: it is computed once in ValidateContent and reused for every row. The caller
// pairs it with a non-nil LineBounds, which is what keeps the header row itself excluded —
// on that row a cell is a column name, not a value in a column.
//
// Used only for ADMISSION, exactly like headerRowHasInsuranceContext: the MRN scan is
// gated on medical context, and in a CSV export the keyword sits in the header ROW while
// the value sits in a data row, so hasMedicalContext(lowerLine) was false for every data
// row and the scan never ran. A "medical record number" column reported NOTHING while the
// identical layout naming an insurance member ID reported normally (#436).
//
// Permissive at this level and narrowed per match by mrnContextFor / medicalContextFor,
// because a row cannot be scanned column-by-column before its candidates are found.
func (v *Validator) tableHasMedicalHeader(table *tabular.Table) bool {
	if !table.IsTable() {
		return false
	}
	for _, h := range table.Headers() {
		if v.hasMedicalContext(strings.ToLower(h)) {
			return true
		}
	}
	return false
}

// mrnContextFor reports whether a strong MRN keyword covers THIS candidate — on its own
// line, or in the header of its OWN column.
//
// Per match rather than per line, because the header varies along a table row: folding
// the whole header row into one predicate would let a "medical record number" column lend
// its context to an "order number" column beside it, which is the precision risk this
// arm carries.
func (v *Validator) mrnContextFor(lc medicalLineContext, off int) bool {
	if lc.mrnKeyword {
		return true
	}
	if h := lc.columnHeaderAt(off); h != "" {
		return v.hasMRNKeyword(h)
	}
	return false
}

// medicalContextFor is the weaker companion to mrnContextFor: generic medical context on
// the line, or in this candidate's own column header.
func (v *Validator) medicalContextFor(lc medicalLineContext, off int) bool {
	if lc.medical {
		return true
	}
	if h := lc.columnHeaderAt(off); h != "" {
		return v.hasMedicalContext(h)
	}
	return false
}

// headerRowHasInsuranceContext reports whether ANY column header on this table
// carries an insurance keyword.
//
// Used only for ADMISSION — deciding whether the member-ID scan runs on this row at
// all. It is deliberately permissive at that level and narrowed per match by
// insuranceContextFor, because a row cannot be scanned column-by-column before its
// candidates are found.
func (v *Validator) headerRowHasInsuranceContext(lc medicalLineContext) bool {
	if lc.table == nil || lc.bounds == nil {
		return false
	}
	for _, h := range lc.table.Headers() {
		if v.hasInsuranceContext(strings.ToLower(h)) {
			return true
		}
	}
	return false
}

// insuranceContextFor reports whether this match has insurance context: on its own
// line, or in the header of its OWN column. The column check is what makes a CSV
// export behave like the equivalent inline label without letting one column's header
// vouch for another's values.
func (v *Validator) insuranceContextFor(lc medicalLineContext, off int) bool {
	if lc.insKeyword {
		return true
	}
	if h := lc.columnHeaderAt(off); h != "" {
		return v.hasInsuranceContext(h)
	}
	return false
}

// providerContextFor, deaContextFor, medicareContextFor and mbiLabelFor are the per-candidate
// forms of the line flags: the line (or a field label on the line above) carries the context, or
// the header of THIS candidate's own column does. They are insuranceContextFor's rule applied to the
// other subtypes (#858). Without them a CSV export scored its own column by whatever words the row
// happened to hold: an uppercase MBI in an `mbi` column took the 35-point no-context penalty unless
// the row happened to say "Part B", and a legacy DEA number in a `dea_number` column took the
// 30-point one on every data row but the first, whose line above is the header.
//
// All four are positive-only, so a header can raise a candidate's evidence and never lower it.
func (v *Validator) providerContextFor(lc medicalLineContext, off int) bool {
	if lc.provider {
		return true
	}
	if h := lc.columnHeaderAt(off); h != "" {
		return v.hasProviderContext(h)
	}
	return false
}

func (v *Validator) deaContextFor(lc medicalLineContext, off int) bool {
	if lc.dea {
		return true
	}
	if h := lc.columnHeaderAt(off); h != "" {
		return v.hasDEAContext(h)
	}
	return false
}

func (v *Validator) medicareContextFor(lc medicalLineContext, off int) bool {
	if lc.medicare {
		return true
	}
	if h := lc.columnHeaderAt(off); h != "" {
		return v.hasMedicareContext(h)
	}
	return false
}

func (v *Validator) mbiLabelFor(lc medicalLineContext, off int) bool {
	if lc.mbiLabel {
		return true
	}
	if h := lc.columnHeaderAt(off); h != "" {
		return v.hasMBILabel(h)
	}
	return false
}

// deaForm says how much evidence a DEA-shaped token needs before it is reported.
type deaForm int

const (
	// deaNotValid: not a registrant letter, a second character that is neither a letter nor '9',
	// a wrong length, or a failed check digit.
	deaNotValid deaForm = iota
	// deaOnValue: a deaUngatedRegistrantLetters letter plus a last-name initial, the form the
	// validator has always reported on the checksum alone. Unchanged by #858.
	deaOnValue
	// deaNeedsContext: any other registrant letter, or the '9' business-address form. Each is
	// reported only where DEA context covers the candidate (deaContextFor).
	deaNeedsContext
)

// classifyDEA classifies s by the evidence it needs. It is the context-free half of deaReports,
// read on its own only by CalculateConfidence, which has no line.
func classifyDEA(s string) deaForm {
	if !deaChecksumValid(s) {
		return deaNotValid
	}
	if s[1] == '9' || strings.IndexByte(deaUngatedRegistrantLetters, upperASCII(s[0])) < 0 {
		return deaNeedsContext
	}
	return deaOnValue
}

// deaReports is THE admission decision for a DEA candidate, and every gate that must agree with
// evaluateDEA reads it: evaluateDEA itself and the more-specific-subtype veto in
// evaluateInsuranceID.
//
// Sharing it is the point. The veto used to test the SHAPE (reDEA plus the checksum), so widening
// the shape without the decision would have made the veto drop member IDs evaluateDEA never reports:
// measured with the widened pattern and the old veto, `Member ID: XR1234563` and
// `Member ID: HR7654329` went from INSURANCE_MEMBER_ID 80 to no finding at all.
func (v *Validator) deaReports(s string, lc medicalLineContext, off int) bool {
	switch classifyDEA(s) {
	case deaOnValue:
		return true
	case deaNeedsContext:
		return v.deaContextFor(lc, off)
	default:
		return false
	}
}

// mbiForm says how much evidence an MBI-shaped token needs before it is reported.
type mbiForm int

const (
	// mbiNotValid: not an 11-character MBI in the CMS positional format.
	mbiNotValid mbiForm = iota
	// mbiOnValue: uppercase, as CMS prints it; reported on the format alone, as before #858.
	mbiOnValue
	// mbiNeedsLabel: carries a lowercase letter. Reported only beside a Medicare-specific label
	// (mbiLabelFor), not the wider hasMedicareContext list. Measured over 200,000 random
	// 11-character lowercase hex tokens per line shape: gated on that wider list, 146 became
	// MEDICARE_MBI on "coverage report keys" lines and 153 on "cms asset keys" lines; gated on the
	// narrow list, 0 do. With no gate at all, 125 did on neutral "cache keys" lines too.
	mbiNeedsLabel
)

// classifyMBI classifies compact, an MBI candidate with any card separators removed. It is the
// context-free half of mbiReports, read on its own only by CalculateConfidence.
func classifyMBI(compact string) mbiForm {
	if len(compact) != 11 || !reMBI.MatchString(compact) {
		return mbiNotValid
	}
	if hasLowerASCII(compact) {
		return mbiNeedsLabel
	}
	return mbiOnValue
}

// mbiReports is THE admission decision for an MBI candidate, shared by evaluateMBI,
// evaluateDashedMBI and the veto in evaluateInsuranceID for the reason deaReports gives: a
// shape-only veto would drop `Member ID: 1ac2de3fg45`, which MEDICARE_MBI does not claim.
func (v *Validator) mbiReports(compact string, lc medicalLineContext, off int) bool {
	switch classifyMBI(compact) {
	case mbiOnValue:
		return true
	case mbiNeedsLabel:
		return v.mbiLabelFor(lc, off)
	default:
		return false
	}
}

// evaluateNPI checks an NPI candidate and returns a match if valid.
func (v *Validator) evaluateNPI(match, line, lowerLine string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool) {
	// NPI must pass the NPI-specific Luhn check (prefix 80840)
	if !npiLuhnValid(match) {
		return detector.Match{}, false
	}

	// Phone/contact context suppresses NPI entirely. A 10-digit number near
	// "contact"/"call"/"phone"/"fax" is overwhelmingly more likely to be a phone
	// number, and roughly 1 in 10 phone-shaped 10-digit numbers starting 1 or 2
	// pass the NPI-Luhn check, so this carries real false-positive weight — see
	// TestAdversarial_NPI_PhoneNumbers and TestAdversarial_PhoneLike_InMedicalContext,
	// which pin phone-shaped NPI-Luhn-valid values like 1212555126.
	//
	// KNOWN RESIDUAL, deliberately not fixed here. This drop is a
	// cross-validator arbitration (NPI vs PHONE over the same bytes) implemented
	// as a keyword veto inside one validator, and it has two costs:
	//
	//   1. Recall: "Provider NPI 1234567893, phone 555-0100" reports no NPI,
	//      because one "phone" anywhere on the line vetoes a checksum-valid,
	//      explicitly labelled NPI that is not the phone number.
	//   2. TM-11: the veto is attacker-controlled document content, so appending
	//      the single word "phone" erases the NPI, which then passes through
	//      --enable-redaction in cleartext.
	//
	// Gating on provider context was tried and rejected: "physician"/"hospital"
	// is provider context, so it readmitted exactly the phone-number FPs the
	// adversarial tests exist to prevent. A correct fix needs same-span
	// arbitration between the medicalid and phone validators (which number does
	// the phone keyword actually bind to), not a better keyword rule here. Today
	// nothing arbitrates: internal/parallel/validator_runner.go concatenates each
	// validator's matches, so "NPI 1234567893" already emits both NPI 90 and
	// PHONE 10 for the same bytes. Tracked separately; the floor below covers the
	// scoring half of TM-11, which is what this change is scoped to.
	if lc.phone {
		return detector.Match{}, false
	}

	// A Unix timestamp that passes the check digit by chance (#806): one 10-digit epoch
	// in ten does, and "NPI reconciliation ran at 1751328000 epoch seconds" scored 90
	// HIGH. Dropped only when the value's own label slot or unit slot names a time and
	// no NPI label is attached; see writtenAsUnixSeconds for the slots and why a
	// line-wide timestamp keyword is not used. Like the phone drop above, this decides
	// what the number IS, so it returns before the TM-11 floor, which a labelled NPI
	// keeps because the label wins.
	if writtenAsUnixSeconds(line, matchStart, matchStart+len(match)) {
		return detector.Match{}, false
	}

	confidence := 80.0 // Valid Luhn checksum gives strong structural confidence

	// Context adjustments (per-line invariant, computed once in scanLine)
	contextImpact := lc.lineImpact
	confidence += contextImpact

	// Without any medical/provider context, suppress heavily. Provider context only ever scores
	// here: it never decides whether an NPI is reported.
	providerCtx := v.providerContextFor(lc, matchStart)
	if !providerCtx {
		confidence -= 40
	}

	// Value-intrinsic floor (TM-11). An NPI that passes the CMS NPI-Luhn check
	// above is validated by the value itself; the keywords that pushed the score
	// to zero are document content, so without this floor anyone who could add
	// words to the line could erase the finding entirely — and because redaction
	// only rewrites what was emitted, the NPI then passed through
	// --enable-redaction in cleartext. Measured: "NPI 1234567893" scores 90, and
	// the same line padded with test/example/fake/... produced no finding at all.
	// Context may demote to the bottom of LOW; it may not erase. The `lc.phone`
	// return above is deliberately left as a hard drop: that is a *structural*
	// disambiguation (a 10-digit number in phone context is a phone number), not
	// an attacker's claim about sensitivity.
	confidence = clamp(confidence)
	if confidence <= 0 {
		confidence = intrinsicValueFloor
	}

	return capPublishedExampleNPI(detector.Match{ // #930
		Text:       match,
		LineNumber: lineNum + 1,
		Type:       "NPI",
		Confidence: confidence,
		Filename:   originalPath,
		Validator:  "medicalid",
		Context:    v.buildContext(match, line, matchStart, lc.posKW, lc.negKW),
		Metadata: map[string]any{
			"subtype":        "NPI",
			"luhn_valid":     true,
			"context_impact": contextImpact,
			// Every entry records a decision made ABOVE, never a new computation (#537).
			// npi_checksum and not_phone_context are true by construction: failing either
			// returns early, so a match that exists passed both. They are recorded anyway
			// because a reviewer deciding whether a 10-digit number is a provider ID wants
			// to be told the CMS check digit verified — that is the single most useful fact
			// available, and it was computed and then discarded.
			"validation_checks": map[string]bool{
				"npi_checksum":      true,
				"not_phone_context": true,
				"provider_context":  providerCtx,
				"not_test_data":     !lc.testData,
			},
		},
	}), true
}

// evaluateDEA checks a DEA number candidate and returns a match if valid.
func (v *Validator) evaluateDEA(match, line, lowerLine string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool) {
	// The checksum, and for the newer registrant letters and the '9' form the DEA context too.
	if !v.deaReports(match, lc, matchStart) {
		return detector.Match{}, false
	}

	confidence := 85.0 // DEA with valid checksum is strong evidence

	contextImpact := lc.lineImpact
	confidence += contextImpact

	// Without prescriber/pharmacy context, reduce confidence. A form that needed context to be
	// reported has it by now, so only the legacy form can take this penalty.
	deaCtx := v.deaContextFor(lc, matchStart)
	if !deaCtx {
		confidence -= 30
	}

	// Value-intrinsic floor (TM-11) — see evaluateNPI. The DEA checksum is
	// verified above, so context may demote but not erase. For a form that needs DEA context,
	// the floor applies once that context has admitted it: the words that admit it are
	// document content too, which is why such a form is a weaker claim than the legacy one.
	confidence = clamp(confidence)
	if confidence <= 0 {
		confidence = intrinsicValueFloor
	}

	metadata := map[string]any{
		"subtype":         "DEA",
		"checksum_valid":  true,
		"context_impact":  contextImpact,
		"registrant_type": string(match[0]),
		"validation_checks": map[string]bool{
			"dea_checksum":       true,
			"prescriber_context": deaCtx,
			"not_test_data":      !lc.testData,
		},
	}
	// A '9' in second place marks a registration at a business address rather than a last-name
	// initial, so it is recorded as what it is instead of as last_name_initial "9".
	if match[1] == '9' {
		metadata["business_address"] = true
	} else {
		metadata["last_name_initial"] = string(match[1])
	}

	return detector.Match{
		Text:       match,
		LineNumber: lineNum + 1,
		Type:       "DEA_NUMBER",
		Confidence: confidence,
		Filename:   originalPath,
		Validator:  "medicalid",
		Context:    v.buildContext(match, line, matchStart, lc.posKW, lc.negKW),
		Metadata:   metadata,
	}, true
}

// evaluateMBI checks a contiguous Medicare MBI candidate and returns a match if valid.
func (v *Validator) evaluateMBI(match, line, lowerLine string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool) {
	return v.reportMBI(match, match, line, lc, matchStart, lineNum, originalPath)
}

// evaluateDashedMBI checks a card-printed dashed MBI candidate (1EG4-TE5-MK73).
// The dashes are stripped and the result re-validated against the contiguous
// MBI rules; scoring is identical to evaluateMBI. The reported Text keeps the
// original dashed form so redaction masks the token as printed.
func (v *Validator) evaluateDashedMBI(match, line, lowerLine string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool) {
	compact := strings.NewReplacer("-", "", " ", "").Replace(match)
	return v.reportMBI(match, compact, line, lc, matchStart, lineNum, originalPath)
}

// reportMBI scores one MBI candidate. span is the text as written, which is what Text reports so
// redaction masks every byte of it; compact is span without its card separators.
func (v *Validator) reportMBI(span, compact, line string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool) {
	if !v.mbiReports(compact, lc, matchStart) {
		return detector.Match{}, false
	}

	confidence := 75.0 // MBI format is fairly specific

	contextImpact := lc.lineImpact
	confidence += contextImpact

	// Without medicare/beneficiary context, reduce. A lowercase candidate was admitted by a
	// Medicare label, which is Medicare context, so only an uppercase one can take this penalty.
	medicareCtx := v.medicareContextFor(lc, matchStart)
	if !medicareCtx {
		confidence -= 35
	}

	confidence = clamp(confidence)
	if confidence <= 0 {
		return detector.Match{}, false
	}

	m := detector.Match{
		Text:       span,
		LineNumber: lineNum + 1,
		Type:       "MEDICARE_MBI",
		Confidence: confidence,
		Filename:   originalPath,
		Validator:  "medicalid",
		Context:    v.buildContext(span, line, matchStart, lc.posKW, lc.negKW),
		Metadata: map[string]any{
			"subtype":        "MBI",
			"context_impact": contextImpact,
			// An MBI has no checksum, so the positional format IS the structural evidence:
			// reMBI matched, either upstream in scanLine or in evaluateDashedMBI after the
			// dashes were stripped. Recorded as a format check rather than a checksum so the
			// prose does not claim a proof the format cannot give.
			"validation_checks": map[string]bool{
				"mbi_format":       true,
				"medicare_context": medicareCtx,
				"not_test_data":    !lc.testData,
			},
		},
	}
	// The canonical form, uppercase and without separators, whenever the text as written differs
	// from it: every dashed or spaced span, as before, and now every lowercase one (#858). An
	// uppercase compact MBI is its own canonical form and carries no key, as before.
	if normalized := strings.ToUpper(compact); normalized != span {
		m.Metadata["normalized"] = normalized
	}
	return m, true
}

// evaluateMRN checks an MRN candidate and returns a match if valid.
func (v *Validator) evaluateMRN(match, line, lowerLine string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool) {
	// MRN is very generic (just digits), so only detect with strong medical context.
	// Skip if it looks like a phone, SSN component, zip code, year, etc.
	//
	// Hard suppressors (a different number TYPE) always veto. Soft suppressors
	// (account/order/invoice/tracking/serial labels) veto ONLY without a strong
	// MRN keyword: a hospital record line "Patient account number: 1234567"
	// carries both "patient account" (an MRN keyword) and "account" (a soft
	// suppressor), and the real MRN must not be hard-dropped by the label.
	// MRN context for THIS candidate: on its own line, or in the header of its OWN
	// column. Resolved per match rather than per line because the header varies along a
	// table row — a "medical record number" column must not lend context to the
	// "order number" column beside it.
	mrnContext := v.mrnContextFor(lc, matchStart)
	medContext := v.medicalContextFor(lc, matchStart)

	if lc.nonMedHardKW || (lc.nonMedSoftKW && !mrnContext) || v.looksLikeNonMedicalNumberShape(match) {
		return detector.Match{}, false
	}

	// A candidate with no context of its own is not reported.
	//
	// This gate is REACHABLE and is the whole precision story of the header-row arm.
	// The base below is 15, which clamps to a reported LOW rather than being dropped, so
	// without this every 6-10 digit run in every column of a table holding one medical
	// column would surface as an MRN — a table of order numbers and invoice numbers
	// turned into medical findings by a neighbouring header.
	//
	// It is a no-op on the pre-existing same-line path: admission there requires
	// hasMedicalContext(lowerLine), which sets lc.medical, which makes medContext true.
	// So this only ever bites a candidate admitted by the header row whose own column
	// header says nothing.
	if !mrnContext && !medContext {
		return detector.Match{}, false
	}

	// If this 10-digit number already passes NPI Luhn validation, don't also
	// report it as MRN — the NPI evaluator handles it with higher specificity.
	if len(match) == 10 && (match[0] == '1' || match[0] == '2') && npiLuhnValid(match) {
		return detector.Match{}, false
	}

	confidence := 15.0 // Very low base — digits without keywords are ambiguous

	// Only boost if we have strong MRN-specific keywords. A column header naming this
	// value's column counts, exactly as a same-line label does — the same rule
	// evaluateInsuranceID applies.
	if mrnContext {
		confidence += 55 // Strong keyword match -> 70
	} else if medContext {
		confidence += 30 // Generic medical context -> 45
	}

	contextImpact := lc.lineImpact
	confidence += contextImpact

	confidence = clamp(confidence)
	if confidence <= 0 {
		return detector.Match{}, false
	}

	return detector.Match{
		Text:       match,
		LineNumber: lineNum + 1,
		Type:       "MRN",
		Confidence: confidence,
		Filename:   originalPath,
		Validator:  "medicalid",
		Context:    v.buildContext(match, line, matchStart, lc.posKW, lc.negKW),
		Metadata: map[string]any{
			"subtype":        "MRN",
			"context_impact": contextImpact,
			// mrn_label and medical_context genuinely VARY and are the whole precision story
			// of this subtype — 70 with its own label, 45 on generic medical context. The two
			// negative checks are true by construction (each returns early) but say the useful
			// thing: this run was not a phone/SSN/zip shape, and it is not better explained as
			// an NPI.
			"validation_checks": map[string]bool{
				"mrn_label":             mrnContext,
				"medical_context":       medContext,
				"not_other_number_type": true,
				"not_an_npi":            true,
				"not_test_data":         !lc.testData,
			},
		},
	}, true
}

// evaluateInsuranceID checks an insurance member ID candidate.
func (v *Validator) evaluateInsuranceID(match, line, lowerLine string, lc medicalLineContext, matchStart int, lineNum int, originalPath string) (detector.Match, bool) {
	// Insurance IDs must contain a mix of letters and digits
	if !hasLettersAndDigits(match) {
		return detector.Match{}, false
	}

	// Insurance context for THIS candidate: on its own line, or in the header of its
	// OWN column. Resolved per match rather than per line because the header varies
	// along a table row — folding the whole header row into one predicate would let a
	// member_id column lend context to a notes column.
	insContext := v.insuranceContextFor(lc, matchStart)

	// Skip if it looks like a common non-insurance pattern
	// Two tiers, mirroring evaluateMRN: a different number type always
	// suppresses; an identifier LABEL suppresses only when no insurance keyword
	// is present, so a labelled member ID beside "patient account 88213" survives.
	if lc.nonInsKW || (lc.nonInsSoftKW && !insContext) ||
		v.looksLikeNonInsuranceIDShape(match, insContext) {
		return detector.Match{}, false
	}

	// No extra per-column gate is needed here, and one was removed rather than shipped:
	// threading insContext into the two checks above IS the gate. With a hard
	// `if !insContext { return }` added and then removed, both a
	// name,member_id,internal_notes,order_ref fixture and a neutral
	// name,member_id,col_c fixture reported IDENTICALLY — the unlabelled column's value
	// is already rejected by looksLikeNonInsuranceIDShape, which now receives the
	// per-column answer. An unreachable guard is worse than none: it reads as the thing
	// preventing the leak while the substitution above is what actually does.

	// A value that already passes a checksum belonging to a MORE SPECIFIC
	// subtype is reported by that subtype's evaluator, not here. evaluateMRN
	// has carried the NPI half of this rule for a while; DEA needed the same
	// veto once the hex gate above became keyword-deferred, because a valid DEA
	// number is 2 letters + 7 digits and "AB1234563" is entirely hex digits —
	// the unconditional gate had been suppressing the duplicate by accident.
	// Relying on that was fragile: the same accident dropped real member IDs
	// (the bug this change fixes), and it only ever covered DEAs whose letters
	// happen to fall in A-F.
	//
	// The DEA and MBI vetoes ask the subtype's own admission decision (deaReports, mbiReports)
	// rather than its shape, so they fire only on a value that subtype actually reports (#858).
	// For the forms reported on the value alone that is the same test as before; for the
	// context-gated forms it is what keeps `Member ID: XR1234563` an INSURANCE_MEMBER_ID.
	if v.deaReports(match, lc, matchStart) {
		return detector.Match{}, false
	}
	if reNPI.MatchString(match) && npiLuhnValid(match) {
		return detector.Match{}, false
	}
	if v.mbiReports(match, lc, matchStart) {
		return detector.Match{}, false
	}

	confidence := 50.0 // Moderate base — alphanumeric with insurance context

	// Boost if strong insurance keywords present. A column header naming this value's
	// column counts, exactly as a same-line label does.
	if insContext {
		confidence += 20 // -> 70
	}

	contextImpact := lc.lineImpact
	confidence += contextImpact

	confidence = clamp(confidence)
	if confidence <= 0 {
		return detector.Match{}, false
	}

	return detector.Match{
		Text:       match,
		LineNumber: lineNum + 1,
		Type:       "INSURANCE_MEMBER_ID",
		Confidence: confidence,
		Filename:   originalPath,
		Validator:  "medicalid",
		Context:    v.buildContext(match, line, matchStart, lc.posKW, lc.negKW),
		Metadata: map[string]any{
			"subtype":        "INSURANCE_MEMBER_ID",
			"context_impact": contextImpact,
			// not_a_more_specific_id records the three vetoes above as one fact: the value
			// does not pass a DEA or NPI checksum and is not MBI-shaped, so no more specific
			// subtype claims it. Reported as one check rather than three because that is the
			// single decision a reviewer cares about.
			"validation_checks": map[string]bool{
				"letters_and_digits":     true,
				"insurance_label":        insContext,
				"not_other_id_shape":     true,
				"not_a_more_specific_id": true,
				"not_test_data":          !lc.testData,
			},
		},
	}, true
}

// CalculateConfidence calculates the confidence score for a potential medical ID.
func (v *Validator) CalculateConfidence(match string) (float64, map[string]bool) {
	checks := map[string]bool{
		"format":       true,
		"not_test":     true,
		"has_checksum": false,
	}

	// Try to determine what type this match is. There is no line here, so only the forms the
	// scan reports on the value alone score as their subtype: a DEA number with a newer registrant
	// letter or a '9', or an MBI with a lowercase letter, is reported only beside context this
	// function cannot see, and is scored as the generic case below.
	if reNPI.MatchString(match) && npiLuhnValid(match) {
		checks["has_checksum"] = true
		return 80.0, checks
	}
	if classifyDEA(match) == deaOnValue {
		checks["has_checksum"] = true
		return 85.0, checks
	}
	if classifyMBI(match) == mbiOnValue {
		return 75.0, checks
	}

	// Generic (MRN / Insurance ID)
	return 50.0, checks
}

// AnalyzeContext analyzes the context around a match and returns a confidence adjustment.
func (v *Validator) AnalyzeContext(match string, context detector.ContextInfo) float64 {
	lowerLine := strings.ToLower(context.FullLine)
	return v.analyzeContext(match, lowerLine)
}

// strongNegativeKeywords are test/placeholder indicators that should suppress
// findings heavily regardless of positive context.
var strongNegativeKeywords = []string{
	"test", "example", "sample", "placeholder", "fake", "mock", "demo",
}

// strongNegativePresent reports whether the line carries a test/placeholder indicator.
//
// Reads strongNegativeKeywords, the same list analyzeContext scores on, so the boolean and the
// score can never disagree about whether a line looks like test data.
func (v *Validator) strongNegativePresent(lowerLine string) bool {
	for _, kw := range strongNegativeKeywords {
		if containsKeyword(lowerLine, kw) {
			return true
		}
	}
	return false
}

// analyzeContext performs keyword-based context scoring.
func (v *Validator) analyzeContext(match, lowerLine string) float64 {
	var impact float64

	// Check for strong negative keywords first (test/example/etc.)
	// These suppress hard, overriding positive keywords.
	strongNegCount := 0
	for _, kw := range strongNegativeKeywords {
		if containsKeyword(lowerLine, kw) {
			strongNegCount++
			impact -= 25
		}
	}

	for _, kw := range v.positiveKeywords {
		if containsLabel(lowerLine, kw) {
			impact += 10
		}
	}

	for _, kw := range v.negativeKeywords {
		// Skip strong negatives already counted above
		isStrong := false
		for _, s := range strongNegativeKeywords {
			if kw == s {
				isStrong = true
				break
			}
		}
		if isStrong {
			continue
		}
		if containsKeyword(lowerLine, kw) {
			impact -= 15
		}
	}

	// Cap impact
	if impact > 40 {
		impact = 40
	} else if impact < -60 {
		impact = -60
	}

	// When ANY strong negative keyword is present (test/example/mock/etc.),
	// the net impact must stay negative. Test/placeholder data is NEVER a
	// real finding regardless of how many positive keywords surround it.
	if strongNegCount > 0 && impact > -25 {
		impact = -25
	}

	return impact
}

// buildContext builds a ContextInfo from the line surrounding the match.
// keywordsPresent returns the subset of keywords that appear in lowerLine.
// Hoisted per line (not per match) so buildContext does no per-match keyword
// scanning — see scanLine's O(n^2) note.
// match is passed in rather than fixed, so each caller states the POLARITY of the list it is
// reporting. A positive label list uses containsLabel, matching the widened form the scorer
// used; a suppressor list uses containsKeyword. Reporting the two the same way would either
// list a keyword that did not score or omit one that did — the context and the confidence
// have to agree about which keywords were seen. See kwmatch.ContainsLabel.
func (v *Validator) keywordsPresent(lowerLine string, keywords []string,
	match func(text, keyword string) bool) []string {
	var found []string
	for _, kw := range keywords {
		if match(lowerLine, kw) {
			found = append(found, kw)
		}
	}
	return found
}

// buildContext builds the ContextInfo for a match. matchStart is the match's
// byte offset within line (from FindAllStringIndex) so we never re-scan the
// line with strings.Index, and posKW/negKW are the per-line keyword sets
// computed once in scanLine. Both changes keep this O(1) per match instead of
// O(line length + keywords), which is what removes the single-long-line DoS.
func (v *Validator) buildContext(match, line string, matchStart int, posKW, negKW []string) detector.ContextInfo {
	ci := detector.ContextInfo{
		FullLine:         line,
		PositiveKeywords: posKW,
		NegativeKeywords: negKW,
	}

	if matchStart >= 0 {
		start := matchStart - 50
		if start < 0 {
			start = 0
		}
		end := matchStart + len(match) + 50
		if end > len(line) {
			end = len(line)
		}
		ci.BeforeText = line[start:matchStart]
		ci.AfterText = line[matchStart+len(match) : end]
	}

	return ci
}

// --- Context helper functions ---

// hasMedicalContext is the gate that decides whether the MRN scan runs at all, so a label it cannot
// recognise means the regex never executes and the value is never reported.
//
// It matches with containsLabel rather than containsKeyword. A keyword list holding only the
// SUB-PHRASES of a label cannot match that label's concatenated spelling: the whole-word rule
// correctly refuses "medical record" inside "medicalrecordnumber", because "number" continues the
// word, and equally refuses "record number", because "medical" precedes it. So
// `medicalRecordNumber: 4839271` carried no medical context whatsoever and reported nothing, while
// `medical_record_number: 5729183` reported MRN at HIGH 90 — measured, both at HEAD (#408).
//
// The full-length spellings below are what the concatenated forms actually match, and they have to
// be listed explicitly for the same reason: three words joined into one token are reachable only
// from the three-word keyword. The same asymmetry is already recorded for "patient identification"
// in hasMRNKeyword.
//
// Widening a POSITIVE gate is the safe direction. This package's own comment on containsLabel
// records why: when the widening was the default, the suppressor "ip address" matched "ipAddress"
// and vetoed a real member ID. Every use here only ever admits more findings.
func (v *Validator) hasMedicalContext(lowerLine string) bool {
	medicalKW := []string{
		"medical record", "mrn", "patient", "hospital", "clinic",
		"physician", "doctor", "healthcare", "health record", "medical",
		"admission", "discharge", "diagnosis", "treatment",
		// Concatenatable long forms. Unreachable from the two-word entries above.
		"medical record number", "health record number",
		"patient record number", "hospital record number",
		// Medical-specific label spellings, so an EHR export's camelCase field name reaches the
		// scan: patientId, patientNumber, chartNumber, admissionNumber. Each names a patient or a
		// chart, so each IS medical context on its own.
		//
		// A bare "record number" is deliberately NOT here. It names an MRN only in a medical
		// setting, and this list is what decides whether the line is a medical setting at all —
		// admitting it would make every generic record identifier medical context.
		"patient id", "patient identification", "patient identification number",
		"patient number", "chart number", "admission number",
	}
	for _, kw := range medicalKW {
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

// providerKW, deaKW and medicareContextKW are matched with containsLabel, so the camelCase key a JSON
// or ORM export writes counts as the label it spells (#858). Each list also carries the
// concatenated multi-word spellings, because a one-word entry cannot match inside a longer token:
// "npi" does not match "providernpi", "dea" does not match "deanumber", and "medicare" does not
// match "medicarebeneficiaryidentifier", each of which is a single word once lowercased. Measured
// before this: {"deaNumber": "BR1234563"} scored 55 where {"dea_number": ...} scored 95, and
// {"providerNpi": "1000000004"} 40 where {"provider_npi": ...} scored 100.
//
// Widening is safe because all three only ever ADD evidence: they cancel a no-context penalty, and
// deaKW and mbiLabelKW admit the context-gated forms. hasPhoneContext is a veto and keeps
// containsKeyword, for the reason containsLabel's own comment records.
var providerKW = []string{
	"npi", "provider", "physician", "doctor", "nurse", "practitioner",
	"clinician", "medical", "healthcare", "hospital", "clinic",
	"practice", "health plan", "registry",
	"provider npi", "npi number", "rendering provider", "billing provider", "referring provider",
}

var deaKW = []string{
	"dea", "prescriber", "pharmacy", "controlled substance",
	"narcotic", "schedule", "dispensing", "prescription",
	"drug enforcement", "registrant",
	"dea number", "dea registration", "dea registration number", "dea id", "prescriber dea",
}

// mbiLabelKW are the labels that name a MEDICARE identifier specifically, and the only context
// that admits an MBI written with a lowercase letter (mbiNeedsLabel). HICN is the legacy Medicare
// Health Insurance Claim Number (the SSN-based identifier the MBI replaced); it is still a Medicare
// identifier label and appears on older records and exports.
var mbiLabelKW = []string{
	"medicare", "mbi", "hicn", "health insurance claim",
	"medicare number", "medicare id", "medicare mbi", "mbi number",
	"medicare beneficiary identifier", "medicare beneficiary id", "medicare beneficiary number",
}

// medicareContextKW is mbiLabelKW plus words that sit near an MBI without naming one. They
// raise an uppercase MBI's score and never admit a lowercase one.
var medicareContextKW = append(append([]string(nil), mbiLabelKW...),
	"beneficiary", "cms", "medicaid", "enrollment", "coverage", "part a", "part b", "part d",
	// "Member Identification Number" is the label printed on the physical Medicare card next to
	// the MBI. Keywords match on whole tokens, so "member id" does not cover it ("identification"
	// is not the token "id"), and without an entry here the card's own wording scored the MBI at
	// LOW instead of HIGH. Not in mbiLabelKW: insurance cards print the same words, so
	// `Member Identification Number: 1ac2de3fg45` stays an INSURANCE_MEMBER_ID.
	"member identification",
)

func (v *Validator) hasProviderContext(lowerLine string) bool {
	for _, kw := range providerKW {
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

func (v *Validator) hasPhoneContext(lowerLine string) bool {
	phoneKW := []string{
		"phone", "call", "fax", "contact", "dial", "reach",
		"tel", "telephone", "mobile", "cell",
	}
	for _, kw := range phoneKW {
		if containsKeyword(lowerLine, kw) {
			return true
		}
	}
	return false
}

func (v *Validator) hasDEAContext(lowerLine string) bool {
	for _, kw := range deaKW {
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

func (v *Validator) hasMedicareContext(lowerLine string) bool {
	for _, kw := range medicareContextKW {
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

// hasMBILabel is the narrow Medicare test that gates a lowercase MBI; see mbiLabelKW.
func (v *Validator) hasMBILabel(lowerLine string) bool {
	for _, kw := range mbiLabelKW {
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

func (v *Validator) hasMRNKeyword(lowerLine string) bool {
	mrnKW := []string{
		"mrn", "medical record", "patient id", "patient number",
		"record number", "chart number", "admission number",
		// "patient account (number)" is the standard hospital-billing label for
		// the MRN/account identifier; without it, the "account" soft suppressor
		// would hard-drop the real MRN on this line.
		"patient account",
		// Long form of "patient id" — not reachable from the abbreviation,
		// since keywords match whole tokens.
		"patient identification",
		// And the three-word concatenations, which are reachable from neither the
		// abbreviation nor the two-word forms above: "patientIdentificationNumber" and
		// "medicalRecordNumber" are one token each, so only a three-word keyword matches them.
		"patient identification number", "medical record number",
	}
	for _, kw := range mrnKW {
		// containsLabel, so the camelCase spellings an EHR export writes are recognised:
		// "patientId", "recordNumber", "chartNumber", "admissionNumber". This flag only ever
		// admits a finding — it boosts confidence and it CANCELS the soft non-medical
		// suppressor — so widening it cannot suppress anything.
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

func (v *Validator) hasInsuranceContext(lowerLine string) bool {
	insKW := []string{
		"insurance", "member id", "member number", "subscriber",
		"policy number", "group number", "health plan", "enrollee",
		"covered", "copay", "deductible", "claims",
		// Long-form spellings of the same card/EDI field labels. Keywords match
		// whole tokens, so the abbreviated entries above do not cover them.
		// Deliberately excludes "certificate number" and "policy
		// identification": both are common in crypto (X.509) and IAM/Terraform
		// contexts, where they produced false positives on build IDs and key
		// material.
		"member identification", "subscriber identification", "policyholder",
		// Pharmacy-benefit card fields printed alongside the member ID on
		// insurance cards (RxBIN / RxPCN / RxGRP).
		"rxbin", "rxpcn", "rxgrp", "rx bin", "rx group",
	}
	for _, kw := range insKW {
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

func (v *Validator) hasInsuranceKeyword(lowerLine string) bool {
	strongKW := []string{
		"member id", "member number", "subscriber id", "policy number",
		"insurance id", "group number", "enrollee id",
		// Long forms of the same labels. This list also gates the
		// all-uppercase-ID shape check in looksLikeNonInsuranceIDShape, so a
		// card-style ID ("W1234567801") beside a long-form label was dropped
		// outright rather than merely scored low. Kept narrow on purpose:
		// "certificate number" and a bare "policy identification" also name
		// X.509 and IAM objects, so they are not included.
		"member identification", "subscriber identification",
		"enrollee identification", "policyholder id",
	}
	for _, kw := range strongKW {
		if containsLabel(lowerLine, kw) {
			return true
		}
	}
	return false
}

// looksLikeNonMedicalNumber checks if a digit sequence is likely not an MRN.
// nonMedicalHardKeywordPresent reports whether the line names a different NUMBER
// TYPE (phone/SSN/zip/postal/fax/extension) — a bare 6-10 digit run beside these
// is overwhelmingly that, not an MRN, so it suppresses unconditionally.
// Line-global — hoisted into medicalLineContext (was scanned per match).
func (v *Validator) nonMedicalHardKeywordPresent(lowerLine string) bool {
	for _, kw := range []string{
		"phone", "ssn", "zip", "postal", "fax", "extension",
	} {
		if containsKeyword(lowerLine, kw) {
			return true
		}
	}
	return false
}

// nonMedicalSoftKeywordPresent reports whether the line carries an identifier
// LABEL (account/order/invoice/tracking/serial) that commonly sits beside a real
// MRN in hospital records. It suppresses only when no strong MRN keyword is
// present (see evaluateMRN), so "Patient account number: 1234567" is not dropped.
// Line-global — hoisted into medicalLineContext (was scanned per match).
func (v *Validator) nonMedicalSoftKeywordPresent(lowerLine string) bool {
	for _, kw := range []string{
		"account", "order", "invoice", "tracking", "serial",
	} {
		if containsKeyword(lowerLine, kw) {
			return true
		}
	}
	return false
}

// looksLikeNonMedicalNumberShape is the match-only (no line scan) half of the
// old looksLikeNonMedicalNumber: length-based SSN/phone/year heuristics.
func (v *Validator) looksLikeNonMedicalNumberShape(match string) bool {
	// Skip 4-digit years embedded in longer text
	if len(match) == 4 {
		// Bare 4-digit matches shouldn't reach here (regex requires 6+)
		return true
	}
	// Skip if the match is exactly 9 digits (likely SSN) or 10 digits starting
	// with 1 (likely phone number)
	if len(match) == 9 {
		return true // Likely an SSN
	}
	if len(match) == 10 && match[0] == '1' {
		return true // Likely a phone number with leading 1
	}
	return false
}

// looksLikeNonInsuranceID checks if an alphanumeric string is likely not an insurance ID.
// nonInsuranceKeywordPresent reports whether the line carries a keyword that
// makes an alphanumeric token more likely a non-insurance identifier.
// Line-global — hoisted into medicalLineContext (was scanned per match).
// nonInsuranceKeywordPresent reports whether the line names a different NUMBER
// TYPE, which a member-ID-shaped value is far likelier to be. These always
// suppress, the same tier as nonMedicalHardKeywordPresent for MRN.
func (v *Validator) nonInsuranceKeywordPresent(lowerLine string) bool {
	for _, kw := range []string{
		"phone", "ssn", "serial", "model", "version", "ip address",
	} {
		if containsKeyword(lowerLine, kw) {
			return true
		}
	}
	return false
}

// nonInsuranceSoftKeywordPresent reports whether the line carries an identifier
// LABEL that commonly sits BESIDE a real member ID rather than describing it.
//
// These four were previously in the hard list above, which made them delete a
// member ID even when the line also carried an explicit insurance label. That is
// wrong on the same grounds evaluateMRN already documents for its own soft tier:
// "account", "order", "invoice" and "tracking" are the definitional content of a
// claim form, an EOB and a remittance advice, so they co-occur with a real member
// ID constantly. "Subscriber member id W1234567801; patient account 88213 has a
// zero balance" reported nothing, while the same line without the word "account"
// reported a finding.
//
// A dropped finding is never handed to the redactor, and a file that yields no
// findings has no redacted output written at all, so the member ID stayed in
// cleartext.
//
// Split rather than deleted: with NO insurance keyword on the line these words
// are still the best available signal that a mixed alphanumeric token is an order
// number rather than a member ID, so they keep suppressing in that case. This
// mirrors the hard/soft split evaluateMRN has carried for a while; the insurance
// path simply never adopted it.
func (v *Validator) nonInsuranceSoftKeywordPresent(lowerLine string) bool {
	for _, kw := range []string{
		"account", "order", "invoice", "tracking",
	} {
		if containsKeyword(lowerLine, kw) {
			return true
		}
	}
	return false
}

// looksLikeNonInsuranceIDShape is the match-only (no line scan) half of the
// old looksLikeNonInsuranceID: hex/UUID/tech-code shape heuristics. insKeyword
// is the hoisted lc.insKeyword (the one line-dependent input this half needs).
func (v *Validator) looksLikeNonInsuranceIDShape(match string, insKeyword bool) bool {
	lower := strings.ToLower(match)

	// Skip if it looks like a hex string (all hex chars) — hashes, commit SHAs
	// and hex blobs in source and logs. This used to fire unconditionally, which
	// dropped a whole shape of real member ID silently: IDs are commonly a
	// letter prefix plus digits, and for a single leading letter 6 of 26 fall in
	// A-F, so "member id: E1122334455" produced no finding at all and therefore
	// also passed --enable-redaction in cleartext with exit code 0.
	//
	// The keyword alone is NOT enough to lift it, because a hash genuinely does
	// appear beside a member-id label ("Member id verification: <md5>" —
	// TestAdversarial_InsuranceID_HexHash). Casing is what separates the two:
	// hex digests are conventionally printed all-lowercase (git SHAs, sha256sum,
	// HTTP etags), while an ID printed on an insurance card is not. So an
	// all-lowercase hex run stays suppressed no matter what the line says, and
	// only a hex run carrying an uppercase letter defers to the keyword.
	//
	// KNOWN RESIDUAL, accepted: an UPPERCASE 8-20 char hex blob on a line with a
	// strong insurance label now matches ("member id: 0A1B2C3D4E5F6789"). That is
	// the intended direction of the trade — uppercase beside "member id:" reads
	// as a card ID far more than as a digest — and it is bounded, because the
	// same blob without an insurance label is still dropped. Measured against 300
	// real commit SHAs and 60 label-prefixed full SHAs: zero new false positives,
	// since git prints lowercase and a 40-char SHA is outside reInsuranceID's
	// 8-20 range anyway.
	if isHexString(lower) && (!insKeyword || !hasUpper(match)) {
		return true
	}
	// Skip if it has a "0x" hex prefix. Unconditional on purpose: "0x..." is
	// not a plausible member ID, so no keyword should rescue it.
	if strings.HasPrefix(lower, "0x") && isHexString(lower[2:]) {
		return true
	}
	// NOTE: a UUID-component check for len 8/12/16 used to sit here. Its only
	// condition beyond the length was isHexString(lower), which the gate above
	// had already tested unconditionally, so it could never fire — and once
	// that gate became keyword-deferred it would have come alive and re-dropped
	// exactly the 8/12/16-character labeled hex IDs this fix recovers (measured:
	// "ABCDEF123456" beside "member id:"). Removed rather than given the same
	// !insKeyword guard, which would only restore it to being unreachable.
	//
	// Skip common tech identifiers (all uppercase + digits) unless a strong
	// insurance keyword is present on the line.
	if isAllUpperOrDigit(match) && !insKeyword {
		return true
	}
	return false
}

// --- Checksum functions ---

// npiLuhnValid validates an NPI number using the Luhn algorithm with the
// "80840" prefix as specified by CMS (the NPI check digit is computed over
// the 10-digit NPI prefixed with "80840" to form a 15-digit number).
func npiLuhnValid(npi string) bool {
	if len(npi) != 10 {
		return false
	}
	// Prefix "80840" + NPI gives a 15-digit number that must pass standard Luhn
	full := "80840" + npi
	return luhnValid(full)
}

// luhnValid validates a numeric string using the standard Luhn algorithm.
func luhnValid(s string) bool {
	if len(s) == 0 {
		return false
	}
	var sum int
	double := false
	for i := len(s) - 1; i >= 0; i-- {
		d := int(s[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// deaChecksumValid validates a DEA number checksum.
// DEA format: a registrant letter, a letter or '9', then 7 digits.
// Checksum: (d1+d3+d5) + 2*(d2+d4+d6) -> last digit of sum = d7
//
// It validates the FORMAT and the check digit only. Whether a valid value may be reported on its
// own is classifyDEA's decision.
func deaChecksumValid(dea string) bool {
	if len(dea) != 9 {
		return false
	}
	// First char must be a registrant type, in either case.
	if strings.IndexByte(deaRegistrantLetters, upperASCII(dea[0])) < 0 {
		return false
	}
	// Second char is the registrant's last-name initial, or '9' for a business address.
	second := dea[1]
	if !((second >= 'A' && second <= 'Z') || (second >= 'a' && second <= 'z') || second == '9') {
		return false
	}
	// Remaining 7 must be digits
	digits := make([]int, 7)
	for i := 0; i < 7; i++ {
		c := dea[i+2]
		if c < '0' || c > '9' {
			return false
		}
		digits[i] = int(c - '0')
	}

	sum := (digits[0] + digits[2] + digits[4]) + 2*(digits[1]+digits[3]+digits[5])
	return sum%10 == digits[6]
}

// --- Utility functions ---

func hasLettersAndDigits(s string) bool {
	hasLetter := false
	hasDigit := false
	for _, c := range s {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			hasLetter = true
		}
		if c >= '0' && c <= '9' {
			hasDigit = true
		}
		if hasLetter && hasDigit {
			return true
		}
	}
	return false
}

func isHexString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// hasUpper reports whether s contains at least one A-Z. It distinguishes a
// card-printed identifier from a hex digest, which is conventionally lowercase.
func hasUpper(s string) bool {
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

// hasLowerASCII reports whether s contains at least one a-z.
func hasLowerASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			return true
		}
	}
	return false
}

// upperASCII uppercases one ASCII letter and returns any other byte unchanged.
func upperASCII(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

func isAllUpperOrDigit(s string) bool {
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func clamp(confidence float64) float64 {
	if confidence > 100 {
		return 100
	}
	if confidence < 0 {
		return 0
	}
	return confidence
}

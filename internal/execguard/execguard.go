// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package execguard provides the single dispatch chokepoint through which every
// validator invocation should pass. It exists to close two structural gaps
// identified in the v2 architecture audit (see docs/proposals/V2_ARCHITECTURE.md):
//
//   - Gap 1.3 — a panic inside a validator goroutine crashes the entire process,
//     because Go panics do not cross goroutine boundaries and the only recover()
//     lives on a different (worker) goroutine. SafeRun recovers at the boundary
//     where untrusted/complex validator code is actually invoked and converts the
//     panic into a NON-retryable error, so the surrounding resilience retry
//     wrapper does not re-run a deterministically-panicking validator.
//
//   - Gap 1.1 — the detector.Validator interface takes no context.Context, so a
//     running validator cannot observe cancellation or a deadline. execguard
//     introduces the OPTIONAL ContextAwareValidator extension interface: a
//     validator that implements ValidateContentCtx is handed the context and can
//     poll it; validators that do not are invoked exactly as before. This is the
//     additive, behavior-preserving seam that Phase 3 builds on to make residual
//     O(n^2) hot paths interruptible.
//
// Phase 1 deliberately does NOT change the detector.Validator interface itself
// (that would be a source-breaking change for the ~13 validators and any external
// implementers). The optional interface + helper is a zero-breakage shim that can
// be adopted incrementally.
package execguard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sort"
	"unicode/utf8"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/resilience"
	"github.com/awslabs/ferret-scan/v2/internal/textnorm"
	"strconv"
	"strings"
)

// ErrMatchBudgetExceeded is returned (alongside the truncated, capped matches) by
// ValidateContent when a validator emits more matches than its ValidatorBudget
// MatchLimit allows. Callers can errors.Is-check it to record incomplete coverage
// (see internal/core/scanner.go). It is distinct from context errors: a match-cap
// hit is not a deadline/cancellation.
var ErrMatchBudgetExceeded = errors.New("validator match budget exceeded")

// ErrContentTooLarge is returned by a validator that DECLINED to scan its input because the
// content exceeded a size the validator will not process. It belongs to the same family as
// ErrMatchBudgetExceeded: a guard fired, so the result is partial and must be disclosed, while
// whatever the validator did find is genuine.
//
// Returning an error rather than an empty slice is the whole point. `return nil, nil` is
// indistinguishable from "scanned it, found nothing", so a caller cannot tell coverage was lost:
// cloudresources refused anything over 5MB that way, and a real AWS ARN on line 1 of a 6MB file
// was reported as a clean, complete scan — files_processed=1, no files_not_examined, exit 0 (#414).
// 5MB is small for the file types that carry infrastructure identifiers: Terraform plans,
// CloudTrail exports, build logs, support bundles.
//
// The cap itself is legitimate — this validator has a measured DoS history — so the fix is to
// DISCLOSE the refusal, not to remove the bound.
var ErrContentTooLarge = errors.New("validator declined oversize content")

// ErrValidatorPanicked is returned by SafeRun when a validator panicked and the panic was
// recovered. It belongs to the same family as ErrMatchBudgetExceeded and ErrContentTooLarge for
// exactly the reason stated there, only more so: a panicking validator returns ZERO matches for the
// WHOLE file, so if the panic is not disclosed the output is indistinguishable from "scanned it,
// found nothing".
//
// It was not disclosed. Recovering the panic is right — one bad validator must not kill a scan — but
// the recovered error's only consumer was a --debug log line, gated behind an observer that is nil
// unless --debug is passed. Measured at HEAD before this change, on a file containing a VIN plus a
// run of U+212A KELVIN SIGN (#656): 0 findings, exit 0, `--fail-on-incomplete` ALSO exit 0, SARIF
// with zero toolExecutionNotifications, and a stats block reading files_processed 1, files_skipped 0,
// total_findings 0. The tool affirmatively reported a clean, complete scan of a file it had abandoned.
//
// Because only reported findings reach the redactor, that is a redaction bypass an attacker triggers
// with one character class, and the silence is the part that makes it dangerous: a crash would have
// been noticed the first time.
//
// This is a DISCLOSURE fix, deliberately independent of any individual panic's cause. The specific
// indexing bug behind #656 is fixed too (see internal/bytefold), but a bug class cannot be closed by
// enumerating its instances — the NEXT panic, from a nil map or a slice bound nobody has thought of,
// now reaches the same channel without anyone having to predict it.
var ErrValidatorPanicked = errors.New("validator panicked")

// IsCoverageCutShort reports whether err means a validator GUARD fired rather than a validator
// failing: the scan completed, the result is partial, and whatever was found is genuine.
//
// This exists because the same family was enumerated in FOUR places — parallel.partialMatchesSurvive,
// validators.firstBudgetError, the dual-path bridge's match-preservation branch, and core.ScanContent
// — and adding a member meant finding all four. Missing one is silent: ErrContentTooLarge was
// returned correctly by cloudresources, recorded by the bridge, and then dropped by
// firstBudgetError, so the refusal was logged and never disclosed (#414). One predicate cannot
// drift out of step with itself.
//
// Callers that need to distinguish WHICH guard fired (to word a message) still switch on the
// specific sentinel; this answers only "was coverage cut short".
func IsCoverageCutShort(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrMatchBudgetExceeded) ||
		errors.Is(err, ErrContentTooLarge) ||
		errors.Is(err, ErrValidatorPanicked)
}

// ContextAwareValidator is an OPTIONAL extension of detector.Validator. A
// validator that implements it receives the active context and is expected to
// poll ctx.Err() at loop/match boundaries so it can abort promptly on deadline
// or cancellation. Validators that do not implement it keep their current
// behavior and are invoked through the legacy ValidateContent method.
type ContextAwareValidator interface {
	ValidateContentCtx(ctx context.Context, content, originalPath string) ([]detector.Match, error)
}

// SafeRun executes fn under panic recovery and best-effort boundary
// cancellation. It is the primitive both fan-out sites use.
//
// Semantics:
//   - If ctx is already cancelled/expired when SafeRun is entered, fn is NOT
//     invoked and ctx.Err() is returned. (A validator already in flight cannot
//     be interrupted in Phase 1 — see package doc — but new work is not started.)
//   - If fn panics, the panic is recovered and returned as a NON-retryable
//     resilience error. matches is reset to nil so a partial slice produced
//     before the panic is never surfaced as if it were complete.
//
// Note on no-payload-bytes: the recovered value is interpolated into the error
// message. Runtime panics (nil map, index out of range, etc.) carry no payload
// content; a validator that explicitly panic()s with matched bytes would be the
// only way payload could reach this message, which no current validator does.
// Callers already gate validator-error logging behind --debug.
func SafeRun(ctx context.Context, name string, fn func() ([]detector.Match, error)) (matches []detector.Match, err error) {
	defer func() {
		if r := recover(); r != nil {
			matches = nil
			// Non-retryable: a deterministic panic will panic again on retry,
			// so re-running it only amplifies the failure. NewPermanentError
			// produces a *resilience.ClassifiedError that ClassifyError returns
			// verbatim (Retryable=false), bypassing string-based reclassification.
			// The sentinel goes in the CAUSE slot, not the message, so
			// errors.Is traverses to it via ClassifiedError.Unwrap. Matching on
			// the message text would work today and break the first time anyone
			// reworded it.
			err = resilience.NewPermanentError(
				fmt.Sprintf("validator %q panicked: %v", name, r), ErrValidatorPanicked)
		}
	}()

	if ctx != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
	}

	return fn()
}

// ValidateContent dispatches a single validator's content validation through the
// chokepoint: it prefers the context-aware method when the validator implements
// ContextAwareValidator, otherwise it calls the legacy ValidateContent. Either
// way the call is wrapped by SafeRun (panic recovery + boundary cancellation).
//
// The normalized second pass re-runs the validator over the whole normalized document. A caller that
// dispatches several validators over one document uses ValidateDocument, which shares that work and can
// scope the pass to the lines the normalization changed.
func ValidateContent(ctx context.Context, name string, v detector.Validator, content, originalPath string) ([]detector.Match, error) {
	return ValidateDocument(ctx, name, v, NewDocument(content), originalPath, nil)
}

// ValidateDocument is ValidateContent over doc's content, with the normalized second pass scoped by
// reach. A nil reach re-runs the validator over the whole normalized document, exactly as
// ValidateContent does. A non-nil reach re-runs it over a copy of the normalized document holding only
// the lines the normalization changed, each widened by the reach, and, in a table, the header and the
// rows tabular.Analyze samples; see LineReach for what a validator must satisfy to be given one, and
// normalizedPassMatches for what is kept.
func ValidateDocument(ctx context.Context, name string, v detector.Validator, doc *Document, originalPath string, reach *LineReach) ([]detector.Match, error) {
	content := doc.content
	b := budgetFor(ctx, name)

	// Per-validator TIME budget: derive a child deadline tighter than the parent
	// (per-file/job) deadline. context.WithTimeout never extends a parent deadline,
	// so the tighter of {parent, TimeLimit} always wins. The derived ctx is the one
	// handed to a ContextAwareValidator, which polls it via LineLoopCancelled — so
	// a runaway validator self-terminates at its own budget. Disabled (<=0) leaves
	// ctx untouched: byte-identical to the no-budget path.
	if b.TimeLimit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, b.TimeLimit)
		defer cancel()
	}

	matches, err := SafeRun(ctx, name, func() ([]detector.Match, error) {
		if cav, ok := v.(ContextAwareValidator); ok {
			return cav.ValidateContentCtx(ctx, content, originalPath)
		}
		return v.ValidateContent(content, originalPath)
	})

	// SECOND PASS over a canonicalised copy, for the characters ordinary software substitutes.
	//
	// RE2 makes \d and \s ASCII-only, so every structured pattern in this repository is anchored on
	// ASCII while a word processor, a PDF extractor or an HTML paste routinely produces something
	// else. Measured at HEAD, 61 of 80 combinations of 8 structured types and 10 substitutions lost
	// the finding entirely — an SSN typed into Word and touched by autocorrect reported clean (#671).
	//
	// ADDITIVE, never a replacement. The first pass above is untouched, so no existing finding moves
	// and ASCII content behaves byte-identically. This only adds matches the ASCII patterns could not
	// see, and each one is verified against the original bytes before it is trusted — see
	// normalizedPassMatches.
	//
	// Gated on the content containing such a character NEXT TO A DIGIT, not merely containing one.
	// The broader gate was measured and rejected: 833 of 1,497 real documents contain a normalizable
	// character — almost always an en dash or a non-breaking space in prose — so gating on that alone
	// ran every validator twice on 55% of the corpus for +59% wall clock and 8 findings. See
	// textnorm.HasNormalizableNearDigit for the measurement and the reasoning. The gate is still per
	// document; with a reach the pass re-runs only the lines the normalization changed (#1114), so one
	// en dash on one line no longer re-runs the validator over the whole file.
	//
	// Placed BEFORE the match budget below so the cap applies to the union rather than to the first
	// pass alone: a budget that counted only one pass would let the total exceed it.
	if err == nil && doc.triggered() {
		// A match the pass could place on no bytes of its line is dropped, as it always was: after the
		// placement every occurrence of a matched text maps back to bytes that fold to it, so what is
		// left is a text no line holds, a summary a validator renders (see placeSecondPass).
		second, _ := normalizedPassMatches(ctx, name, v, doc, originalPath, matches, reach)
		matches = append(matches, second...)
	}

	// Per-validator MATCH budget: cap only a SUCCESSFUL result. Never truncate a
	// partial slice returned alongside an error (e.g. ctx.Err() from a timed-out
	// scan) — that path already carries its own incompleteness meaning, and
	// dropping matches a timed-out scan did find would double-signal. When the
	// count is at/under the cap (or the cap is disabled), matches is returned
	// completely unmutated: byte-identical to the no-budget path.
	if err == nil {
		matches, err = CapMatches(name, b, matches)
	}
	return matches, err
}

// normalizedPassMatches runs the validator over a canonicalised copy of content and returns the
// matches the ASCII pass could not see, each carrying the ORIGINAL bytes.
//
// # Why the reported text must be the original
//
// Redaction is text-based: internal/redactors/plaintext locates a finding with
// strings.Index(text, match.Text) and asserts actualText == match.Text before writing. A match
// reported with normalized text would therefore not be found in the file, and this detection fix
// would become a redaction failure — values reported and then left in cleartext, which is the one
// outcome the sink rule forbids. So every match from the normalized copy is translated back through
// textnorm's offset table and re-sliced from the original line.
//
// # The verification gate
//
// A mapping that is subtly wrong is worse than a missing finding: it would mask the wrong bytes and
// leave the value in place. So each recovered span is checked — folding the original substring must
// reproduce exactly what the validator matched — and a match that fails is DROPPED rather than
// reported. That trades a finding for never redacting the wrong bytes, and the drop is silent only in
// the sense that the value was already invisible before this pass existed.
//
// # The line scope
//
// With a reach, the validator is handed the scoped copy instead of the whole normalized document: only
// the lines inside the scope, in document order, and each match's LineNumber is mapped back to the
// document line before anything else reads it. Only matches on covered lines are kept, those whose whole
// reach lies inside the scope, because there the validator read exactly what it reads in the whole
// normalized document. Every finding the whole-document pass can add lies on a covered line (see
// LineReach.width), so the scoped pass reports the same findings; a match on an uncovered line read a
// neighbour from across a gap in the copy and would not be one.
func normalizedPassMatches(
	ctx context.Context,
	name string,
	v detector.Validator,
	doc *Document,
	originalPath string,
	first []detector.Match,
	reach *LineReach,
) (placed, unplaced []detector.Match) {
	input, ok := doc.secondPassInput(reach)
	if !ok {
		return nil, nil
	}

	found, err := SafeRun(ctx, name, func() ([]detector.Match, error) {
		if cav, ok := v.(ContextAwareValidator); ok {
			return cav.ValidateContentCtx(ctx, input.text, originalPath)
		}
		return v.ValidateContent(input.text, originalPath)
	})
	if err != nil || len(found) == 0 {
		// A failure in the ADDITIVE pass must not fail the scan: the first pass already succeeded,
		// and its findings are what the caller is entitled to. The incompleteness of this pass is
		// bounded by what it could have added, which is nothing the ASCII patterns would have found.
		return nil, nil
	}

	return placeSecondPass(found, first, doc.origLines, doc.normLines, input)
}

// placeSecondPass turns the matches of the normalized pass into findings on the original bytes, in
// the validator's order.
//
// # Which copy the validator matched
//
// A line can hold a match's text more than once on the normalized line: the same value written twice,
// once in ASCII and once with a character the normalization folds, or the value's digits inside a
// longer token the validator rejected (#1241). Each copy is an occurrence of the text on the
// normalized line and maps back to its own original bytes, so a match is placed on one occurrence:
//
//   - the one its validator states, when the match carries a producer column that names its text on
//     the normalized line (detector.AtLineOffset, #1206);
//   - otherwise the one the walk chooses. The walk prefers, in this order, an occurrence no word byte
//     abuts on the normalized line (a structured check rejects a value glued to a letter, a digit or
//     '_'), one a first-pass finding of the same type already holds (the validator matching again
//     what it found in ASCII), one whose bytes the normalization changed (the copy only this pass can
//     read), and then the leftmost. The occurrences it chooses are handed to the matches left to
//     right, the order a validator reports them in.
//
// Taking the first occurrence of the text, as this pass did before, placed the second spelling of a
// value on the bytes of the first, and placed a value written after a rejected copy of its digits on
// the rejected copy: redaction then masked part of a token the validator had rejected and left the
// value it matched in cleartext.
//
// # When a match is a duplicate
//
// A placed match is a duplicate only when a first-pass finding of the same type is on the same bytes.
// Two spellings of a value fold to the same text, so keying on the folded text, as this pass did
// before, dropped the second spelling as already reported while no finding held its bytes.
//
// # A spelling the validator did not return
//
// Some checks report a value once per line: PHONE drops a number whose digits it already reported on
// the line. On a line holding two spellings of one number the pass then returns one match, placed on
// one of them, and the other is reported nowhere. Redaction masks a reported value wherever its bytes
// occur, and a spelling with other bytes is not found that way, so it would stay in cleartext. Each
// spelling of a value the pass returned on a line is therefore reported once, as a copy of that match
// at its own position, when the normalization changed its bytes, no word byte abuts it and no finding
// of the type on the line already names those bytes. A copy glued to another token is left as the
// validator left it.
//
// # A match no bytes of its line hold
//
// The second result holds the matches whose text occurs nowhere on their normalized line, so no
// bytes of the line can be reported for them: a summary a validator renders rather than cuts from the
// line, such as an INTELLECTUAL_PROPERTY notice bounded to "[+N more matches on line]" whose count
// differs from the first pass's. They are dropped, as this pass has always dropped them; the ones whose
// folded text the first pass reported on the line are duplicates, as this pass has always treated them,
// and are not returned. In valid UTF-8 a spelling of a value cannot end up here, since every occurrence
// of a matched text maps back through the offset table to bytes that fold to it. Content holding
// invalid UTF-8 can put one here: see gate 1 in placeGroup.
func placeSecondPass(found, first []detector.Match, origLines, normLines []string, input *scopedCopy) (placed, unplaced []detector.Match) {
	// The matches of each document line, in the validator's order, kept only on the lines whose
	// findings count.
	byLine := make(map[int][]int)
	var lines []int
	for i := range found {
		m := &found[i]
		line, held := input.documentLine(m.LineNumber)
		if !held {
			continue
		}
		m.LineNumber = line

		// LineNumber is 1-based. Normalization replaces runes and drops zero-width ones; it never
		// touches a newline, so the two slices have the same length and a line number means the same
		// thing in both.
		idx := line - 1
		if idx < 0 || idx >= len(origLines) || idx >= len(normLines) {
			continue
		}
		if input.covered != nil && !input.covered[idx] {
			continue
		}

		// GATE 2 — PRECISION: the value must not be ordinary prose.
		//
		// Canonicalising dashes and spaces creates spurious STRUCTURE in running text. Measured over
		// 1,497 real documents, the pass without this gate added 28 findings of which about 26 were
		// false positives, every one from a validator that reads a dash as a separator rather than as
		// punctuation:
		//
		//	RECOVERY_CODES  "long-term", "avail<HYPHEN>able", "MACsec<NBHYPHEN>encrypted", "endpoints<EMDASH>..."
		//	PERSON_NAME     "Flushing Meadows<ENDASH>Corona" — a park, an already-known FP class
		//
		// The test is a property of the VALUE, not a list of validators: a hand-maintained opt-in list
		// would have been incomplete on day one and would not cover a validator added later.
		//
		// An earlier version required two ASCII digits, which was measurably WRONG: it cut the false
		// positives to 7 but also dropped an AWS access key written with fullwidth digits, because
		// AKIAIOSFODNN7EXAMPLE contains exactly one digit. A secret is not prose, and a gate that
		// cannot tell those apart is the wrong gate. isProse asks the question directly.
		//
		// An empty text names no bytes, and was dropped by the span check before this gate.
		if m.Text == "" || isProse(m.Text) {
			continue
		}
		if _, ok := byLine[idx]; !ok {
			lines = append(lines, idx)
		}
		byLine[idx] = append(byLine[idx], i)
	}
	if len(lines) == 0 {
		return nil, nil
	}

	p := &secondPassPlacer{
		found:  found,
		first:  first,
		placed: make([]bool, len(found)),
		extras: make([][]detector.Match, len(found)),
	}
	for _, idx := range lines {
		p.placeLine(origLines[idx], normLines[idx], idx+1, byLine[idx])
	}

	for i := range found {
		if p.placed[i] {
			placed = append(placed, found[i])
		}
		placed = append(placed, p.extras[i]...)
	}
	return placed, p.unplaced
}

// secondPassPlacer holds what placeSecondPass works from: the matches of both passes and, for each
// match of the normalized pass, whether it is reported and the copies reported after it.
type secondPassPlacer struct {
	found, first []detector.Match
	placed       []bool
	extras       [][]detector.Match
	// unplaced are the matches no bytes of their line hold (see placeSecondPass).
	unplaced []detector.Match

	// firstByLine indexes first by document line, and firstFolded holds the folded text of each
	// first-pass match; both are built on first use.
	firstByLine map[int][]int
	firstFolded []string
	// firstKeys is the folded-text key of every first-pass match, for a match no bytes of its line
	// can hold (see placeGroup); built on first use.
	firstKeys map[string]struct{}
}

// occurrence is one copy of a match's text on the normalized line and the original bytes it maps to.
type occurrence struct {
	norm  int // start on the normalized line
	start int // the original bytes reported for it: [start, end)
	end   int
	// coreEnd is end without the characters the normalization drops that trail the value (a zero-width
	// space after it): the bytes a first-pass finding of the same value holds.
	coreEnd int
	usable  bool // the original bytes fold back to exactly the matched text (gate 1)
	glued   bool // a word byte abuts it on the normalized line, where the validator read it
	changed bool // the normalization changed its bytes, so only this pass can read them as the text
	covered bool // a first-pass finding of the same type is on these bytes
	claimed bool // a match of this pass is placed on it
}

// placeLine places the matches of one document line, members in the validator's order.
func (p *secondPassPlacer) placeLine(origLine, normLine string, line int, members []int) {
	_, offsets := textnorm.Normalize(origLine)

	// Groups of matches with one type and one text, in the order they first appear.
	type groupKey struct{ typ, text string }
	groups := make(map[groupKey][]int)
	var order []groupKey
	for _, i := range members {
		k := groupKey{p.found[i].Type, p.found[i].Text}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}
	texts := make([]string, 0, len(order))
	seenText := make(map[string]bool, len(order))
	for _, k := range order {
		if !seenText[k.text] {
			seenText[k.text] = true
			texts = append(texts, k.text)
		}
	}
	occ := occurrencesOf(normLine, texts)

	// What each type already reports on the line, by bytes: the first pass, then every match and copy
	// placed below.
	firstHere := p.firstOn(line)
	reported := make(map[string]map[string]bool)
	for _, fi := range firstHere {
		f := &p.first[fi]
		if reported[f.Type] == nil {
			reported[f.Type] = make(map[string]bool)
		}
		reported[f.Type][f.Text] = true
	}

	for _, k := range order {
		if reported[k.typ] == nil {
			reported[k.typ] = make(map[string]bool)
		}
		p.placeGroup(k.typ, k.text, groups[k], origLine, normLine, offsets, occ[k.text], firstHere, reported[k.typ])
	}
}

// placeGroup places the matches of one type with text on one line (see placeSecondPass).
func (p *secondPassPlacer) placeGroup(typ, text string, members []int, origLine, normLine string, offsets, starts, firstHere []int, reported map[string]bool) {
	occs := make([]occurrence, len(starts))
	byNorm := make(map[int]int, len(starts))
	byStart := make(map[int]int, len(starts))
	usable := 0
	for k, at := range starts {
		o := &occs[k]
		o.norm = at
		o.start, o.end = textnorm.OrigSpan(offsets, at, at+len(text))
		o.coreEnd = coreEnd(origLine, offsets, at+len(text), o.end)
		// GATE 1 — CORRECTNESS: the original bytes must fold to exactly what the validator matched. In
		// valid UTF-8 the gate cannot fail: the offset table maps every copy to bytes that fold to it.
		// Invalid UTF-8 can fail it, and the entries differ (#1255): pkg/scan.ScanText hands it over as it
		// is, pkg/redact replaces each run of invalid bytes with U+FFFD, and the CLI reads a text file or
		// standard input that is not valid UTF-8 as a single-byte encoding, unless its invalid bytes are
		// all in its last three bytes, which become U+FFFD. The document's normalization writes U+FFFD for
		// each invalid byte, while textnorm.Normalize and Fold return a line or value with nothing to change
		// as it is, so a copy after the byte maps to shifted bytes and a copy holding it does not fold
		// back. Either is dropped, as on main, and a value only this pass reads is reported nowhere (#1255).
		// TestAnInvalidByteBeforeAValueDoesNotShiftItsFinding pins the first case.
		o.usable = o.start >= 0 && o.end <= len(origLine) && o.start < o.coreEnd && o.coreEnd <= o.end &&
			textnorm.Fold(origLine[o.start:o.end]) == text
		if !o.usable {
			continue
		}
		usable++
		o.glued = gluedAt(normLine, at, at+len(text))
		o.changed = origLine[o.start:o.coreEnd] != text
		byNorm[at] = k
		byStart[o.start] = k
	}

	p.markCovered(typ, text, occs, byStart, origLine, firstHere)

	// Matches whose validator states their copy take it; the rest are handed copies by the walk.
	var walk []int
	for _, mi := range members {
		if at, ok := statedOffset(&p.found[mi], normLine); ok {
			if k, ok := byNorm[at]; ok {
				if !occs[k].claimed {
					occs[k].claimed = true
					p.place(mi, &occs[k], origLine, true, reported)
				}
				continue // a second match on the same copy is the same finding
			}
		}
		walk = append(walk, mi)
	}

	free := make([]int, 0, len(occs))
	for k := range occs {
		if occs[k].usable && !occs[k].claimed {
			free = append(free, k)
		}
	}
	sort.SliceStable(free, func(a, b int) bool { return walkBefore(&occs[free[a]], &occs[free[b]]) })
	n := min(len(walk), len(free))
	chosen := append([]int(nil), free[:n]...)
	sort.Ints(chosen) // occurrences are in line order, so this hands them out left to right
	for j, k := range chosen {
		occs[k].claimed = true
		p.place(walk[j], &occs[k], origLine, false, reported)
	}

	// More matches than copies of the text: every copy is placed, so the rest are duplicates. With no
	// copy at all, the match names no bytes of its line (a summary a validator renders rather than
	// cuts from the line). It is a duplicate when the first pass reported the same folded text on the
	// line, as this pass has always ruled; otherwise it is reported nowhere, and returned as unplaced.
	if usable == 0 {
		for _, mi := range walk[n:] {
			m := &p.found[mi]
			if !p.firstReported(m.Type, m.LineNumber, m.Text) {
				p.unplaced = append(p.unplaced, *m)
			}
		}
	}

	// Each spelling of the value the normalization changed that no finding names yet, once.
	tmpl := p.found[members[0]]
	last := members[len(members)-1]
	for k := range occs {
		o := &occs[k]
		if !o.usable || o.claimed || o.covered || o.glued || !o.changed {
			continue
		}
		spelling := origLine[o.start:o.end]
		if reported[spelling] {
			continue
		}
		reported[spelling] = true
		c := tmpl
		c.Text = spelling
		at := detector.LineContext(normLine, o.norm, o.norm+len(text))
		c.Context.BeforeText, c.Context.AfterText = at.BeforeText, at.AfterText
		c.Context.FullLine = origLine
		c.StartColumn, c.EndColumn = 0, 0
		c.Metadata = maps.Clone(tmpl.Metadata)
		p.extras[last] = append(p.extras[last], c)
	}
}

// place reports match mi on occurrence o, unless a first-pass finding of its type is on those bytes.
func (p *secondPassPlacer) place(mi int, o *occurrence, origLine string, stated bool, reported map[string]bool) {
	if o.covered {
		return // the first pass reported these bytes
	}
	m := &p.found[mi]
	m.Text = origLine[o.start:o.end]
	m.Context.FullLine = origLine
	// Columns are assigned at the scan convergence from the ORIGINAL line; a column computed against
	// the normalized copy would address the wrong bytes, so a stated one is translated to the
	// original line, which names exactly the reported text there. Zero means "no position", so
	// AssignLineColumns searches for the others.
	m.StartColumn, m.EndColumn = 0, 0
	if stated {
		m.StartColumn, m.EndColumn = o.start+1, o.end+1
	}
	p.placed[mi] = true
	reported[m.Text] = true
}

// markCovered marks the occurrences a first-pass finding of typ holds. A finding whose producer column
// names its text on the original line holds the occurrence at that column. Any other is placed on a
// copy of its own bytes, as the column search places it but preferring a copy no word byte abuts on the
// original line, where the first pass read it: the search alone takes the first copy, which is the
// wrong one when an earlier copy is glued to another token (#1206).
func (p *secondPassPlacer) markCovered(typ, text string, occs []occurrence, byStart map[int]int, origLine string, firstHere []int) {
	var unstated []int
	for _, fi := range firstHere {
		f := &p.first[fi]
		if f.Type != typ || p.folded(fi) != text {
			continue
		}
		if at, ok := statedOffset(f, origLine); ok {
			if k, ok := byStart[at]; ok && occs[k].coreEnd == at+len(f.Text) {
				occs[k].covered = true
			}
			continue
		}
		unstated = append(unstated, fi)
	}
	if len(unstated) == 0 {
		return
	}
	byBytes := make(map[string][]int)
	for k := range occs {
		if occs[k].usable && !occs[k].covered {
			b := origLine[occs[k].start:occs[k].coreEnd]
			byBytes[b] = append(byBytes[b], k)
		}
	}
	for _, ks := range byBytes {
		sort.SliceStable(ks, func(a, b int) bool {
			ga := gluedAt(origLine, occs[ks[a]].start, occs[ks[a]].coreEnd)
			gb := gluedAt(origLine, occs[ks[b]].start, occs[ks[b]].coreEnd)
			return !ga && gb
		})
	}
	next := make(map[string]int, len(byBytes))
	for _, fi := range unstated {
		b := p.first[fi].Text
		ks := byBytes[b]
		for next[b] < len(ks) && occs[ks[next[b]]].covered {
			next[b]++
		}
		if next[b] < len(ks) {
			occs[ks[next[b]]].covered = true
			next[b]++
		}
	}
}

// walkBefore orders the copies the walk hands out: see placeSecondPass.
func walkBefore(a, b *occurrence) bool {
	if a.glued != b.glued {
		return !a.glued
	}
	if ra, rb := walkRank(a), walkRank(b); ra != rb {
		return ra < rb
	}
	return a.norm < b.norm
}

// walkRank is the walk's preference among copies that are equally glued or not.
func walkRank(o *occurrence) int {
	switch {
	case o.covered:
		return 0
	case o.changed:
		return 1
	default:
		return 2
	}
}

// firstOn returns the indices of the first-pass matches on document line line.
func (p *secondPassPlacer) firstOn(line int) []int {
	if p.firstByLine == nil {
		p.firstByLine = make(map[int][]int)
		p.firstFolded = make([]string, len(p.first))
		for i := range p.first {
			p.firstByLine[p.first[i].LineNumber] = append(p.firstByLine[p.first[i].LineNumber], i)
		}
	}
	return p.firstByLine[line]
}

// folded returns the folded text of first-pass match fi.
func (p *secondPassPlacer) folded(fi int) string {
	if p.firstFolded[fi] == "" {
		p.firstFolded[fi] = textnorm.Fold(p.first[fi].Text)
	}
	return p.firstFolded[fi]
}

// firstReported reports whether the first pass reported a match of typ whose text folds to text on
// line: the rule this pass applied to every match before it placed matches on bytes.
func (p *secondPassPlacer) firstReported(typ string, line int, text string) bool {
	if p.firstKeys == nil {
		p.firstKeys = make(map[string]struct{}, len(p.first))
		for _, f := range p.first {
			p.firstKeys[matchKey(f.Type, f.LineNumber, textnorm.Fold(f.Text))] = struct{}{}
		}
	}
	_, ok := p.firstKeys[matchKey(typ, line, textnorm.Fold(text))]
	return ok
}

// matchKey identifies a match by type, line and folded text.
func matchKey(typ string, line int, folded string) string {
	return typ + "\x00" + strconv.Itoa(line) + "\x00" + folded
}

// statedOffset returns where the producer column of m says m.Text starts in line, when that column
// names exactly those bytes (detector.AtLineOffset, #1206); ok is false for a match without one.
func statedOffset(m *detector.Match, line string) (int, bool) {
	start, end := m.StartColumn-1, m.EndColumn-1
	if m.StartColumn <= 0 || m.Text == "" || end-start != len(m.Text) || end > len(line) || line[start:end] != m.Text {
		return 0, false
	}
	return start, true
}

// coreEnd returns where the original bytes of a value end without the dropped characters that trail it:
// the end of the original rune behind the value's last normalized byte. normEnd is the value's end on
// the normalized line and end its end on the original line as textnorm.OrigSpan maps it, which takes in
// a zero-width character between the value and the next one.
func coreEnd(origLine string, offsets []int, normEnd, end int) int {
	if offsets == nil || normEnd < 1 || normEnd >= len(offsets) {
		return end
	}
	last := offsets[normEnd-1]
	if last < 0 || last >= len(origLine) {
		return end
	}
	_, size := utf8.DecodeRuneInString(origLine[last:])
	return min(last+size, end)
}

// gluedAt reports whether a word byte abuts the span [start, end) of line on a side where the span's own
// edge byte is a word byte, so that the span is not a whole token there.
func gluedAt(line string, start, end int) bool {
	if start < 0 || end > len(line) || start >= end {
		return false
	}
	return (start > 0 && isWordByte(line[start-1]) && isWordByte(line[start])) ||
		(end < len(line) && isWordByte(line[end]) && isWordByte(line[end-1]))
}

// isWordByte reports whether b can be part of an identifier-like token: an ASCII letter, a digit or '_',
// the same bytes the completeness sweep treats as a token (redactverify).
func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// occurrencesOf returns, for each of texts (distinct, none empty), where it occurs in line: start
// offsets, leftmost first, an occurrence starting inside the previous one skipped.
//
// A line holding many distinct texts is walked once, testing at each byte one candidate per distinct
// text length, instead of once per text: on a dense line of thousands of distinct values one walk per
// text is quadratic. The choice between the two is detector.ResolveLineSpans' cost estimate for the
// same problem. Both give the same answer.
func occurrencesOf(line string, texts []string) map[string][]int {
	occ := make(map[string][]int, len(texts))
	var lengths []int
	seenLen := make(map[int]bool)
	sum := 0
	for _, t := range texts {
		if !seenLen[len(t)] {
			seenLen[len(t)] = true
			lengths = append(lengths, len(t))
			sum += len(t)
		}
	}
	if !indexPays(len(line), len(texts), sum) {
		for _, t := range texts {
			for from := 0; from+len(t) <= len(line); {
				i := strings.Index(line[from:], t)
				if i < 0 {
					break
				}
				occ[t] = append(occ[t], from+i)
				from += i + len(t)
			}
		}
		return occ
	}
	want := make(map[string]struct{}, len(texts))
	for _, t := range texts {
		want[t] = struct{}{}
	}
	end := make(map[string]int, len(texts))
	for at := 0; at < len(line); at++ {
		for _, l := range lengths {
			if l > len(line)-at {
				continue
			}
			c := line[at : at+l]
			if _, ok := want[c]; !ok || at < end[c] {
				continue
			}
			occ[c] = append(occ[c], at)
			end[c] = at + l
		}
	}
	return occ
}

// indexPays reports whether one indexed walk of a line beats one walk per text. One walk per text costs
// about texts traversals of the line; the indexed walk costs one traversal hashing a candidate of each
// distinct length, about sumLengths. Below the floors there is nothing to amortise the indexed walk's
// maps against (detector.ResolveLineSpans' thresholds and estimate).
func indexPays(lineLen, texts, sumLengths int) bool {
	return texts >= occurrenceIndexMinTexts && lineLen >= occurrenceIndexMinLine && sumLengths < texts/2
}

const (
	occurrenceIndexMinTexts = 64
	occurrenceIndexMinLine  = 1024
)

// isProse reports whether s looks like ordinary running text rather than a structured value.
//
// Prose here means: it contains a lowercase letter, no digit, and no character outside the set that
// running text uses — letters, spaces and hyphens. Anything else is structure:
//
//	"long-term", "avail-able", "MACsec-encrypted"   prose      -> rejected
//	"Flushing Meadows-Corona"                       prose      -> rejected
//	"AKIAIOSFODNN7EXAMPLE"                          no lower   -> kept (an AWS key)
//	"jane.roe@corp.example"                         has @ and . -> kept (an address)
//	"449-87-4100", "GB82 WEST 1234 ..."             has digits -> kept
//
// Judged on the FOLDED text, which is what the validator matched, so a Unicode dash has already
// become '-' and a fullwidth digit has already become '0'-'9' by the time this runs.
//
// Deliberately not complete: "L1076-L1085", a line-range reference, has digits and no lowercase, so it
// is still reported by RECOVERY_CODES. Three such findings survive across the 1,497-document corpus.
// That is the residual cost of the pass, set against 53 invariance violations it removes — and the
// alternative, a per-validator allowlist, trades a bounded and visible cost for an unbounded and
// invisible one.
func isProse(s string) bool {
	hasLower, hasDigit := false, false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'A' && r <= 'Z', r == ' ', r == '-':
			// Letters, spaces and hyphens are what running text is made of.
		default:
			// Anything else — '@', '.', '/', '+', '=', ':' — is structure, not prose.
			return false
		}
	}
	return hasLower && !hasDigit
}

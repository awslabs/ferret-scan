// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/parallel"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	plaintextredactor "github.com/awslabs/ferret-scan/v2/internal/redactors/plaintext"
	"github.com/awslabs/ferret-scan/v2/internal/validators"
)

// Engine is a reusable, thread-safe entry point for scanning and
// redacting text. Construct one with NewEngine, reuse it across calls,
// and Close it on shutdown. See the package doc for the thread-safety
// contract.
type Engine struct {
	// Immutable post-construction. No locks needed for these fields.
	defaultStrategy Strategy
	logWriter       io.Writer
	debug           bool

	// validators is the slice passed into parallel.RunValidators on
	// each Redact call. It contains exactly one entry — the Detector
	// facade that fans out to the registered validators. Reusing this
	// graph is the entire point of the Engine: constructing it costs
	// roughly an order of magnitude more than running it on a small
	// payload.
	validatorsList []detector.Validator

	// observer is the package-internal observer the Detector facade
	// (validators.NewDetector) shares for the Engine's lifetime. Callers
	// can provide their own LogWriter; observer respects that writer.
	observer *observability.StandardObserver

	// redactor is the in-memory plaintext redactor reused across
	// calls. It carries no per-request state (RedactString takes its
	// inputs by value).
	redactor *plaintextredactor.PlainTextRedactor

	// closed is set atomically when Close is called; subsequent
	// Redact calls return ErrEngineClosed.
	closed atomic.Bool

	// syntheticScope, when non-nil, is the scope every Redact call draws synthetic values from
	// instead of a scope of its own. Unexported and set only by this package's tests
	// (redactors.NewSeededSyntheticScope), so no caller, flag, environment variable or
	// configuration key can seed it (#1070); TestNoProductionCodeSeedsTheSyntheticScope enforces it.
	syntheticScope redactors.SyntheticScope
}

// NewEngine constructs a reusable Engine. The construction cost is
// dominated by validator instantiation and dual-path setup; once built,
// each Redact call adds no setup overhead.
//
// EngineOptions.Checks selects which validators to enable. Empty or
// ["all"] enables every default validator (METADATA is excluded — it
// requires filesystem access). Validator names not recognized are
// silently dropped, mirroring the CLI's tolerant parsing.
//
// LogWriter defaults to io.Discard when nil. Set to os.Stderr to mirror
// the CLI's progress output.
func NewEngine(opts EngineOptions) (*Engine, error) {
	if opts.LogWriter == nil {
		opts.LogWriter = io.Discard
	}
	if opts.Strategy < Simple || opts.Strategy > Synthetic {
		return nil, fmt.Errorf("redact: invalid Strategy %d", int(opts.Strategy))
	}

	// Build observer. The internal StandardObserver writes progress
	// markers (component name + duration) but never the matched
	// substrings or input bytes — wire it to opts.LogWriter so the
	// caller controls the destination.
	observer := observability.NewStandardObserver(observability.ObservabilityMetrics, opts.LogWriter)
	if opts.Debug {
		debugObs := observability.NewDebugObserver(opts.LogWriter)
		observer = debugObs.StandardObserver
		observer.DebugObserver = debugObs
	}

	// Build the validator set. core.ParseChecksToRun handles "all" and
	// individual names; an empty slice is equivalent to "all" by the
	// existing CLI convention.
	enabledChecks := core.ParseChecksToRun(opts.Checks)

	// Don't pass project config / profile here — the public API does not
	// expose those types. Validator-specific tuning is a v2 concern.
	standardValidators := core.BuildValidatorSet(enabledChecks, nil, nil)

	// Drop the validators that cannot produce a finding on this path, so a
	// caller who selects only those gets the "no validators enabled" error
	// below rather than a live engine that silently finds nothing.
	// ValidCheckNames omits the same names, via the same map.
	for name := range checksUnsupportedInMemory {
		delete(standardValidators, name)
	}

	if len(standardValidators) == 0 {
		return nil, fmt.Errorf("redact: no validators enabled (Checks=%v)", opts.Checks)
	}

	// Wire up the detection facade (dual-path bridge) so contextual
	// analysis behaves identically to ScanContent. Constructing this
	// once is the entire reason Engine exists — the CLI rebuilds it
	// every call.
	detectorFacade := validators.NewDetector(observer)
	if err := detectorFacade.SetupValidators(standardValidators); err != nil {
		return nil, fmt.Errorf("redact: failed to setup dual path validation: %w", err)
	}

	// nil output manager + nil observer is fine for in-memory redaction —
	// RedactString uses neither. Position correlation is unnecessary for
	// plaintext (1:1 mapping) and disabling avoids per-call latency.
	redactor := plaintextredactor.NewPlainTextRedactor(nil, nil)
	redactor.SetPositionCorrelationEnabled(false)

	strategy := opts.Strategy

	e := &Engine{
		defaultStrategy: strategy,
		logWriter:       opts.LogWriter,
		debug:           opts.Debug,
		validatorsList:  []detector.Validator{detectorFacade},
		observer:        observer,
		redactor:        redactor,
	}
	return e, nil
}

// checksUnsupportedInMemory names the validators that exist in the core
// validator set but cannot produce a finding on this in-memory path.
// NewEngine deletes them from the constructed set, and ValidCheckNames omits
// them, so the two stay consistent: a name advertised as valid is always a
// name that can actually detect something here.
//
//	METADATA     — requires filesystem access to read document/EXIF metadata,
//	               which this path (a string in memory) does not have. The CLI
//	               deletes it from its own in-memory path for the same reason.
//	SOCIAL_MEDIA — ships NO built-in patterns. Its only pattern source is
//	               Configure(cfg), and NewEngine deliberately passes a nil
//	               config (see above: validator-specific tuning is a v2
//	               concern), so the validator is unconditionally inert here.
//
// Both are "cannot work on this path", so both fail closed. Before this map
// existed, METADATA errored while SOCIAL_MEDIA constructed a live engine and
// silently returned zero findings plus the input verbatim — a redaction
// library reporting success on cleartext, indistinguishable from clean input.
// Callers that need SOCIAL_MEDIA should use pkg/scan, which loads project
// config and therefore configures the validator.
var checksUnsupportedInMemory = map[string]bool{
	"METADATA":     true,
	"SOCIAL_MEDIA": true,
}

// ValidCheckNames returns the sorted set of canonical validator IDs accepted
// in EngineOptions.Checks (e.g. "CREDIT_CARD", "EMAIL", "SSN"). It does NOT
// include the "all" sentinel or the empty default, both of which select every
// validator, nor the names in checksUnsupportedInMemory ("METADATA", which
// needs filesystem access, and "SOCIAL_MEDIA", which has no built-in patterns)
// — selecting only those would error with "no validators enabled".
//
// Every name returned here can actually produce a finding on this path; that
// is enforced by TestValidCheckNames_AllDetectAndRedact, which drives a
// positive fixture through Engine.Redact for each one. The list is an honest
// advertisement, not a list of names the engine merely tolerates.
//
// NewEngine deliberately tolerates unrecognized names — it drops them and only
// errors when the resulting set is empty (see EngineOptions.Checks). That makes
// a mixed list like {"CREDIT_CARD", "emial"} fail OPEN: the typo'd validator is
// silently disabled while the engine still constructs. Callers that want
// fail-closed behavior should validate their Checks against this list before
// calling NewEngine and reject anything unrecognized. The names are
// case-sensitive and match the project's internal validator IDs.
//
// Note that this list is narrower than what the CLI's --checks flag accepts and
// than what a config file may reference: both of those come from
// core.CheckNames() and legitimately include SOCIAL_MEDIA and METADATA.
func ValidCheckNames() []string {
	all := core.CheckNames()
	out := make([]string, 0, len(all))
	for _, n := range all {
		if checksUnsupportedInMemory[n] {
			continue
		}
		out = append(out, n)
	}
	return out
}

// Close releases resources held by the Engine. v1 implementations are
// no-ops; future versions may run background goroutines for metric
// flushing or signal aggregation, in which case Close becomes mandatory.
// Always call it via defer to remain forward-compatible.
//
// After Close, subsequent Redact calls return ErrEngineClosed.
func (e *Engine) Close() error {
	e.closed.Store(true)
	return nil
}

// Redact scans the request text and returns a Result with the redacted
// content, finding metadata, and an audit record. See the package doc
// for the thread-safety contract.
//
// Check the error before using Redacted. When coverage was cut short -- ctx was
// already done, ctx's deadline fired or it was cancelled mid-scan, a validator
// declined the input (CLOUD_RESOURCES refuses more than 5 MiB), the internal
// 5-minute ceiling fired, or a validator failed -- Redact returns BOTH a non-nil
// Result and an error wrapping ErrIncomplete (and the cause, so
// errors.Is(err, context.DeadlineExceeded) holds for a caller's deadline). That
// Result has Incomplete set and masks only the values found before the cut, so
// its Redacted may still hold sensitive values in clear; it exists for the
// caller that wants to log the audit record or retry, never for release. Before
// #770 every one of these returned the input unredacted with a nil error.
//
// Redacted is valid UTF-8 for every input. Text that is not valid UTF-8 is read as the CLI reads a
// file or standard input holding the same bytes, and Redacted is that text with its values masked:
// mostly single-byte text (Windows-125x, ISO-8859-x) as the letters its bytes stand for, anything
// else as UTF-8 with each byte that is not valid UTF-8 one U+FFFD (a run of three is three). It is
// not the input's own bytes: the CLI writes a file and standard input back byte for byte, and a
// caller who needs that does the same on its own bytes, with the findings this returns.
func (e *Engine) Redact(ctx context.Context, req Request) (*Result, error) {
	if e.closed.Load() {
		return nil, ErrEngineClosed
	}

	// Read the input the same way the CLI reads stdin: strip the BOM,
	// reject NUL, and decode with the one decision the CLI makes for a
	// file or stdin holding the same bytes (preprocessors.DecodeString).
	// This keeps line numbers and offsets aligned with what the user
	// expects and gives the same output for "this string written to
	// stdin" vs "this string passed to the public API".
	//
	// Redacted is a Go string and is valid UTF-8 for every input. Text that is
	// not valid UTF-8 is read as the checks read it, and Redacted is that text
	// with its values masked: mostly single-byte text (Windows-125x,
	// ISO-8859-x) as the letters its bytes stand for, anything else as UTF-8
	// with each byte that is not valid UTF-8 one U+FFFD. A file and standard
	// input are different: the CLI writes those back byte for byte. This used
	// to replace each RUN of such bytes with one U+FFFD, so a Latin-1 name
	// lost its accents and was not found (#1255).
	text := req.Text
	if text == "" {
		return nil, ErrEmptyText
	}
	if len(text) > MaxInputBytes {
		return nil, ErrTextTooLarge
	}
	text = strings.TrimPrefix(text, "\uFEFF")
	if strings.IndexByte(text, 0) >= 0 {
		return nil, fmt.Errorf("redact: input contains NUL bytes (binary content not supported)")
	}
	text, _ = preprocessors.DecodeString(text)

	label := req.Label
	if label == "" {
		label = "<request>"
	}

	strategy := e.defaultStrategy
	if req.OverrideStrategy {
		strategy = req.Strategy
	}
	if strategy < Simple || strategy > Synthetic {
		return nil, fmt.Errorf("redact: invalid request strategy %d", int(strategy))
	}

	// Synthesize the ProcessedContent the validator pipeline expects.
	// "plaintext" processor type ensures the metadata path is bypassed
	// and ProcessedContent.Filename flows through to Match.Filename.
	processed := &preprocessors.ProcessedContent{
		OriginalPath:            label,
		Filename:                label,
		Text:                    text,
		Format:                  "Plain Text",
		ProcessorType:           "plaintext",
		Success:                 true,
		PositionTrackingEnabled: false,
	}

	startTime := time.Now()

	// A context that is already done: nothing is scanned, so nothing is redacted. Reported the
	// same way as a scan the context cuts short, with the result alongside the error so the
	// audit record can still be logged.
	if cerr := ctx.Err(); cerr != nil {
		return &Result{
			Redacted:         text,
			Incomplete:       true,
			IncompleteReason: cerr.Error(),
			auditInputs: auditInputs{
				label:            label,
				findingsByT:      map[string]int{},
				suppressedByT:    map[string]int{},
				strategy:         strategy,
				inputBytes:       len(req.Text),
				redactedBytes:    len(text),
				duration:         time.Since(startTime),
				timestamp:        time.Now().UTC(),
				incomplete:       true,
				incompleteReason: cerr.Error(),
			},
		}, fmt.Errorf("%w: %w", ErrIncomplete, cerr)
	}

	// Scope the validator run to the parent context but cap at 5 minutes — the same
	// ceiling the CLI uses for ScanContent. A caller that needs a tighter bound passes
	// a ctx with a deadline: when it fires, Redact returns the partial result with an
	// error wrapping ErrIncomplete and context.DeadlineExceeded (#770). It used to
	// return the input with no findings and a nil error.
	scanCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	matches, runErr := parallel.RunValidators(scanCtx, e.validatorsList, processed, nil)
	if runErr != nil && e.debug {
		fmt.Fprintf(e.logWriter, "redact: validator error: %v\n", runErr)
	}

	// Stamp every match as virtual + label. ScanContent does this; we
	// repeat it here because we don't go through ScanContent — we call
	// the parallel runner directly to avoid its per-call construction.
	for i := range matches {
		matches[i].SourceKind = detector.SourceKindVirtual
		if matches[i].Filename == "" {
			matches[i].Filename = label
		}
	}

	// Apply per-request suppressions. Suppressed matches pass through
	// unredacted (the redactor is fed only the unsuppressed ones).
	unsuppressed, suppressed := applySuppressions(matches, req.AllowSuppressions, label)

	// Run redaction. Map our public Strategy onto the internal enum. The call is
	// wrapped in a panic recover so a defect in any single redactor (e.g. a bad
	// slice/Repeat bound on a malformed match) is converted into a returned error
	// rather than crashing the embedding process — this is a library API that
	// runs inside long-lived callers (gateways, Lambdas), so a panic must never
	// escape. A redactor panic returns an error and NO text, so a caller never
	// mistakes unredacted output for redacted output.
	//
	// A cut-short scan is the other failure, and it is handled below rather than
	// here: the matches it did make are applied, and the text comes back WITH an
	// error wrapping ErrIncomplete, never on its own.
	internalStrategy := mapStrategy(strategy)
	redacted, err := redactStringSafely(e.redactor, text, unsuppressed, internalStrategy, e.syntheticScope)
	if err != nil {
		return nil, fmt.Errorf("redact: redaction failed: %w", err)
	}

	duration := time.Since(startTime)

	// Build findings + audit input maps in one pass.
	findings := make([]finding, 0, len(unsuppressed)+len(suppressed))
	findingsByT := make(map[string]int, 8)
	suppressedByT := make(map[string]int, 4)

	for _, m := range unsuppressed {
		findings = append(findings, finding{
			Type:       m.Type,
			LineNumber: m.LineNumber,
			Confidence: confidenceTier(m.Confidence),
			MatchText:  m.Text,
		})
		findingsByT[m.Type]++
	}
	for _, sm := range suppressed {
		findings = append(findings, finding{
			Type:         sm.Match.Type,
			LineNumber:   sm.Match.LineNumber,
			Confidence:   confidenceTier(sm.Match.Confidence),
			SuppressedBy: sm.SuppressedBy,
			MatchText:    sm.Match.Text,
		})
		suppressedByT[sm.Match.Type]++
	}

	// Clear sensitive data from the original match slice — defense in
	// depth so accidental retention doesn't leak the input bytes.
	for i := range matches {
		matches[i].Clear()
	}

	// Any validator error means some of the text may not have been examined, so values in
	// it were never reported and are still in Redacted (#770). That holds for the cut-short
	// family -- a caller's deadline or cancellation, the 5-minute ceiling above, a validator
	// declining oversize input, a recovered panic -- and for a hard error, whose matches
	// RunValidators discards. This dropped runErr and returned the text at err == nil, so a
	// 1 ms deadline, or a 5.6 MiB log with CLOUD_RESOURCES, came back unredacted as success.
	//
	// The reason is the error's text: payload-free by the validators' contract (sizes, caps,
	// names, context errors -- never matched bytes).
	incompleteReason := ""
	if runErr != nil {
		incompleteReason = runErr.Error()
	}

	res := &Result{
		Redacted:         redacted,
		Incomplete:       runErr != nil,
		IncompleteReason: incompleteReason,
		findings:         findings,
		auditInputs: auditInputs{
			label:            label,
			findingsByT:      findingsByT,
			suppressedByT:    suppressedByT,
			strategy:         strategy,
			inputBytes:       len(req.Text),
			redactedBytes:    len(redacted),
			duration:         duration,
			timestamp:        time.Now().UTC(),
			incomplete:       runErr != nil,
			incompleteReason: incompleteReason,
		},
	}
	if runErr != nil {
		return res, fmt.Errorf("%w: %w", ErrIncomplete, runErr)
	}
	return res, nil
}

// mapStrategy converts a public Strategy into the internal enum used by
// the redactor. The two enums must stay in sync.
func mapStrategy(s Strategy) redactors.RedactionStrategy {
	switch s {
	case Simple:
		return redactors.RedactionSimple
	case FormatPreserving:
		return redactors.RedactionFormatPreserving
	case Synthetic:
		return redactors.RedactionSynthetic
	default:
		return redactors.RedactionFormatPreserving
	}
}

// confidenceTier maps the internal numeric confidence (0–100) onto the
// public coarse Confidence tier. Threshold values mirror the CLI's
// highest-confidence-level computation in cmd/stdin.go.
func confidenceTier(c float64) Confidence {
	switch {
	case c >= 90:
		return ConfidenceHigh
	case c >= 60:
		return ConfidenceMedium
	default:
		return ConfidenceLow
	}
}

// applySuppressions partitions matches into (unsuppressed, suppressed)
// slices according to the per-request rules. A nil/empty rules list
// suppresses nothing — every match is unsuppressed.
//
// Matching semantics:
//   - Type must match exactly (case-sensitive).
//   - Scope, when non-empty, must equal the request label exactly.
//   - Expired rules (ExpiresAt before now) are dormant — they do not
//     suppress. This matches the CLI's behavior at cmd/stdin.go.
//
// The first matching rule wins.
func applySuppressions(matches []detector.Match, rules []Rule, label string) (
	unsuppressed []detector.Match,
	suppressed []detector.SuppressedMatch,
) {
	if len(rules) == 0 {
		return matches, nil
	}

	now := time.Now()
	for _, m := range matches {
		var matched *Rule
		for i := range rules {
			r := &rules[i]
			if r.Type != m.Type {
				continue
			}
			if r.Scope != "" && r.Scope != label {
				continue
			}
			if r.ExpiresAt != nil && now.After(*r.ExpiresAt) {
				continue
			}
			matched = r
			break
		}
		if matched != nil {
			suppressed = append(suppressed, detector.SuppressedMatch{
				Match:        m,
				SuppressedBy: matched.Reason,
				RuleReason:   matched.Reason,
				ExpiresAt:    matched.ExpiresAt,
				Expired:      false,
			})
		} else {
			unsuppressed = append(unsuppressed, m)
		}
	}
	return unsuppressed, suppressed
}

// redactStringSafely calls the redactor and converts any panic into an error.
// Redaction runs inside long-lived library callers (gateways, Lambdas), so a
// defect in a single redactor must never crash the host process. On panic it
// returns an error and the empty string — callers already treat a non-nil error
// as "redaction failed" and never emit the text, so unredacted content can never
// be mistaken for redacted output.
func redactStringSafely(r *plaintextredactor.PlainTextRedactor, text string, matches []detector.Match, strategy redactors.RedactionStrategy, scope redactors.SyntheticScope) (redacted string, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			redacted = ""
			err = fmt.Errorf("redactor panicked: %v", rec)
		}
	}()
	redacted, _, err = r.RedactStringInScope(text, matches, strategy, scope)
	return redacted, err
}

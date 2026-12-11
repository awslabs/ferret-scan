// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"fmt"
	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"io"
	"os"
	"strings"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/explain"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/parallel"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	"github.com/awslabs/ferret-scan/v2/internal/router"
	"github.com/awslabs/ferret-scan/v2/internal/suppressions"
	"github.com/awslabs/ferret-scan/v2/internal/validators"
	"sort"
)

// ScanConfig holds configuration for scanning operations.
type ScanConfig struct {
	FilePath            string
	Checks              []string
	Debug               bool
	Verbose             bool
	Recursive           bool
	EnablePreprocessors bool
	EnableRedaction     bool
	// RedactionStrategy is the parsed strategy; see parallel.JobConfig for why
	// the name is parsed once at the edge and never re-parsed here (#772).
	RedactionStrategy  redactors.RedactionStrategy
	RedactionOutputDir string
	// MaxLiveBytes optionally caps the total bytes of extracted content held in
	// memory across concurrently validating files (v2 gap 2.3 "admission"
	// slice). Zero/negative = disabled = historical behavior (bounded only by
	// the per-file 100MB size gate × worker count). An in-process embedder on a
	// memory-constrained host (e.g. a Lambda handler scanning a directory) sets
	// this so many large files cannot multiply memory past a fixed envelope. It
	// is forwarded verbatim to the worker pool's JobConfig; the mirror of the
	// CLI's --max-live-bytes flag.
	MaxLiveBytes int64
	// ValidatorBudgets optionally bounds per-validator execution on the file path,
	// keyed by check name; nil/empty = disabled = historical behavior. It is
	// forwarded verbatim to the worker pool's JobConfig, as ContentScanConfig's is
	// on the in-memory path: the mirror of the CLI's --validator-budget, which builds
	// its own JobConfig. Added so the golden corpus can lock a file-path cut-short
	// (#771).
	ValidatorBudgets map[string]execguard.ValidatorBudget
	// Explain, when true, attaches an advisory explanation (plain-language
	// rationale, verdict gloss, drafted suppression reason) to each surfaced
	// match via internal/explain. Off by default (opt-in). It never mutates
	// Confidence and never auto-suppresses.
	Explain bool
	Config  *config.Config
	Profile *config.Profile
	// ValidatorOverrides, when non-nil, are applied after Config and Profile: the
	// command line's validator settings (today --disable-ip-types). See
	// ValidatorOverrides for the precedence. Nil = historical behavior.
	ValidatorOverrides *ValidatorOverrides
	// SuppressionManager, when non-nil, is applied to matches before returning.
	// ScanResult.SuppressedCount and SuppressedMatches are populated accordingly.
	SuppressionManager *suppressions.SuppressionManager
	// LogWriter receives observability output (progress lines, debug messages).
	// Defaults to os.Stderr when nil to preserve existing CLI behavior; pass
	// io.Discard to silence all output, or wire a custom writer to route the
	// internal observer through a structured logger.
	//
	// Critically, the observer writes payload-free progress strings only —
	// it does NOT log matched substrings or input bytes. LogWriter exists
	// to give callers (Lambda handlers, sidecars, etc.) a chokepoint to
	// enforce no-payload-bytes at the destination, futureproofing the
	// no-leak guarantee against any change that might accidentally start
	// logging content. In-process callers should pass io.Discard or a
	// structured logger writer that filters payload bytes.
	//
	// Note the scope of that guarantee: LogWriter is NOT what enforces it.
	// Individual validators and preprocessors receive their observer only
	// from cmd/main.go, which hardcodes os.Stderr, so no-payload-bytes on
	// this path is upheld by the per-package TestNoPayloadInDebugLog gates
	// (which assert on input bytes, not on writer identity), not by the
	// writer wired here. A test that captures LogWriter and finds no
	// payload proves nothing about validator debug output.
	//
	// The binary as a whole is checked by the CLI gate,
	// TestNoPayloadInCLIOutput in cmd/no_payload_in_output_test.go (#1124).
	// It runs the built CLI with --debug --verbose in each of the seven
	// --format values, with --enable-redaction and an audit log, on --stdin
	// and with --generate-suppressions, and fails when a planted value
	// reaches stderr, a report, the audit log or the generated rules file.
	// A --show-match control run must print at least three of the four
	// planted values, so the gate cannot pass on fixtures that hold none.
	// Printing a library value with fmt or slog is guarded separately:
	// internal/payloadguard fails when an exported payload-bearing struct
	// of pkg/redact, pkg/scan or internal/detector lacks a Format or a
	// LogValue method, except the two types that hand the payload over on
	// purpose (redact.FindingWithMatchText, scan.Redacted).
	LogWriter io.Writer
}

// ScanResult holds the results of a scanning operation.
type ScanResult struct {
	Matches           []detector.Match
	SuppressedMatches []detector.SuppressedMatch
	SuppressedCount   int
	ProcessedFiles    int
	Error             error

	// Incomplete reports that validator coverage was cut short — e.g. a
	// validator timed out or the scan context was cancelled — so Matches may be
	// a partial result. It defaults to false, preserving existing behavior for
	// callers that ignore it. For a DLP tool this distinguishes "scanned clean"
	// from "did not finish scanning", which must never look the same.
	// IncompleteReason carries a short, payload-free explanation when set.
	//
	// Populated on BOTH the in-memory path (ScanContent) and the file/worker-pool
	// path (ScanFile): ScanFile aggregates per-file validator-completion status
	// from ProcessingStats.IncompleteFiles (v2 Phase 4). On the file path,
	// IncompleteReason names the single offending file or counts them when more
	// than one did not complete.
	Incomplete       bool
	IncompleteReason string

	// NotExamined lists, per file, WHY it was not fully examined.
	//
	// IncompleteReason above is one prose line for the whole run, which is all a library consumer had:
	// it could tell that something was missed but not what kind of miss, so it could not decide
	// whether to retry, to fix permissions, or to treat the result as partial (#391). The CLI has had
	// six causes all along, derived in its own layer, which is why the two disagreed.
	NotExamined []NotExaminedFile

	// DisabledDetectionTypes and UnrecognisedDisabledTypes are what the validators this scan BUILT say
	// configuration switched off, and which `disabled_types` entries matched nothing (see
	// DisabledDetectionTypes); nil when neither applies. Reported so a caller that never sees the
	// validator set (the CLI's --stdin path, which goes through ScanContent) can disclose a narrowed scan
	// from the same answer the file path reads off its own validators (#887).
	DisabledDetectionTypes    map[string][]string
	UnrecognisedDisabledTypes map[string][]string

	// ConfigWarnings are the configured values the validators this scan BUILT could not use (see
	// ConfigWarnings): a regex RE2 rejects, an entry of the wrong type, a scalar where a list belongs.
	// Each such value was dropped, so what it configured did not take effect (#903). One line each, no
	// "Warning: " prefix; nil when every value was usable. Reported, not printed, so each caller writes
	// them to its own channel: the CLI's --stdin path, which goes through ScanContent, has no validator
	// set of its own to ask.
	ConfigWarnings []string
}

// ConfigWarnings asks each validator in the set which configured values it could not use, and returns
// them one per line in a fixed order: by check name, then in the order the validator met them, with exact
// repeats dropped (the profile pass can repeat the global one). It asks the VALIDATORS rather than
// re-reading config, for the reason DisabledDetectionTypes gives: only a validator's parser knows what it
// did with a value. Only validators actually in the set report, so a bad pattern for a validator --checks
// excluded is silent: it configured nothing because nothing ran.
func ConfigWarnings(validators map[string]detector.Validator) []string {
	names := make([]string, 0, len(validators))
	for name := range validators {
		names = append(names, name)
	}
	sort.Strings(names)

	var out []string
	seen := make(map[string]bool)
	for _, name := range names {
		source, ok := validators[name].(config.ValueWarningSource)
		if !ok {
			continue
		}
		for _, w := range source.ConfigWarnings() {
			line := w.String()
			if seen[line] {
				continue
			}
			seen[line] = true
			out = append(out, line)
		}
	}
	return out
}

// NotExaminedFile is one file that was not fully examined, with the cause its producer stated.
type NotExaminedFile struct {
	Path   string
	Cause  coverage.Cause
	Detail string
}

// resolveLogWriter returns the writer to use for observability output:
// the caller-supplied LogWriter when non-nil, or os.Stderr to preserve
// existing CLI behavior. Pass io.Discard to silence output entirely.
func resolveLogWriter(w io.Writer) io.Writer {
	if w != nil {
		return w
	}
	return os.Stderr
}

// ScanFile performs the core scanning logic shared by the CLI and the web server.
// It runs with context.Background(); ScanFileCtx takes the caller's.
// kept: library seam for callers without a context; ScanFileCtx is what the CLI and pkg/scan call.
func ScanFile(scanConfig ScanConfig) (*ScanResult, error) {
	return ScanFileCtx(context.Background(), scanConfig)
}

// ScanFileCtx is ScanFile under the caller's ctx (#770): the worker pool roots the
// file's job context at ctx, so a caller's deadline or cancellation stops the
// validators (those that poll return what they found) and the file is reported
// Incomplete, "coverage cut short", with the matches made so far. Extraction is
// not interruptible: a preprocessor takes no context, so a cancellation that
// arrives during extraction is observed when extraction returns.
func ScanFileCtx(ctx context.Context, scanConfig ScanConfig) (*ScanResult, error) {
	// Build observer. LogWriter defaults to os.Stderr when nil so existing
	// CLI callers see the same output they always have; in-process callers
	// (Lambda, sidecars) pass io.Discard or a structured logger writer.
	logWriter := resolveLogWriter(scanConfig.LogWriter)
	observer := observability.NewStandardObserver(observability.ObservabilityMetrics, logWriter)
	if scanConfig.Debug {
		debugObs := observability.NewDebugObserver(logWriter)
		observer = debugObs.StandardObserver
		observer.DebugObserver = debugObs
	}

	// Build the filtered validator set via the shared factory
	enabledChecks := ParseChecksToRun(scanConfig.Checks)
	standardValidators := BuildValidatorSetWithOverrides(enabledChecks, scanConfig.Config, scanConfig.Profile, scanConfig.ValidatorOverrides)
	attachDebugObservers(standardValidators, scanConfig.Debug, logWriter)
	disabledTypes, unrecognisedTypes := DisabledDetectionTypes(standardValidators)
	configWarnings := ConfigWarnings(standardValidators)

	// Set up the detection facade (dual-path: document body + metadata).
	detectorFacade := validators.NewDetector(observer)
	if err := detectorFacade.SetupValidators(standardValidators); err != nil {
		return nil, fmt.Errorf("failed to setup dual path validation: %w", err)
	}
	validatorsList := []detector.Validator{detectorFacade}

	// Initialize file router
	fileRouter := router.NewFileRouter(scanConfig.Debug)
	router.RegisterDefaultPreprocessors(fileRouter)
	fileRouter.InitializePreprocessors(router.CreateRouterConfig(scanConfig.EnableRedaction))
	detectorFacade.SetFileRouter(fileRouter)

	// Validate the target file is processable
	canProcess, _ := fileRouter.CanProcessFile(scanConfig.FilePath, scanConfig.EnablePreprocessors)
	if !canProcess {
		return nil, fmt.Errorf("file type not supported for processing: %s", scanConfig.FilePath)
	}

	// Process the file
	jobConfig := &parallel.JobConfig{
		Debug:              scanConfig.Debug,
		EnableRedaction:    scanConfig.EnableRedaction,
		RedactionStrategy:  scanConfig.RedactionStrategy,
		RedactionOutputDir: scanConfig.RedactionOutputDir,
		MaxLiveBytes:       scanConfig.MaxLiveBytes,
		ValidatorBudgets:   scanConfig.ValidatorBudgets,
	}

	parallelProcessor := parallel.NewParallelProcessor(observer)
	parallelMatches, stats, err := parallelProcessor.ProcessFilesWithProgressCtx(
		ctx,
		[]string{scanConfig.FilePath},
		validatorsList,
		fileRouter,
		jobConfig,
		nil, // redaction manager handled by caller
		nil, // progress callback handled by caller
	)
	if err != nil {
		return nil, fmt.Errorf("parallel processing failed: %w", err)
	}

	// Apply suppressions if a manager was provided
	var unsuppressed []detector.Match
	var suppressed []detector.SuppressedMatch
	if scanConfig.SuppressionManager != nil {
		for _, match := range parallelMatches {
			if isSuppressed, rule := scanConfig.SuppressionManager.IsSuppressed(match); isSuppressed {
				suppressed = append(suppressed, detector.SuppressedMatch{
					Match:        match,
					SuppressedBy: rule.ID,
					RuleReason:   rule.Reason,
					ExpiresAt:    rule.ExpiresAt,
				})
			} else {
				unsuppressed = append(unsuppressed, match)
			}
		}
	} else {
		unsuppressed = parallelMatches
	}

	// Advisory explanation pass. Runs AFTER suppression so it only annotates
	// findings that will surface. Position does not matter for suppression
	// identity: the current finding hash reads no Metadata and no
	// Confidence (only the legacy formulas do), and Annotate writes only
	// Metadata.
	if scanConfig.Explain {
		explain.Annotate(unsuppressed, explain.NewSignalSynthesizer())
	}

	// Surface degraded validator coverage (v2 Phase 4): if any file's validation
	// did not complete (timeout/cancel/validator error), flag the result as
	// Incomplete so a partially-scanned run is never mistaken for a clean one.
	// Matches are still returned (the worker pool keeps the partial results);
	// this only adds the signal. Defaults false when every file completed.
	incomplete, incompleteReason := coverageOf(stats)

	return &ScanResult{
		Matches:                   unsuppressed,
		SuppressedMatches:         suppressed,
		SuppressedCount:           len(suppressed),
		ProcessedFiles:            stats.ProcessedFiles,
		Incomplete:                incomplete,
		IncompleteReason:          incompleteReason,
		NotExamined:               collectNotExamined(stats),
		DisabledDetectionTypes:    disabledTypes,
		UnrecognisedDisabledTypes: unrecognisedTypes,
		ConfigWarnings:            configWarnings,
	}, nil
}

// coverageOf reads whether a worker-pool run examined every file, and the one-line reason when it
// did not, from the three channels --fail-on-incomplete counts. ScanFile and RedactFile share it,
// so the detection result and the redaction sink cannot disagree about the same run (#770).
//
// A file that extracted to NOTHING counts as incomplete for the same reason as a cut-short and is
// checked second: it produces no error at all, so without this the library path reported a
// document whose body was never extracted as a complete, clean scan.
func coverageOf(stats *parallel.ProcessingStats) (incomplete bool, reason string) {
	switch {
	case stats == nil:
		return false, ""
	case len(stats.IncompleteFiles) > 0:
		if len(stats.IncompleteFiles) == 1 {
			return true, fmt.Sprintf("validation did not complete for %s: %s",
				stats.IncompleteFiles[0].FilePath, stats.IncompleteFiles[0].Reason)
		}
		return true, fmt.Sprintf("validation did not complete for %d of %d files",
			len(stats.IncompleteFiles), stats.TotalFiles)
	case len(stats.EmptyExtractionFiles) > 0:
		return true, incompleteReasonFor(stats.EmptyExtractionFiles[0],
			len(stats.EmptyExtractionFiles), stats.TotalFiles)
	case len(stats.FailedFiles) > 0:
		// A file that could not be processed at all was never scanned, so the run
		// is incomplete for the same reason an empty extraction is: the report says
		// nothing about that file's contents. Previously these files were counted
		// as neither processed nor skipped and left the exit code at 0, so a
		// directory of unparseable documents was indistinguishable from a clean one.
		if len(stats.FailedFiles) == 1 {
			return true, fmt.Sprintf("could not process %s: %s",
				stats.FailedFiles[0].FilePath, stats.FailedFiles[0].Reason)
		}
		return true, fmt.Sprintf("could not process %d of %d files",
			len(stats.FailedFiles), stats.TotalFiles)
	}
	return false, ""
}

// incompleteReasonFor renders the one-line reason for an empty-extraction record.
//
// The label comes from the CAUSE the producer stated, not from the name of the field the record was
// read out of. That distinction is #432: EmptyExtractionFiles is a mixed channel carrying no-text,
// unparseable and cut-short warnings alike, and stamping "no document text extracted from" on all of
// them told an operator that a file whose body could not be PARSED had been read and found empty.
//
// When no cause was stated the historical wording is preserved exactly, so a producer this change has
// not reached is described as it always was rather than being relabelled by omission.
func incompleteReasonFor(fd parallel.FileDiagnostic, count, total int) string {
	if count > 1 {
		return fmt.Sprintf("%d of %d files were not fully examined", count, total)
	}
	label := "no document text extracted from"
	if fd.Cause.Known() {
		label = fd.Cause.String() + ":"
	}
	return fmt.Sprintf("%s %s: %s", label, fd.FilePath, fd.Reason)
}

// collectNotExamined flattens the three diagnostic channels into one per-file list.
//
// All three are reported, not just the one that won the IncompleteReason race above: that prose line
// describes a single file (or a count), so a run with one unreadable file and forty partly-scanned ones
// told a library consumer about one of them. The channels are walked in the same order the CLI merges
// them, so the two surfaces cannot disagree about what was missed.
//
// UnredactedFiles is deliberately absent. It shares FileDiagnostic as a carrier but a redaction failure
// is not a coverage loss — the file was scanned, and its findings are in Matches.
func collectNotExamined(stats *parallel.ProcessingStats) []NotExaminedFile {
	if stats == nil {
		return nil
	}
	var out []NotExaminedFile
	for _, group := range [][]parallel.FileDiagnostic{
		stats.EmptyExtractionFiles,
		stats.FailedFiles,
		stats.IncompleteFiles,
	} {
		for _, fd := range group {
			out = append(out, NotExaminedFile{Path: fd.FilePath, Cause: fd.Cause, Detail: fd.Reason})
		}
	}
	return out
}

// ContentScanConfig holds configuration for an in-memory content scan.
// It deliberately omits FilePath/Recursive/Redaction settings since virtual
// sources (stdin, in-memory buffers) have no filesystem location to write
// redacted output to.
type ContentScanConfig struct {
	// VirtualPath is the synthetic label used as Match.Filename and for
	// suppression keying. Conventionally "<stdin>" for stdin input.
	VirtualPath string

	// Format names the source format for display purposes (e.g. "Plain Text").
	// Empty defaults to "Plain Text".
	Format string

	// Checks selects which validators to run; same semantics as ScanConfig.Checks.
	Checks []string

	Debug   bool
	Verbose bool
	Config  *config.Config
	Profile *config.Profile

	// ValidatorOverrides, when non-nil, are applied after Config and Profile;
	// same semantics as ScanConfig.ValidatorOverrides. The CLI's --stdin path
	// passes --disable-ip-types here, which it used to drop (#887).
	ValidatorOverrides *ValidatorOverrides

	// Explain, when true, attaches an advisory explanation to each surfaced
	// match via internal/explain. Same semantics as ScanConfig.Explain.
	Explain bool

	// SuppressionManager, when non-nil, is applied to matches before returning.
	SuppressionManager *suppressions.SuppressionManager

	// LogWriter receives observability output (progress lines, debug
	// messages). Defaults to os.Stderr when nil to preserve existing CLI
	// behavior; pass io.Discard to silence all output, or wire a custom
	// writer to route the internal observer through a structured logger.
	// See ScanConfig.LogWriter for the no-payload-bytes contract.
	LogWriter io.Writer

	// ValidatorBudgets optionally bounds per-validator execution (time and/or
	// match count), keyed by validator name (e.g. "SSN", "IP_ADDRESS"). Nil/empty
	// = disabled = historical behavior (byte-identical). When a budget fires, the
	// scan returns partial matches and ScanResult.Incomplete is set. See
	// execguard.ValidatorBudget.
	ValidatorBudgets map[string]execguard.ValidatorBudget
}

// ScanContent scans an in-memory content buffer using the same validator
// pipeline as ScanFile, bypassing the FileRouter (which is path-driven).
// Every produced match is stamped with detector.SourceKindVirtual and its
// Filename is set to cfg.VirtualPath.
//
// This is the entry point for stdin and any future in-process callers
// (e.g. lambda handlers, gRPC endpoints) that already have content in memory.
// It runs with context.Background(); ScanContentCtx takes the caller's.
func ScanContent(content string, cfg ContentScanConfig) (*ScanResult, error) {
	return ScanContentCtx(context.Background(), content, cfg)
}

// ScanContentCtx is ScanContent under the caller's ctx (#770). The 5-minute
// validation ceiling derives from ctx, so a caller's deadline or cancellation
// stops the validators: those that poll their context return what they had found,
// and the result is Incomplete with the input named in NotExamined as
// "coverage cut short". It returns a nil error in that case, as for every other
// cut-short; telling the caller's own cancellation apart is the caller's
// business (pkg/scan does, and returns ctx.Err() with the partial result).
func ScanContentCtx(ctx context.Context, content string, cfg ContentScanConfig) (*ScanResult, error) {
	if cfg.VirtualPath == "" {
		cfg.VirtualPath = "<stdin>"
	}
	if cfg.Format == "" {
		cfg.Format = "Plain Text"
	}

	// Build observer (mirrors ScanFile). LogWriter defaults to os.Stderr
	// when nil; in-process callers (Lambda, sidecars) pass io.Discard or
	// a structured logger writer.
	logWriter := resolveLogWriter(cfg.LogWriter)
	observer := observability.NewStandardObserver(observability.ObservabilityMetrics, logWriter)
	if cfg.Debug {
		debugObs := observability.NewDebugObserver(logWriter)
		observer = debugObs.StandardObserver
		observer.DebugObserver = debugObs
	}

	// Build the filtered validator set.
	enabledChecks := ParseChecksToRun(cfg.Checks)
	standardValidators := BuildValidatorSetWithOverrides(enabledChecks, cfg.Config, cfg.Profile, cfg.ValidatorOverrides)
	attachDebugObservers(standardValidators, cfg.Debug, logWriter)
	disabledTypes, unrecognisedTypes := DisabledDetectionTypes(standardValidators)
	configWarnings := ConfigWarnings(standardValidators)

	// In-memory content cannot drive metadata extraction (no filesystem path
	// for the metadata extractors to read), so omit the metadata validator.
	// Callers that need it can scan a file instead.
	delete(standardValidators, "METADATA")

	// Set up the detection facade so contextual analysis behaves identically to
	// ScanFile. No FileRouter is configured; for plaintext
	// (ProcessorType="plaintext") it never reaches the metadata extraction path.
	detectorFacade := validators.NewDetector(observer)
	if err := detectorFacade.SetupValidators(standardValidators); err != nil {
		return nil, fmt.Errorf("failed to setup dual path validation: %w", err)
	}
	validatorsList := []detector.Validator{detectorFacade}

	// Synthesize ProcessedContent. Position tracking is not enabled for
	// virtual content (no source document to map back to).
	processed := &preprocessors.ProcessedContent{
		OriginalPath:            cfg.VirtualPath,
		Filename:                cfg.VirtualPath,
		Text:                    content,
		Format:                  cfg.Format,
		ProcessorType:           "plaintext",
		Success:                 true,
		PositionTrackingEnabled: false,
	}

	// Run validators with no resilience strategy — in-memory content has no
	// transient failure mode worth retrying for. The 5-minute ceiling derives from
	// the caller's ctx, so a caller's deadline or cancellation reaches the validators
	// (#770); ScanContent passes context.Background(), which keeps the ceiling alone.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// Attach per-validator budgets (no-op when nil/empty — byte-identical path).
	ctx = execguard.WithBudgets(ctx, cfg.ValidatorBudgets)

	matches, validationErr := parallel.RunValidators(ctx, validatorsList, processed, nil)
	if validationErr != nil && cfg.Debug {
		fmt.Fprintf(logWriter, "validator error during ScanContent: %v\n", validationErr)
	}

	// A cut-short — a timeout or cancellation, a per-validator budget, a size cap, a
	// recovered panic — means coverage is partial and Matches may be missing findings.
	// Surface it so a timed-out scan is never mistaken for a clean one (see
	// ScanResult.Incomplete), and name the input in NotExamined as the file path does,
	// so a library caller learns the cause and not only that something was missed.
	// Non-cut-short validator errors keep the prior behavior (logged in debug, not
	// flagged).
	//
	// ONE predicate, execguard.IsCoverageCutShort (#770). This was a hand-written chain
	// of errors.Is tests that omitted ErrValidatorPanicked, so a recovered panic on this
	// path reported a complete scan, and whose arms prepended a label the sentinel's own
	// message already begins with: "validator declined oversize content: validator
	// declined oversize content: cloud-resource scan skipped, …". The reason is now the
	// cause's taxonomy name once, then the error.
	incomplete := false
	incompleteReason := ""
	var notExamined []NotExaminedFile
	if validationErr != nil && execguard.IsCoverageCutShort(validationErr) {
		incomplete = true
		incompleteReason = coverage.CauseCutShort.String() + ": " + validationErr.Error()
		notExamined = []NotExaminedFile{{
			Path:   cfg.VirtualPath,
			Cause:  coverage.CauseCutShort,
			Detail: validationErr.Error(),
		}}
	}

	// Stamp every match as virtual and ensure the filename is the synthetic
	// label (some validators may carry the OriginalPath through unchanged,
	// which is what we want; this normalizes the rest).
	for i := range matches {
		matches[i].SourceKind = detector.SourceKindVirtual
		if matches[i].Filename == "" {
			matches[i].Filename = cfg.VirtualPath
		}
	}

	// Apply suppressions if a manager was provided (mirrors ScanFile).
	var unsuppressed []detector.Match
	var suppressed []detector.SuppressedMatch
	if cfg.SuppressionManager != nil {
		for _, match := range matches {
			if isSuppressed, rule := cfg.SuppressionManager.IsSuppressed(match); isSuppressed {
				suppressed = append(suppressed, detector.SuppressedMatch{
					Match:        match,
					SuppressedBy: rule.ID,
					RuleReason:   rule.Reason,
					ExpiresAt:    rule.ExpiresAt,
				})
			} else {
				unsuppressed = append(unsuppressed, match)
			}
		}
	} else {
		unsuppressed = matches
	}

	// Advisory explanation pass (see ScanFile for the after-suppression rationale).
	if cfg.Explain {
		explain.Annotate(unsuppressed, explain.NewSignalSynthesizer())
	}

	return &ScanResult{
		Matches:                   unsuppressed,
		SuppressedMatches:         suppressed,
		SuppressedCount:           len(suppressed),
		ProcessedFiles:            1,
		Incomplete:                incomplete,
		IncompleteReason:          incompleteReason,
		NotExamined:               notExamined,
		DisabledDetectionTypes:    disabledTypes,
		UnrecognisedDisabledTypes: unrecognisedTypes,
		ConfigWarnings:            configWarnings,
	}, nil
}

// ParseChecksToRun converts a slice of check names into an enabled-checks map.
// An empty slice or ["all"] enables every check.
func ParseChecksToRun(checks []string) map[string]bool {
	// Seed every known validator to false from the single source of truth
	// (validatorConstructors). Keeping this in sync with BuildValidatorSet
	// by construction prevents a validator from being parseable but never
	// built, or vice versa.
	result := make(map[string]bool, len(validatorConstructors))
	for name := range validatorConstructors {
		result[name] = false
	}

	if len(checks) == 0 || (len(checks) == 1 && checks[0] == "all") {
		for key := range result {
			result[key] = true
		}
		return result
	}

	for _, check := range checks {
		if checkStr := strings.TrimSpace(check); checkStr != "" {
			if _, exists := result[checkStr]; exists {
				result[checkStr] = true
			}
		}
	}

	return result
}

// confidenceLevelNames is the domain for a single confidence token.
//
// A LOCAL copy of the same domain internal/config/schema.go validates config files against, for the
// reason its validCheckNames carries: config cannot import core, because core imports config.
// TestConfidenceDomainsAgree compares the two so the copies cannot drift apart silently.
var confidenceLevelNames = map[string]bool{
	"high":   true,
	"medium": true,
	"low":    true,
}

// ConfidenceLevelNames returns the accepted confidence tokens, sorted.
//
// Exported so the drift test and the CLI's error text draw the list from one place rather than
// restating it — a hand-written list in an error message is how an error tells a user to type
// something the parser rejects.
func ConfidenceLevelNames() []string {
	out := make([]string, 0, len(confidenceLevelNames))
	for k := range confidenceLevelNames {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseConfidenceLevels converts a comma-separated confidence level string into a map, and REJECTS a
// token it does not recognise.
//
// # What silence cost
//
// Every unrecognised token used to be dropped by a switch with no default, so the filter it produced
// had every level false and matched nothing. Measured on a file holding three findings, all of these
// returned an empty report at exit 0 while the SAME document's stats block said total_findings 3:
//
//	--confidence nonsense    results 0, stats total 3
//	--confidence hi          results 0, stats total 3
//	--confidence ALL         results 0, stats total 3   <- the DOCUMENTED value, wrong case
//	--confidence All         results 0, stats total 3
//	--confidence " all "     results 0, stats total 3   <- the documented value, with spaces
//	--confidence all,high    results 1, stats total 3   <- "all" ignored inside a list
//
// The document contradicted itself, so which half a consumer believes decided whether the scan looked
// clean: a CI job reading `results` saw a clean tree while one reading `stats` saw three findings. In
// text output the same run prints "No matches found at the specified confidence levels", which reads
// as a statement about the file. `--confidence hi` is an ordinary typo.
//
// Three of those six are the documented value `all` in a spelling the code did not accept, because the
// wildcard was compared with == against the raw string while the loop below lowercased and trimmed.
//
// # Why an error and not a lenient default
//
// The precedent is `--checks`, where an unrecognised name is already a hard error: failing open there
// meant running ZERO validators and reporting clean. This is the reporting-side twin of that bug, and
// under the sink rule the consequence is the same — a value the report omits is a value nobody
// redacts.
//
// Normalisation applies to every token INCLUDING the wildcard, so `ALL`, ` all `, `All` and
// `all,high` all mean the same thing, which is what the help text has always said.
func ParseConfidenceLevels(levels string) (map[string]bool, error) {
	result := map[string]bool{
		"high":   false,
		"medium": false,
		"low":    false,
	}
	all := func() (map[string]bool, error) {
		for k := range result {
			result[k] = true
		}
		return result, nil
	}

	if strings.TrimSpace(levels) == "" {
		return all()
	}

	for _, raw := range strings.Split(levels, ",") {
		token := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case token == "":
			// A trailing or doubled comma. Harmless and not worth refusing a scan over.
			continue
		case token == "all":
			// Accepted anywhere in the list, not only alone: "all,high" plainly means all.
			return all()
		case confidenceLevelNames[token]:
			result[token] = true
		default:
			return nil, fmt.Errorf("invalid confidence level %q: valid values are %s, or \"all\"",
				strings.TrimSpace(raw), strings.Join(ConfidenceLevelNames(), ", "))
		}
	}

	// A value made only of separators — "," or ", ," — selected NOTHING, which is the all-false
	// filter this function exists to stop producing. Unknown tokens have already errored above, so
	// the only way to arrive here with nothing selected is that every token was empty, i.e. the
	// caller specified no level. That means the same as an empty value: everything.
	//
	// Fail-safe direction on purpose. Reporting more than asked costs review noise; reporting
	// nothing hides findings, and under the sink rule a value the report omits is a value nobody
	// redacts.
	selected := false
	for _, on := range result {
		if on {
			selected = true
			break
		}
	}
	if !selected {
		return all()
	}
	return result, nil
}

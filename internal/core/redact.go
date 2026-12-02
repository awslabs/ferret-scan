// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/parallel"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/audio"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/image"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/legacyole"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/office"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/pdf"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/plaintext"
	rtfredactor "github.com/awslabs/ferret-scan/v2/internal/redactors/rtf"
	svgredactor "github.com/awslabs/ferret-scan/v2/internal/redactors/svg"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/video"
	"github.com/awslabs/ferret-scan/v2/internal/router"
	"github.com/awslabs/ferret-scan/v2/internal/validators"
)

// RedactConfig configures a single-file redaction pass.
type RedactConfig struct {
	// FilePath is the file to scan and redact.
	FilePath string
	// OutputDir is the base directory where the redacted copy is written. The
	// redactor mirrors the input's path structure beneath this directory.
	OutputDir string
	// Strategy is exactly one of "simple", "format_preserving" or "synthetic",
	// or "" for the default, format_preserving. Any OTHER value is an error
	// before any output path is created (#772): this is a Go API whose empty
	// value means "not set", the way an unset CLI layer does; a name that was
	// set and does not match is a typo, and a typo must not become a strategy.
	Strategy string
	// Checks selects validators; empty or ["all"] runs every validator.
	Checks []string
	// Config is the loaded engine config (use config.LoadConfigOrDefault("")).
	Config *config.Config
	// LogWriter receives payload-free progress output; defaults to io.Discard
	// here so in-process callers never leak to stderr.
	LogWriter io.Writer

	// SyntheticScope, when non-nil, is the scope the synthetic strategy draws from instead of the
	// fresh one the redaction manager creates (#886). It exists for tests, which pass
	// redactors.NewSeededSyntheticScope to make a synthetic copy byte-stable (the golden corpus) and
	// share one across calls to model a multi-file run. Its type is internal, so no caller outside
	// this module can set it, and no flag, environment variable or config key reaches it.
	SyntheticScope redactors.SyntheticScope
}

// RedactResult reports the outcome of a redaction.
type RedactResult struct {
	// RedactedFilePath is the path to the written redacted document. Empty when
	// coverage was cut short and nothing was redacted (no file is written then).
	RedactedFilePath string
	// RedactionCount is the number of sensitive values redacted.
	RedactionCount int
	// Strategy is the strategy actually applied.
	Strategy string
	// Matches are the detections that drove the redaction (payload-free unless
	// the caller inspects Text).
	Matches []detector.Match

	// Incomplete, IncompleteReason and NotExamined report a file the scan did not
	// fully examine, read from the same three channels as ScanResult's (#770). When
	// Incomplete is set RedactFile also returns an error wrapping
	// ErrRedactionIncomplete: the copy, if one was written, masks only the values
	// found before coverage was cut, so it is not safe to share.
	Incomplete       bool
	IncompleteReason string
	NotExamined      []NotExaminedFile

	// ConfigWarnings are the configured values the validators of this redaction could not use, as
	// ScanResult.ConfigWarnings reports them (#903). Each was dropped, so a pattern meant to find a value
	// found nothing, and nothing it would have found is masked. Nil when every value was usable.
	ConfigWarnings []string
}

// ErrRedactionIncomplete is wrapped by the error RedactFile returns when the file was not fully
// examined -- coverage cut short, unparseable bytes, a body that extracted to nothing, or a
// caller's context that was done -- alongside a non-nil RedactResult describing what was done.
//
// Before #770 this was a success: the clean-file passthrough below copied a never-scanned file to
// the output path at err == nil, so an unparseable .pdf came back byte-identical as "the redacted
// copy", and a log CLOUD_RESOURCES declined for size came back with every ARN in clear. Only the
// --file CLI path disclosed it (NOT FULLY EXAMINED, exit 3 under --fail-on-incomplete). A Go caller
// has no flag to set; it checks err.
var ErrRedactionIncomplete = errors.New("redaction incomplete")

// RedactFile scans a single file and writes a redacted copy to OutputDir using
// the appropriate format-aware redactor (plaintext/CSV/JSON, PDF, Office,
// image-metadata). It mirrors the CLI's redaction wiring, which core.ScanFile
// intentionally leaves to the caller (ScanFile passes a nil redaction manager).
//
// A redacted .docx stays a .docx, a .pdf stays a .pdf, and image redaction
// strips EXIF/GPS metadata — the output is a real file of the same type. It is
// safe to share only when the error is nil: see ErrRedactionIncomplete.
//
// It runs with context.Background(); RedactFileCtx takes the caller's.
// kept: library seam (pkg/scan and the redaction tests call it); the CLI uses its own path.
func RedactFile(cfg RedactConfig) (*RedactResult, error) {
	return RedactFileCtx(context.Background(), cfg)
}

// RedactFileCtx is RedactFile under the caller's ctx (#770). A ctx that is done
// before the scan starts writes nothing; one that fires during the scan stops the
// validators, and the file is redacted with what they had found and reported
// incomplete. Either way the error wraps ErrRedactionIncomplete and ctx.Err().
// Extraction cannot be interrupted (a preprocessor takes no context).
// kept: library seam, called by pkg/scan.RedactFile.
func RedactFileCtx(ctx context.Context, cfg RedactConfig) (*RedactResult, error) {
	logWriter := resolveLogWriter(cfg.LogWriter)
	observer := observability.NewStandardObserver(observability.ObservabilityMetrics, logWriter)

	// Build the filtered validator set + detection facade (same as ScanFile).
	enabledChecks := ParseChecksToRun(cfg.Checks)
	standardValidators := BuildValidatorSet(enabledChecks, cfg.Config, nil)
	configWarnings := ConfigWarnings(standardValidators)
	detectorFacade := validators.NewDetector(observer)
	if err := detectorFacade.SetupValidators(standardValidators); err != nil {
		return nil, fmt.Errorf("failed to set up validators: %w", err)
	}
	validatorsList := []detector.Validator{detectorFacade}

	// Router with preprocessors enabled so PDF/DOCX/image content is extracted.
	fileRouter := router.NewFileRouter(false)
	router.RegisterDefaultPreprocessors(fileRouter)
	fileRouter.InitializePreprocessors(router.CreateRouterConfig(true))
	detectorFacade.SetFileRouter(fileRouter)

	if canProcess, reason := fileRouter.CanProcessFile(cfg.FilePath, true); !canProcess {
		return nil, fmt.Errorf("file type not supported for redaction: %s (%s)", cfg.FilePath, reason)
	}

	// Build the redaction manager with all default redactors registered. This
	// is the SAME shared factory the CLI uses (NewDefaultRedactionManager), so
	// manager config and the set of registered redactors live in one place.
	// The strategy is parsed strictly here, BEFORE the manager creates the
	// output directory or any mirrored path: a typo used to become
	// format_preserving silently (#772), and an error after the write would
	// leave a file this API calls a redacted copy.
	strategy := redactors.RedactionFormatPreserving
	if cfg.Strategy != "" {
		var err error
		if strategy, err = redactors.ParseRedactionStrategy(cfg.Strategy); err != nil {
			return nil, err
		}
	}

	// A context that is already done: nothing is scanned, so nothing may be written --
	// not even the output directory the manager below creates.
	if cerr := ctx.Err(); cerr != nil {
		ne := []NotExaminedFile{{Path: cfg.FilePath, Cause: coverage.CauseCutShort, Detail: cerr.Error()}}
		return &RedactResult{
			Strategy:         strategy.String(),
			Incomplete:       true,
			IncompleteReason: coverage.CauseCutShort.String() + ": " + cfg.FilePath + ": " + cerr.Error(),
			NotExamined:      ne,
			ConfigWarnings:   configWarnings,
		}, IncompleteRedactionError(ctx, ErrRedactionIncomplete, ne)
	}

	redactionManager, outputManager, err := NewDefaultRedactionManager(cfg.OutputDir, strategy, observer)
	if err != nil {
		return nil, err
	}
	if cfg.SyntheticScope != nil {
		redactionManager.SetSyntheticScope(cfg.SyntheticScope)
	}

	// The worker pool writes the redacted copy to the mirrored output path
	// (GetOutputManager().CreateMirroredPath). Compute it up front so we can
	// report and verify it — the manager keeps only an audit trail, not a
	// queryable path index.
	redactedPath, err := outputManager.CreateMirroredPath(cfg.FilePath)
	if err != nil {
		return nil, fmt.Errorf("failed to compute output path: %w", err)
	}

	// Run the worker pool WITH the redaction manager so it performs inline
	// redaction and writes the output file.
	jobConfig := &parallel.JobConfig{
		EnableRedaction:   true,
		RedactionStrategy: strategy,
	}
	pp := parallel.NewParallelProcessor(observer)
	matches, stats, err := pp.ProcessFilesWithProgressCtx(ctx,
		[]string{cfg.FilePath}, validatorsList, fileRouter, jobConfig, redactionManager, nil)
	if err != nil {
		return nil, fmt.Errorf("redaction processing failed: %w", err)
	}

	// A file whose findings could not be redacted must be a hard error, never a
	// result. Returning success here would hand the caller a path its own doc
	// comment calls safe to share while the sensitive values sit in it verbatim
	// — and RedactionCount would read 0, indistinguishable from a genuinely
	// clean file. Checked BEFORE the clean-file passthrough below precisely
	// because that passthrough copies the original: reaching it with a file that
	// has unredacted findings is what turned this into a silent cleartext copy.
	if stats != nil && len(stats.UnredactedFiles) > 0 {
		// A strategy the format refuses keeps its sentinel (#863), so pkg/scan's
		// ErrStrategyNotSupported matches with errors.Is. Same text either way: Reason is Err.Error().
		if d := stats.UnredactedFiles[0]; errors.Is(d.Err, redactors.ErrStrategyNotSupported) {
			return nil, fmt.Errorf("could not redact %s: %w", d.FilePath, d.Err)
		}
		return nil, fmt.Errorf("could not redact %s: %s",
			stats.UnredactedFiles[0].FilePath, stats.UnredactedFiles[0].Reason)
	}

	// The same three channels --fail-on-incomplete counts, read the way ScanFile reads them
	// (#770). Checked BEFORE the passthrough for the reason the check above is: the passthrough
	// copies the original, and a file that was not fully examined is not known to be clean.
	incomplete, incompleteReason := coverageOf(stats)

	// The worker pool only writes an output file when there is at least one
	// match to redact. For a clean file (no findings), copy the original to the
	// output path so callers always have a file to hand off — a clean document
	// is safe to share as-is.
	//
	// A file that was NOT fully examined gets no passthrough: "no findings" there means
	// "none found before coverage was cut", and copying it is how an unparseable .pdf, or a
	// log CLOUD_RESOURCES declined for size, came back byte-identical at err == nil. If the
	// partial scan did mask something, the copy the pool wrote is kept, as --file keeps it.
	if _, statErr := os.Stat(redactedPath); statErr != nil {
		switch {
		case len(matches) > 0:
			return nil, fmt.Errorf("redaction did not produce an output file at %s: %w", redactedPath, statErr)
		case incomplete:
			redactedPath = ""
		default:
			if copyErr := copyFile(cfg.FilePath, redactedPath); copyErr != nil {
				return nil, fmt.Errorf("failed to copy clean file to output: %w", copyErr)
			}
		}
	}

	res := &RedactResult{
		RedactedFilePath: redactedPath,
		RedactionCount:   len(matches),
		Strategy:         strategy.String(),
		Matches:          matches,
		ConfigWarnings:   configWarnings,
	}
	if incomplete {
		res.Incomplete = true
		res.IncompleteReason = incompleteReason
		res.NotExamined = collectNotExamined(stats)
		return res, IncompleteRedactionError(ctx, ErrRedactionIncomplete, res.NotExamined)
	}
	return res, nil
}

// IncompleteRedactionError builds the error a redaction sink returns for a file it did not fully
// examine: sentinel, then the first not-examined record's path, taxonomy cause ("coverage cut
// short", "cannot parse", ...) and detail. When ctx is done -- the caller's deadline or
// cancellation is what cut the scan short -- its error is wrapped too, so
// errors.Is(err, context.Canceled) and errors.Is(err, context.DeadlineExceeded) hold. The
// sentinel is the caller's so each public package wraps its own (pkg/scan.ErrIncomplete).
// Payload-free: paths, causes and guard messages only.
func IncompleteRedactionError(ctx context.Context, sentinel error, ne []NotExaminedFile) error {
	what := "file not fully examined"
	cerr := ctx.Err()
	if len(ne) > 0 {
		what = ne[0].Path
		if ne[0].Cause.Known() {
			what += ": " + ne[0].Cause.String()
		}
		// The ctx error is wrapped below; repeating it as the detail would print it twice.
		if ne[0].Detail != "" && (cerr == nil || ne[0].Detail != cerr.Error()) {
			what += ": " + ne[0].Detail
		}
		if len(ne) > 1 {
			what += fmt.Sprintf(" (and %d more)", len(ne)-1)
		}
	}
	if cerr != nil {
		return fmt.Errorf("%w: %s: %w", sentinel, what, cerr)
	}
	return fmt.Errorf("%w: %s", sentinel, what)
}

// copyFile copies src to dst, creating parent directories as needed. Used to
// pass through a clean (no-findings) file so there is always an output to share.
func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src) // #nosec G304 - src is a caller-provided scan target
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.Create(dst) // #nosec G304 - dst is under the caller's output dir
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

// NewDefaultRedactionManager builds a RedactionManager with the standard
// manager config and all format-aware redactors registered (plaintext/CSV/JSON,
// PDF, Office, image-metadata). It is the single source of truth for redaction
// setup, shared by the CLI (cmd/main.go) and core.RedactFile so the manager
// config and the set of registered redactors never drift between them.
//
// Adding a new redactor or changing manager tuning is a one-line change here.
// It returns the manager and its output manager (callers need the latter to
// compute mirrored output paths).
// RedactionCapabilities reports which file types this build can actually redact.
//
// Built from the SAME registry the scan path builds, by constructing the default manager and asking
// it — so a redactor added, removed or re-declared shows up here without a second list to maintain.
// That is the point: the documentation guards read this, and the previous arrangement had the
// capability implied by code in one package while four documentation files asserted it in prose,
// with nothing connecting the two (#686).
//
// outputDir is a scratch directory the manager needs in order to exist; nothing is written to it by
// this call, which only reads declarations.
// kept: the documentation tests (core and cmd) derive the supported-format tables from it.
func RedactionCapabilities(outputDir string) (redactors.Capabilities, error) {
	manager, _, err := NewDefaultRedactionManager(outputDir, redactors.RedactionSimple, nil)
	if err != nil {
		return redactors.Capabilities{}, err
	}
	return manager.Capabilities(), nil
}

func NewDefaultRedactionManager(outputDir string, strategy redactors.RedactionStrategy,
	observer observability.Observer) (*redactors.RedactionManager, *redactors.OutputStructureManager, error) {

	outputManager, err := redactors.NewOutputStructureManager(outputDir, observer)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create output manager: %w", err)
	}

	manager := redactors.NewRedactionManagerWithConfig(outputManager, observer,
		&redactors.RedactionManagerConfig{
			DefaultStrategy:         strategy,
			MaxConcurrentRedactions: 4,
			EnableBatchProcessing:   true,
			BatchSize:               100,
			RetryAttempts:           3,
			RetryDelay:              time.Second * 2,
			EnableAuditTrail:        true,
			FailureHandling:         redactors.FailureHandlingGraceful,
		})

	officeRedactor := office.NewOfficeRedactor(outputManager, observer)

	for _, r := range []redactors.Redactor{
		plaintext.NewPlainTextRedactor(outputManager, observer),
		pdf.NewPDFRedactor(outputManager, observer),
		officeRedactor,
		legacyole.NewLegacyOLERedactor(outputManager, observer),
		image.NewImageMetadataRedactor(outputManager, observer),
		audio.NewAudioRedactor(outputManager, observer),
		video.NewVideoRedactor(outputManager, observer),
		// SVG. Registered SEPARATELY from plaintext although the substitution is the
		// same, because the worker pool prefers RedactContent (the extracted text) over
		// RedactDocument (the file), and SVG extraction is lossy by design -- prose
		// nodes only. Measured on a 479-byte drawing: routed to the plaintext redactor,
		// the "redacted" output was five lines of prose with no <svg> element at all.
		// See internal/redactors/svg and #314.
		svgredactor.NewSVGRedactor(outputManager, observer),
		// RTF. Registered separately for exactly the same reason as SVG, and the failure was
		// measured the same way: RTF extraction is lossy by design (document destinations
		// only), so routing it to the plaintext redactor writes the EXTRACTED PROSE over the
		// file. Measured on a 115-byte RTF, the "redacted" output was two lines of text with
		// no {\rtf header, no font table and no control words, and `textutil -convert txt`
		// read 0 bytes back out of it. See internal/redactors/rtf and #421.
		rtfredactor.NewRTFRedactor(outputManager, observer),
	} {
		if err := manager.RegisterRedactor(r); err != nil {
			return nil, nil, fmt.Errorf("failed to register redactor %s: %w", r.GetName(), err)
		}
	}

	// Let the Office redactor descend into files embedded inside a document.
	//
	// Injected AFTER registration because the dispatcher is the manager that owns
	// every redactor, and an embedded part is routed by type exactly as a top-level
	// file is: an embedded .docx to this same redactor, a .jpg to the image
	// redactor, a .doc to the legacy OLE one. Without this call the Office redactor
	// still runs, but reports any embedded part holding a reported value as
	// unredacted rather than silently shipping it.
	//
	// The manager bounds the recursion (embedded.MaxDepth), so registering the
	// Office redactor with a dispatcher that can route back to it is not unbounded.
	officeRedactor.SetEmbeddedRedactor(manager)

	return manager, outputManager, nil
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package parallel

import (
	"context"
	"errors"
	"fmt"
	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	"github.com/awslabs/ferret-scan/v2/internal/redactverify"
	"github.com/awslabs/ferret-scan/v2/internal/resilience"
	"github.com/awslabs/ferret-scan/v2/internal/router"
)

// WorkerPool manages parallel file processing with enhanced error handling
type WorkerPool struct {
	workers      int
	jobs         chan *Job
	results      chan *Result
	wg           sync.WaitGroup
	ctx          context.Context
	cancel       context.CancelFunc
	observer     observability.Observer
	retryManager *resilience.RetryManager

	// bytesLimiter bounds total in-flight validator content across workers when
	// a JobConfig sets MaxLiveBytes (v2 gap 2.3). It is built once from the first
	// job's config (all jobs in a run share one config) and is nil until then; a
	// nil/disabled limiter makes AcquireBytes/ReleaseBytes no-ops, so the default
	// path is byte-identical.
	bytesLimiterOnce sync.Once
	bytesLimiter     *execguard.BytesLimiter

	// filenameCache memoizes per-component filename validation for the run;
	// see filename_scan.go.
	filenameCache sync.Map
}

// Job represents a file processing task
type Job struct {
	FilePath         string
	Validators       []detector.Validator
	JobID            string
	FileRouter       *router.FileRouter
	Config           *JobConfig
	RedactionManager *redactors.RedactionManager // Add redaction manager to job
}

// JobConfig holds configuration for job processing
type JobConfig struct {
	Debug bool

	// Dual-path validation configuration
	EnableDualPath bool

	// Redaction configuration
	EnableRedaction bool
	// RedactionStrategy is the parsed strategy, not its name. Every edge that
	// accepts a name (the CLI flag, a config file, FERRET_* variables, pkg/scan)
	// parses it strictly once and hands the typed value down, so no site in this
	// pool re-parses a string and falls back to a default on a typo (#772). The
	// zero value is RedactionSimple, the strategy that keeps nothing of the
	// original; performInlineRedaction still refuses a value outside the
	// definition.
	RedactionStrategy  redactors.RedactionStrategy
	RedactionOutputDir string

	// SuppressionFilter reports whether a match is suppressed by a rule. When set, redaction is
	// given only the matches for which it returns false.
	//
	// WHY REDACTION HAS TO KNOW. Suppression used to be applied after this pool had already run, so
	// the redactor received every match and rewrote the spans of findings the user had explicitly
	// suppressed. Measured on a file with two suppressed findings: the report said
	// `results: [] / suppressed: 2` while the redacted copy came back with both spans replaced. The
	// two channels also disagreed — the --stdin path filters before redacting, so the same input and
	// the same rules left the values intact there and rewrote them here.
	//
	// A FUNC VALUE, not the suppression manager: internal/parallel has no business importing
	// internal/suppressions, and a predicate is the whole of what redaction needs. Nil means "nothing
	// is suppressed", which is the historical behaviour for every embedder that does not set it.
	//
	// The consequence is deliberate and is the documented rule: suppressing a finding excludes it
	// from redaction as well as from the report — unsuppress to include it again. Under the sink rule
	// that is a real cost, so cmd discloses the count on stderr rather than leaving it silent (#697).
	SuppressionFilter func(detector.Match) bool

	// JobTimeout bounds the per-file processing time (preprocessing +
	// validation). The zero value falls back to DefaultJobTimeout (5 minutes),
	// preserving historical behavior. A long-running embedder (e.g. the web
	// server) can tighten this so a single pathological file cannot delay batch
	// completion for the full default window.
	JobTimeout time.Duration

	// ValidatorBudgets optionally bounds per-validator execution (time and/or
	// match count), keyed by validator name. Nil/empty = disabled = historical
	// behavior. Attached to the per-file job context so the dispatch chokepoint
	// (execguard.ValidateContent) can enforce each validator's budget.
	ValidatorBudgets map[string]execguard.ValidatorBudget

	// MaxLiveBytes optionally caps the total bytes of extracted content held in
	// memory across concurrently validating files (v2 gap 2.3 "admission"
	// slice). Zero/negative = disabled = historical behavior (bounded only by
	// the per-file 100MB size gate × worker count). A memory-constrained
	// embedder (e.g. Lambda) can set this so N concurrent large files cannot
	// multiply memory past a fixed envelope. Enforced by the worker pool's
	// shared execguard.BytesLimiter around the validation phase.
	MaxLiveBytes int64

	// ctx is the caller's context, set only by ProcessFilesWithProgressCtx on its own copy
	// of the JobConfig: each file's job context is rooted at it, so a caller's deadline or
	// cancellation reaches the validators (#770). Nil means the historical root.
	//
	// A field rather than a parameter, against the usual rule, because
	// ProcessFilesWithProgress's signature is shared with cmd/main.go and the goroutine that
	// submits the jobs is audited by internal/goroutineguard under that function's name.
	// Unexported, so a caller's struct literal cannot set it.
	ctx context.Context
}

// DefaultJobTimeout is the per-file processing ceiling used when
// JobConfig.JobTimeout is unset. A stalled validator on one file cannot block
// the whole batch beyond this (the scan returns partial results for that file).
const DefaultJobTimeout = 5 * time.Minute

// Result represents processing results
type Result struct {
	JobID    string
	FilePath string
	Matches  []detector.Match
	Error    error
	Duration time.Duration

	// ValidationError is the error returned by the validator run for this file,
	// if any (e.g. a validator timed out or the scan context was cancelled). It
	// is ALWAYS captured — unlike the historical behavior where the validator
	// error was only retained under --debug — so callers can report degraded
	// coverage on every run (v2 Phase 4). It is kept SEPARATE from Error: a
	// validator error does not make the file's matches invalid (the file was
	// read and partially scanned), so it must not trip the matches-discard path
	// that Error drives in parallel_processor. Nil when validation completed.
	ValidationError error

	// RedactionError is the error from the post-scan redaction step, if any
	// (e.g. no redactor is registered for this file's extension, or writing the
	// redacted copy failed). Like ValidationError it is kept SEPARATE from
	// Error, and for the same reason turned up the other way round: redaction
	// runs strictly AFTER the file has been read, extracted and validated, so a
	// redaction failure cannot invalidate matches that were already found.
	// Folding it into Error made the collector discard them — the file's
	// findings vanished from every output while the run still reported success.
	// Nil when redaction was disabled, skipped (no matches) or succeeded.
	RedactionError error

	// ExtractionCause classifies ExtractionWarning, and FailureCause classifies Error.
	//
	// Both are stated by the producer rather than inferred downstream. Before this, the consumer
	// recovered a cause by pattern-matching the prose, and measured against the real strings 8 of 14
	// came back wrong — including a stat failure on ELOOP reported as "coverage cut short" and a
	// worker panic reported the same way, when neither is a partial scan.
	ExtractionCause coverage.Cause
	FailureCause    coverage.Cause

	// ExtractionWarning is a payload-free note that extraction succeeded but
	// yielded suspiciously nothing — currently, a container whose format carries a
	// document body from which no body text came out. Like the two errors above it
	// is kept out of Error so the file's matches survive; unlike them it is not an
	// error at all, only a coverage signal. Empty on a normal extraction.
	ExtractionWarning string

	// Redaction results
	RedactionResult *redactors.RedactionResult
	RedactedPath    string
}

// NewWorkerPool creates a new worker pool with resilience features
func NewWorkerPool(workers int, observer observability.Observer) *WorkerPool {
	ctx, cancel := context.WithCancel(context.Background())

	// Initialize resilience components
	retryManager := resilience.NewRetryManager()

	// Configure retry policies for different operations
	retryManager.SetConfig("file_processing", resilience.DefaultRetryConfig())

	return &WorkerPool{
		workers:      workers,
		jobs:         make(chan *Job, workers*2),
		results:      make(chan *Result, workers*2),
		ctx:          ctx,
		cancel:       cancel,
		observer:     observer,
		retryManager: retryManager,
	}
}

// Start initializes worker goroutines
func (wp *WorkerPool) Start() {
	for i := 0; i < wp.workers; i++ {
		wp.wg.Add(1)
		go wp.worker(i)
	}
}

// Stop gracefully shuts down the worker pool
func (wp *WorkerPool) Stop() {
	wp.wg.Wait()
	close(wp.results)
	wp.cancel()
}

// Submit adds a job to the queue, blocking until either the job is accepted
// or the pool's context is cancelled. The previous implementation had a
// `default` branch that fell into an identical inner select, which had no
// behavioral effect — both forms block until the channel has room or the
// context cancels — but obscured the intent.
func (wp *WorkerPool) Submit(job *Job) {
	select {
	case wp.jobs <- job:
	case <-wp.ctx.Done():
	}
}

// Results returns the results channel
func (wp *WorkerPool) Results() <-chan *Result {
	return wp.results
}

// worker processes jobs from the queue
func (wp *WorkerPool) worker(id int) {
	defer wp.wg.Done()

	for job := range wp.jobs {
		result := wp.safeProcessJob(job, id)

		select {
		case wp.results <- result:
		case <-wp.ctx.Done():
			return
		}
	}
}

// safeProcessJob wraps processJob with panic recovery to prevent worker goroutine
// death from deadlocking the result collection loop.
func (wp *WorkerPool) safeProcessJob(job *Job, workerID int) (result *Result) {
	defer func() {
		if r := recover(); r != nil {
			result = &Result{
				FilePath: job.FilePath,
				// A panic left the file unscanned. Not "cut short": nothing partial survived.
				FailureCause: coverage.CauseUnparseable,
				Error:        fmt.Errorf("worker %d panic processing %s: %v", workerID, job.FilePath, r),
			}
		}
	}()
	return wp.processJob(job, workerID)
}

// liveBytesLimiter returns the shared live-bytes admission gate for this run,
// building it once from the job's MaxLiveBytes (all jobs in a run share one
// JobConfig). Returns nil when no budget is configured so callers skip the gate
// entirely (byte-identical default path). A disabled BytesLimiter would also be
// a no-op, but returning nil avoids the acquire/defer overhead on the hot path.
func (wp *WorkerPool) liveBytesLimiter(job *Job) *execguard.BytesLimiter {
	if job == nil || job.Config == nil || job.Config.MaxLiveBytes <= 0 {
		return nil
	}
	wp.bytesLimiterOnce.Do(func() {
		wp.bytesLimiter = execguard.NewBytesLimiter(job.Config.MaxLiveBytes)
	})
	return wp.bytesLimiter
}

// processJob executes a single job with resilience features
func (wp *WorkerPool) processJob(job *Job, workerID int) *Result {
	start := time.Now()

	var finishTiming func(bool, map[string]interface{})
	if wp.observer != nil {
		finishTiming = wp.observer.StartTiming("worker_pool", "process_job", job.FilePath)
	}

	var allMatches []detector.Match
	var lastError error
	var validationErr error // captured for Result.ValidationError, always (not just --debug)
	var redactionErr error  // captured for Result.RedactionError; never folded into lastError
	var processedContent *preprocessors.ProcessedContent

	// failureCause classifies lastError, stated where the failure happens.
	//
	// Measured against the consumer's prose classifier, 6 of the 7 ways this function can fail were
	// labelled "coverage cut short" — which asserts the file was PARTLY scanned. A stat failure on
	// ELOOP, a missing router and a worker panic are none of them partial scans, and the operator's
	// action differs for each.
	var failureCause coverage.Cause

	// Wrap file processing with resilience
	processWithResilience := func(ctx context.Context) error {
		if job.FileRouter == nil {
			// Nothing about the file was learned; it was never opened.
			failureCause = coverage.CauseUnreadable
			return resilience.NewPermanentError("no file router available", nil)
		}

		// The caller's context is already done (#770): do not open the file. Extraction
		// cannot be interrupted once it starts (a preprocessor takes no context), so this
		// is the last point at which a cancellation saves the work. Recorded as a
		// cut-short, like a job that fails to acquire its live-bytes budget below, so the
		// file reaches IncompleteFiles rather than vanishing.
		if cerr := ctx.Err(); cerr != nil {
			validationErr = cerr
			return nil
		}

		processingCtx, err := job.FileRouter.CreateProcessingContext(job.FilePath, job.Config.Debug)
		if err != nil {
			// This is the stat: the file could not be inspected, so nothing about it is known.
			// Stated rather than left to the errno TEXT, which is why ELOOP, EIO and ENAMETOOLONG
			// were all reported as "coverage cut short" — the classifier only recognises
			// "permission denied" and "no such file", so every other errno fell to its default.
			failureCause = coverage.CauseUnreadable
			return resilience.ClassifyError(err)
		}

		// Live-bytes admission gate (v2 gap 2.3): reserve this file's bytes against
		// the shared budget BEFORE reading/extracting it, and release after the
		// whole job (preprocessing + validation). Acquiring here — rather than
		// after ProcessFile — is what actually bounds peak memory: the dominant
		// resident term is the extracted content ProcessFile materializes, so a
		// worker must block before reading a large file when the budget is full,
		// not after it is already in memory. Sized by the on-disk file size (the
		// admission estimate available pre-read); extraction can expand text
		// beyond this, but the per-file 100MB gate and the Office decompression
		// bound (gap 2.4) cap that separately. When no budget is configured the
		// limiter is disabled and Acquire/Release are no-ops, so the default path
		// is byte-identical. If ctx is cancelled while waiting for budget, skip the
		// file and record the context error so coverage is reported incomplete.
		if bl := wp.liveBytesLimiter(job); bl != nil {
			if aerr := bl.AcquireBytes(ctx, processingCtx.FileSize); aerr != nil {
				validationErr = aerr
				return nil
			}
			defer bl.ReleaseBytes(processingCtx.FileSize)
		}

		// Use standard retry for local file processing
		err = wp.retryManager.Retry(ctx, "file_processing", func(ctx context.Context) error {
			var procErr error
			processedContent, procErr = job.FileRouter.ProcessFile(job.FilePath, processingCtx)
			return procErr
		})

		if err != nil {
			// The router opened the file and no preprocessor produced content from it: its
			// "all preprocessors failed for file" error (router.processFileInternal), the only
			// failure ProcessFile reports once the stat above has succeeded, besides the
			// unregistered-type refusal, which is the same fact about the bytes. Left unset, the
			// cause reached the web as none at all (12 public corpus files, #924) and the CLI
			// recovered it from the prose. A cut-short error (the retry giving up on a
			// cancellation, say) is not a parse failure and stays to the consumer's classifier.
			if !execguard.IsCoverageCutShort(err) {
				failureCause = coverage.CauseUnparseable
			}
			return err
		}

		if processedContent == nil {
			// Every preprocessor declined or produced nothing usable: the bytes did not yield content.
			failureCause = coverage.CauseUnparseable
			return resilience.NewTransientError("no content processed", nil)
		}

		// Run validators with error isolation. Capture the validator error
		// unconditionally into validationErr (surfaced via Result.ValidationError
		// regardless of --debug) so callers can report degraded coverage. We do
		// NOT promote it to lastError: a validator error/timeout does not make
		// this file's already-gathered matches invalid, so it must not trip the
		// fatal-error path (which discards the file's matches downstream).
		matches, verr := RunValidators(ctx, job.Validators, processedContent, DefaultValidatorRetryStrategy())
		if verr != nil {
			validationErr = verr
		}

		// The name is scanned as well as the content: a clean-content file
		// named with an SSN is a disclosure the content validators cannot
		// see. See filename_scan.go.
		allMatches = append(matches, wp.scanFilenameComponents(ctx, job.Validators, job.FilePath)...)
		return nil
	}

	// Execute with timeout context. Per-file budget is configurable; the zero
	// value preserves the historical 5-minute ceiling.
	jobTimeout := DefaultJobTimeout
	if job.Config != nil && job.Config.JobTimeout > 0 {
		jobTimeout = job.Config.JobTimeout
	}
	// Rooted at the caller's context when there is one (#770), so its deadline or
	// cancellation reaches this file's validators; otherwise at the pool's, as before.
	// The pool's context itself stays the pool's (see ProcessFilesWithProgressCtx).
	parent := wp.ctx
	if job.Config != nil && job.Config.ctx != nil {
		parent = job.Config.ctx
	}
	jobCtx, cancel := context.WithTimeout(parent, jobTimeout)
	defer cancel()
	// Attach per-validator budgets (no-op when nil/empty — byte-identical path).
	if job.Config != nil {
		jobCtx = execguard.WithBudgets(jobCtx, job.Config.ValidatorBudgets)
	}

	err := processWithResilience(jobCtx)
	if err != nil {
		lastError = err
	}

	// Perform redaction if enabled and we have matches
	var redactionResult *redactors.RedactionResult
	var redactedPath string

	if job.Config.EnableRedaction && job.RedactionManager != nil && len(allMatches) > 0 && processedContent != nil {
		// Perform redaction using the same extracted content. A failure here is
		// recorded in redactionErr ONLY — it must never reach lastError. This
		// step runs after the file has already been read, extracted and
		// validated, so the matches in allMatches are complete and correct
		// regardless of whether a redacted copy could be produced. Promoting a
		// redaction failure to Result.Error made the collector take its
		// error branch, which drops the file's matches and does not count the
		// file: a source file with no registered redactor (.go, .py, ...) had
		// its findings erased from every output format while the scan still
		// reported "0 skipped" and exited 0.
		// Only unsuppressed matches reach the redactor. See JobConfig.SuppressionFilter.
		// Filename findings are never redactable: their spans index a path
		// component, not the document (see isFilenameMatch).
		redactable := make([]detector.Match, 0, len(allMatches))
		for _, m := range allMatches {
			if !isFilenameMatch(m) {
				redactable = append(redactable, m)
			}
		}
		if job.Config.SuppressionFilter != nil {
			redactable = make([]detector.Match, 0, len(allMatches))
			for _, m := range allMatches {
				if !job.Config.SuppressionFilter(m) {
					redactable = append(redactable, m)
				}
			}
		}
		redactionResult, redactedPath, err = wp.performInlineRedaction(job, redactable, processedContent)
		if err != nil {
			redactionErr = err
		}
	}

	duration := time.Since(start)

	if finishTiming != nil {
		finishTiming(lastError == nil, map[string]interface{}{
			"worker_id":       workerID,
			"match_count":     len(allMatches),
			"duration_ms":     duration.Milliseconds(),
			"had_error":       lastError != nil,
			"redacted":        redactionResult != nil,
			"redaction_error": redactionErr != nil,
		})
	}

	var extractionWarning string
	var extractionCause coverage.Cause
	if processedContent != nil {
		extractionWarning = processedContent.ExtractionWarning
		extractionCause = processedContent.ExtractionCause
	}

	return &Result{
		JobID:             job.JobID,
		FilePath:          job.FilePath,
		Matches:           allMatches,
		Error:             lastError,
		ValidationError:   validationErr,
		RedactionError:    redactionErr,
		ExtractionWarning: extractionWarning,
		ExtractionCause:   extractionCause,
		FailureCause:      failureCause,
		Duration:          duration,
		RedactionResult:   redactionResult,
		RedactedPath:      redactedPath,
	}
}

// performInlineRedaction performs redaction using the already-extracted content
func (wp *WorkerPool) performInlineRedaction(job *Job, matches []detector.Match, processedContent *preprocessors.ProcessedContent) (*redactors.RedactionResult, string, error) {
	// The strategy arrives parsed (see JobConfig.RedactionStrategy). A value
	// outside the definition is a caller bug, and the one thing it must not do is
	// quietly become some other strategy.
	strategy := job.Config.RedactionStrategy
	if !strategy.Valid() {
		return nil, "", fmt.Errorf("redaction strategy %d is not one of %v", int(strategy), redactors.RedactionStrategyNames)
	}

	// Create output path
	outputPath, err := job.RedactionManager.GetOutputManager().CreateMirroredPath(job.FilePath)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create output path: %w", err)
	}

	// Get the redactor for the file, refused when it does not declare the strategy (#863): the
	// declaration is enforced here, where every top-level file is dispatched, rather than left to
	// each redactor to remember. A refusal is not a selection failure, so it is returned as the
	// gate words it, naming the strategy and the ones the redactor takes.
	redactor, err := job.RedactionManager.RedactorFor(job.FilePath, strategy, matches)
	if errors.Is(err, redactors.ErrStrategyNotSupported) {
		return nil, "", err
	}
	if err != nil {
		return nil, "", fmt.Errorf("failed to get redactor: %w", err)
	}

	// Check if redactor supports content-based redaction
	if contentRedactor, ok := redactor.(interface {
		RedactContent(content *preprocessors.ProcessedContent, outputPath string, matches []detector.Match, strategy redactors.RedactionStrategy) (*redactors.RedactionResult, error)
	}); ok {
		// Use content-based redaction (new interface)
		result, err := contentRedactor.RedactContent(processedContent, outputPath, matches, strategy)
		if err == nil && result != nil {
			if vErr := verifyWrittenOutput(result, outputPath, matches); vErr != nil {
				return nil, outputPath, vErr
			}
			// Add redaction result to the redaction manager's index
			job.RedactionManager.AddRedactionResult(job.FilePath, outputPath, result)
		}
		return result, outputPath, err
	} else {
		// Fallback to file-based redaction (existing interface)
		result, err := redactor.RedactDocument(job.FilePath, outputPath, matches, strategy)
		if err == nil && result != nil {
			if vErr := verifyWrittenOutput(result, outputPath, matches); vErr != nil {
				return nil, outputPath, vErr
			}
			// Add redaction result to the redaction manager's index
			job.RedactionManager.AddRedactionResult(job.FilePath, outputPath, result)
		}
		return result, outputPath, err
	}
}

// verifyWrittenOutput is THE FLOOR: it reads back what a redactor actually wrote and refuses the
// result if a reported value is still in it.
//
// This is applied at the dispatch point rather than inside each redactor, which is the whole of #459.
// Verification was per-redactor policy, so four verified and three did not, and every new redactor had
// to remember. #449 was the case where one forgot: tagmeta.Residual searched only the ranges it had
// rewritten, so a value surviving OUTSIDE them was invisible by construction, and a file containing a
// reported SSN was written with Success: true at exit 0.
//
// It is a FLOOR, never a replacement. It reads raw bytes, so it cannot inflate a zip member or walk a
// box tree; office and tagmeta keep their format-aware checks and run first. What this adds is that
// omission is no longer a way to skip verification.
//
// Refusing on failure matches every redactor that already verifies. The output file is removed, so a
// file that would look redacted and is not cannot be left on disk for something else to pick up — the
// caller reports the refusal through the unredacted-files channel, which names the path and the cause.
//
// A redactor that wrote nothing (pdf refuses outright) or chose a different name is handled by
// preferring result.RedactedFilePath, because trusting the guess would read the WRONG file and pass
// vacuously. An unreadable output is not treated as clean for the same reason.
func verifyWrittenOutput(result *redactors.RedactionResult, outputPath string, matches []detector.Match) error {
	if result == nil || !result.Success {
		return nil // the caller's existing failure handling owns this
	}
	written := result.RedactedFilePath
	if written == "" {
		written = outputPath
	}
	raw, err := os.ReadFile(written) // #nosec G304 -- the path this run just asked a redactor to write
	if err != nil {
		if os.IsNotExist(err) {
			// Nothing was written. A redactor that refuses outright is a legitimate outcome and its
			// own error path reports it; there are no bytes to verify.
			return nil
		}
		return fmt.Errorf("reading back redacted output %s to verify it: %w", filepath.Base(written), err)
	}
	residual := redactverify.ResidualTypes(raw, matches)
	if len(residual) == 0 {
		return nil
	}
	// Remove the output before reporting, so a file that looks redacted and is not cannot be
	// consumed by anything downstream.
	if rmErr := os.Remove(written); rmErr != nil && !os.IsNotExist(rmErr) {
		return fmt.Errorf("redacted output %s still holds reported value(s) of type %s, and it could "+
			"not be removed (%v); treat the file at that path as UNREDACTED",
			filepath.Base(written), strings.Join(residual, ", "), rmErr)
	}
	return fmt.Errorf("redacted output %s still holds reported value(s) of type %s; refusing to write "+
		"a file that would look redacted", filepath.Base(written), strings.Join(residual, ", "))
}

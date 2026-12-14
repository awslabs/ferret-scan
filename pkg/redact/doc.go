// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package redact is the public API for combined detect-and-redact in one call.
// It is built for callers (Lambda handlers, sidecars, gRPC servers, batch jobs)
// that want to scan and redact text in a single step with a pre-warmed, reusable
// Engine — no subprocess, no filesystem, no payload leakage.
//
// For detection-only (without redaction), or for file-based scanning/redaction,
// use the sibling package pkg/scan which separates the two concerns:
//
//   - scan.ScanText — detect sensitive data in a string (no disk)
//   - scan.ScanFile — detect in a file (PDF/DOCX/images/text — 90+ types)
//   - scan.RedactText — mask findings in a string given pre-computed findings
//   - scan.RedactFile — write a redacted copy of the same file type
//   - scan.CanProcessFile — check if a file type is supported
//   - scan.CheckNames — list canonical validator IDs
//
// This package (pkg/redact) combines detection + in-memory text redaction for
// the common one-call use case, with a pre-built validator graph for warm-path
// performance. Use it when you need both detection and redaction and want the
// fastest per-request latency on repeated calls.
//
// One capability difference is worth knowing up front: this package builds its
// validator set with no project config (validator-specific tuning is a v2
// concern), so the two validators whose detection depends on config or on
// filesystem access are unavailable here and are excluded from
// ValidCheckNames — METADATA (needs a file to read metadata from) and
// SOCIAL_MEDIA (ships no built-in patterns; platform patterns come only from
// validators.social_media.platform_patterns in a config file). pkg/scan loads
// project config and supports both.
//
// Result.Redacted is valid UTF-8 for every input. Text that is not valid UTF-8 is read as the CLI reads a
// file or standard input holding the same bytes, and Redacted is that text with its values masked (a
// single-byte text as its letters, otherwise one U+FFFD for each byte that is not valid UTF-8). The CLI
// writes a file and standard input back byte for byte; this package does not.
//
// # Design goals
//
//   - Reusable Engine. Validators, the Detector facade and its dual-path
//     bridge are constructed once via NewEngine and reused for every
//     subsequent Redact call. Per-request setup cost is zero on warm
//     paths; constructing an Engine on every call (the way the CLI's
//     stdin path does today) is roughly an order of magnitude slower
//     than the actual scan on small payloads.
//
//   - Safe by default. The public API has no constructor that loads a
//     suppression file from disk. If a caller wants to suppress findings,
//     they pass an explicit []Rule on the per-request Options. This
//     forecloses the multi-tenant footgun where a misconfigured server
//     accidentally pulls a tenant-scoped suppression file and lets
//     suppressed (i.e. owner-approved) findings flow through unredacted.
//
//   - Minimal Result surface. Result.Findings exposes type, line number,
//     and confidence — not the matched substring or any free-form metadata.
//     Callers who want the matched bytes opt in via FindingsWithMatchText.
//     Result.AuditRecord returns a payload-free structured summary
//     suitable for WORM-safe audit logging (no offsets, no substrings,
//     no PII positions).
//     Printing a Result or a Request is payload-free too: both implement
//     fmt.Formatter and slog.LogValuer, so %v, %+v, %#v, fmt.Errorf and
//     slog show counts and byte lengths, never the matched text, the
//     redacted body or the input.
//
//   - Configurable log writer. Engine and the underlying scanner write
//     no observability output by default; pass an io.Writer in
//     EngineOptions.LogWriter (typically os.Stderr in dev, io.Discard
//     in production) to capture progress lines. This keeps CloudWatch
//     and other log sinks free of payload bytes by construction.
//
// # Thread safety
//
// An Engine is safe for concurrent use by multiple goroutines. Validators
// are stateless after construction. The shared internal state is the
// dual-path bridge's metrics: every Redact call updates its counters and
// timings under the bridge's mutexes (DualPathMetrics and
// DocumentValidationMetrics in internal/validators/dual_path_bridge.go),
// so those short updates serialize across goroutines; the registered
// validators are read under a read lock. Workloads with high request
// concurrency should pool engines (one per worker, sized to
// runtime.GOMAXPROCS()) rather than sharing a single engine across all
// goroutines.
//
// AWS Lambda receives at most one in-flight request per execution
// environment by default, so contention never materializes for that
// deployment shape — a single Engine constructed in init() and reused
// for every invocation is the recommended pattern.
//
// # Incomplete coverage
//
// Check the error before using Result.Redacted. When the scan does not examine all
// of the text, Redact returns an error wrapping ErrIncomplete, and the cause with
// it, alongside a non-nil Result whose Incomplete and IncompleteReason (also on
// AuditRecord) say so. That happens when ctx is already done, when its deadline
// fires or it is cancelled mid-scan, when a validator declines the input
// (CLOUD_RESOURCES refuses more than 5 MiB), when the engine's own 5-minute
// ceiling fires, and when a validator fails. The partial Result masks only what
// was found before the cut, so its Redacted can still hold values in clear: log
// the audit record and fail the request, as examples/lambda-redact does. Before
// #770 each of these returned the text at err == nil.
//
// errors.Is(err, context.DeadlineExceeded) and errors.Is(err, context.Canceled)
// keep working for a caller's ctx.
//
// # Versioning
//
// This package is versioned with the ferret-scan module. Breaking changes
// will be reflected in a major version bump. Callers should always use
// `defer engine.Close()` even though v1 implementations are no-ops; future
// versions may run background goroutines for metric flushing or signal
// aggregation, and Close becomes mandatory at that point.
//
// # Example
//
//	package main
//
//	import (
//	    "context"
//	    "log"
//
//	    "github.com/awslabs/ferret-scan/v2/pkg/redact"
//	)
//
//	func main() {
//	    engine, err := redact.NewEngine(redact.EngineOptions{
//	        Checks:   []string{"CREDIT_CARD", "EMAIL"},
//	        Strategy: redact.FormatPreserving,
//	    })
//	    if err != nil {
//	        log.Fatal(err)
//	    }
//	    defer engine.Close()
//
//	    result, err := engine.Redact(context.Background(), redact.Request{
//	        Text:  "card 5500-0000-0000-0004 from alice@example.com",
//	        Label: "req-abc-123",
//	    })
//	    if err != nil {
//	        // Includes redact.ErrIncomplete: never use result.Redacted here.
//	        log.Fatal(err)
//	    }
//
//	    log.Println(result.Redacted)
//	    log.Printf("audit: %+v", result.AuditRecord())
//	}
package redact

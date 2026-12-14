// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	"github.com/awslabs/ferret-scan/v2/internal/parallel"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// The unredacted disclosure, carried into every output format.
//
// writeUnredactedFilesWarning already said this on STDERR, which pipelines routinely
// discard, and the exit code was 0. Measured on a real 14KB PDF that extracts cleanly
// and yields 3 findings, scanned with --enable-redaction: SEVEN of seven output
// formats contained no mention of the refusal, so a consumer parsing stdout saw three
// findings and a clean report while the values sat unchanged on disk (#441).
//
// This file turns the same diagnostics into structured data for the formatters and
// into the count that --fail-on-incomplete acts on.

// classifyRedactionError maps a redactor's error string to a coarse cause.
//
// SUBSTRING MATCHING, and that is a known weakness rather than an oversight: the
// diagnostic carries only parallel.FileDiagnostic.Reason, which is
// result.RedactionError.Error() — free text. Typed errors from every redactor would
// be better and are a larger change than this disclosure.
//
// Two things make the weakness safe rather than merely acknowledged:
//
//  1. An unmatched string falls to formatters.UnredactedRefused, whose label
//     ("redaction refused") is true of EVERY refusal. Drift therefore loses detail
//     and never asserts a wrong remedy — it will not tell an operator to raise a
//     limit that was never hit.
//  2. TestClassifyRedactionErrorCoversTheRealRedactors pins the actual strings the
//     shipped redactors produce, so rewording one fails a test instead of silently
//     degrading every report.
func classifyRedactionError(reason string) formatters.UnredactedCause {
	r := strings.ToLower(reason)

	switch {
	// Checked before "not implemented" because the image redactor's budget refusal
	// and its unimplemented-format arm both surface through the same
	// "failed to redact image metadata: ..." prefix, and the budget message is the
	// more specific of the two.
	case strings.Contains(r, "budget") || strings.Contains(r, "too large") ||
		strings.Contains(r, "over the"):
		return formatters.UnredactedOverBudget

	case strings.Contains(r, "not implemented") || strings.Contains(r, "no redactor"):
		return formatters.UnredactedNoRedactor

	// The audio and video redactors refuse when a reported value is not present in
	// the bytes they may rewrite: their replacements must be the same length as the
	// value replaced, so a value they cannot locate cannot be overwritten without
	// moving every subsequent offset.
	case strings.Contains(r, "not found") || strings.Contains(r, "could not locate") ||
		strings.Contains(r, "not located"):
		return formatters.UnredactedValueNotLocated

	case strings.Contains(r, "permission denied") || strings.Contains(r, "no space") ||
		strings.Contains(r, "failed to create") || strings.Contains(r, "failed to write"):
		return formatters.UnredactedWriteFailed

	default:
		return formatters.UnredactedRefused
	}
}

// classifyRedaction classifies a file's redaction failure. A typed error is tested first
// (errors.Is, not its prose); only an error that carries none falls to the substring
// classifier on the reason string.
func classifyRedaction(err error, reason string) formatters.UnredactedCause {
	if errors.Is(err, redactors.ErrSyntheticSpaceExhausted) {
		return formatters.UnredactedSyntheticExhausted
	}
	return classifyRedactionError(reason)
}

// toFormatterUnredacted turns the per-file redaction diagnostics into the structured
// disclosure, counting how many REPORTED values each file leaves in cleartext.
//
// The value count comes from the matches actually being reported, not from the
// redactor: it is the number that sizes the exposure, and a consumer cannot recover it
// from the findings list alone because that list does not say which findings were
// written out redacted.
//
// matches must be the SAME slice the formatters receive — the unsuppressed set. Using
// allMatches would count suppressed findings as cleartext exposure, overstating it,
// and using a different slice than the formatter is the classic way for a summary to
// disagree with the rows beneath it.
func toFormatterUnredacted(diags []parallel.FileDiagnostic, matches []detector.Match) []formatters.UnredactedFile {
	if len(diags) == 0 {
		return nil
	}

	counts := reportedValuesPerFile(diags, matches)

	out := make([]formatters.UnredactedFile, 0, len(diags))
	for i, d := range diags {
		// A file with NO reported values is not an exposure this report can speak to.
		//
		// It happens when every finding for the file was suppressed: the redactor still
		// reports a diagnostic, but there was nothing left to redact. Keeping the entry
		// produced a self-contradiction — "1 file not redacted, 0 values in cleartext" —
		// and warned about a file whose findings the operator had explicitly accepted.
		//
		// Safe only while every finding of the file is counted, its parts' included; see
		// reportedValuesPerFile. A finding the count misses turns this into a way of hiding
		// a real exposure, which is what it did for a PDF whose only finding was in one of
		// its pictures (#1197). TestSuppressedFileIsNotReportedAsExposed pins both
		// directions for the file's own findings, and TestPartFindingsAreCountedForTheirFile
		// for its parts'.
		if counts[i] == 0 {
			continue
		}
		out = append(out, formatters.UnredactedFile{
			Path:           d.FilePath,
			Cause:          classifyRedaction(d.Err, d.Reason),
			Detail:         scrubReportedValues(d.Reason, matches),
			ReportedValues: counts[i],
		})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// partSeparator joins a container's base name to the name of the part a finding was read from:
// "report.pdf -> page1-Im1.jpg", "deck.docx -> image1.jpg". It is the separator
// preprocessors.RouterIntegrationHelper.CreateEmbeddedMediaPath writes, and
// TestPartSeparatorIsTheOneTheReaderWrites holds the two together.
const partSeparator = " -> "

// reportedValuesPerFile counts, for each diagnostic, the reported values its file leaves in
// cleartext: every finding of the file, its parts' included.
//
// A diagnostic means no redacted copy of the file was written, so every value the scan reported
// for it is still in cleartext, wherever in the file the scan found it. Its findings reach this
// function in two forms. A finding in the file's own text carries the file's path as its Filename,
// the string the diagnostic carries. A finding in a part of the file (a picture a PDF stores, a
// picture or an attached document in an Office file) carries the file's BASE NAME, the separator
// and the part's name, and only that, so it is matched by its prefix. Counting the first form
// alone left a PDF whose only finding was in one of its pictures out of the disclosure, and
// --fail-on-incomplete exited 0 while stderr said the value was in cleartext (#1197).
//
// The base name is all a part finding says about its file (#1196), so two refused files with one
// base name in two folders cannot be told apart by it, and a part finding of either is counted for
// both. The prefix is tried at every separator in the name, because a file's own name can hold the
// separator too, and the finding is counted for each refused file it can belong to. The count can
// therefore be too high, never too low: too low is the direction that drops a file from the
// disclosure and from the exit code.
//
// A finding whose Filename is a diagnostic's path is counted for that file alone, without the
// prefix test.
func reportedValuesPerFile(diags []parallel.FileDiagnostic, matches []detector.Match) []int {
	counts := make([]int, len(diags))
	byPath := make(map[string][]int, len(diags))
	byBase := make(map[string][]int, len(diags))
	for i, d := range diags {
		byPath[d.FilePath] = append(byPath[d.FilePath], i)
		base := filepath.Base(d.FilePath)
		byBase[base] = append(byBase[base], i)
	}
	for i := range matches {
		name := matches[i].Filename
		if ids, ok := byPath[name]; ok {
			for _, id := range ids {
				counts[id]++
			}
			continue
		}
		// One base name per separator position, so a refused file is reached at most once here.
		for from := 0; ; {
			k := strings.Index(name[from:], partSeparator)
			if k < 0 {
				break
			}
			for _, id := range byBase[name[:from+k]] {
				counts[id]++
			}
			from += k + len(partSeparator)
		}
	}
	return counts
}

// scrubReportedValues removes any reported finding's text from a redactor's error
// message before it becomes output.
//
// DEFENCE IN DEPTH, not the primary control. Detail is a redactor's own error string,
// and one of them did interpolate the raw value:
//
//	fmt.Errorf("match text %q not found in line %d", match.Text, match.LineNumber)
//
// That has been fixed at source (internal/redactors/plaintext), but before #441 such a
// string only reached stderr, and now it reaches JSON, YAML, CSV, JUnit, SARIF and the
// GitLab report. A single future Errorf can therefore turn a disclosure into a leak in
// seven places at once, which is too sharp an edge to leave guarded only by review.
//
// Deliberately NOT gated on --show-match. That flag governs whether a finding's own
// value is shown in its own row, where the reader asked for it; it is not a licence to
// print values inside a diagnostic string, and the two are different decisions. The
// value is always available in the finding itself.
//
// Cost is bounded: it runs once per unredacted file, over the reported values, and
// short-circuits on the overwhelmingly common case of an error containing no value at
// all. Values shorter than four characters are skipped, because replacing a two-digit
// string would corrupt line numbers and byte counts in the message while hiding
// nothing an attacker could not guess.
func scrubReportedValues(reason string, matches []detector.Match) string {
	if reason == "" {
		return reason
	}
	const minScrubLen = 4
	seen := make(map[string]struct{}, len(matches))
	out := reason
	for i := range matches {
		v := matches[i].Text
		if len(v) < minScrubLen {
			continue
		}
		if _, done := seen[v]; done {
			continue
		}
		seen[v] = struct{}{}
		if strings.Contains(out, v) {
			out = strings.ReplaceAll(out, v, fmt.Sprintf("[HIDDEN] (len=%d)", len(v)))
		}
	}
	return out
}

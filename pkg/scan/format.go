// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"log/slog"
)

// Printing a Finding, a Result or a RedactFileResult (#1124).
//
// fmt reads exported fields by reflection, so without these methods
// log.Printf("%+v", f) or slog's text handler would print Finding.Text and the
// json:"-" context fields (ContextBefore, ContextAfter, FullLine), which are as
// sensitive as Text. Each type therefore implements fmt.Formatter (which,
// unlike String, also covers %#v and %x) and slog.LogValuer, on value
// receivers so that T and *T are both covered.
//
// A printed Finding shows type, validator, score, line, a quoted filename and
// byte lengths, never Text, ClusterMembers' text, rationale or context. A
// printed Result shows counts and Incomplete/IncompleteReason. The deliberate
// readers are unchanged: f.Text, res.Findings.
//
// No method is added to marshal anything: json.Marshal of a Finding is
// unchanged. encoding/json never consults LogValue or Format on nested
// elements, so a bare []Finding given to slog's JSON handler marshals Text just
// as json.Marshal does; log res (a Result) or len(findings) instead.
//
// Two more routes never reach these methods, and each prints the payload:
//
//   - %p with a value. fmt handles %T and %p itself, before it looks for a
//     Formatter. %p of a pointer, slice or map prints an address. %p of a
//     Finding or Result value, or of an array or struct holding one, is a bad
//     verb: fmt prints the raw fields inside "%!p(...)" and calls no method.
//     go vet does not report it, because vet accepts any verb for a type that
//     implements fmt.Formatter.
//   - An unexported struct field. fmt cannot call methods through one, so a
//     struct that keeps a Finding in an unexported field prints it raw.
//
// The methods must never format the receiver with a reflecting verb: that
// would recurse into Format.

var (
	_ fmt.Formatter  = Finding{}
	_ slog.LogValuer = Finding{}
	_ fmt.Formatter  = Result{}
	_ slog.LogValuer = Result{}
	_ fmt.Formatter  = RedactFileResult{}
	_ slog.LogValuer = RedactFileResult{}
	_ fmt.Formatter  = RedactConfigWarnings{}
	_ slog.LogValuer = RedactConfigWarnings{}
	_ fmt.Formatter  = RedactCoverage{}
	_ slog.LogValuer = RedactCoverage{}
)

// Format prints a payload-free summary for every verb fmt passes to a
// Formatter (all but %T and %p, see the routes listed above).
func (f Finding) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "scan.Finding{Type:%q Validator:%q Confidence:%g Line:%d Text:[%d bytes] Filename:%q Verdict:%q Rationale:[%d bytes] ClusterMembers:%d Context:[before %d, after %d, line %d bytes]}",
		f.Type, f.Validator, f.Confidence, f.LineNumber, len(f.Text), f.Filename, f.Verdict,
		len(f.Rationale), len(f.ClusterMembers),
		len(f.ContextBefore), len(f.ContextAfter), len(f.FullLine))
}

// LogValue renders the same summary as a slog group.
func (f Finding) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("type", f.Type),
		slog.String("validator", f.Validator),
		slog.Float64("confidence", f.Confidence),
		slog.Int("line", f.LineNumber),
		slog.Int("text_bytes", len(f.Text)),
		slog.String("filename", f.Filename),
		slog.String("verdict", f.Verdict),
		slog.Int("cluster_members", len(f.ClusterMembers)),
	)
}

// Format prints counts and the incompleteness state for every verb fmt passes
// to a Formatter (all but %T and %p, see the routes listed above).
func (r Result) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "scan.Result{Findings:%d Incomplete:%t", len(r.Findings), r.Incomplete)
	if r.Incomplete {
		fmt.Fprintf(s, " IncompleteReason:%q", r.IncompleteReason)
	}
	fmt.Fprintf(s, " NotExamined:%d ConfigWarnings:%d}", len(r.NotExamined), len(r.ConfigWarnings))
}

// LogValue renders the same summary as a slog group. It is what keeps slog's
// JSON handler from marshaling Findings[].Text.
func (r Result) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.Int("findings", len(r.Findings)),
		slog.Bool("incomplete", r.Incomplete),
	}
	if r.Incomplete {
		attrs = append(attrs, slog.String("incomplete_reason", r.IncompleteReason))
	}
	return slog.GroupValue(append(attrs,
		slog.Int("not_examined", len(r.NotExamined)),
		slog.Int("config_warnings", len(r.ConfigWarnings)))...)
}

// Format prints the coverage state of a file that was not fully examined.
func (c RedactCoverage) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "scan.RedactCoverage{Incomplete:%t IncompleteReason:%q NotExamined:%d}",
		c.Incomplete, c.IncompleteReason, len(c.NotExamined))
}

// LogValue renders the same summary as a slog group.
func (c RedactCoverage) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("incomplete", c.Incomplete),
		slog.String("incomplete_reason", c.IncompleteReason),
		slog.Int("not_examined", len(c.NotExamined)),
	)
}

// Format prints the number of config warnings.
func (w RedactConfigWarnings) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "scan.RedactConfigWarnings{Lines:%d}", len(w.Lines))
}

// LogValue renders the same summary as a slog group.
func (w RedactConfigWarnings) LogValue() slog.Value {
	return slog.GroupValue(slog.Int("lines", len(w.Lines)))
}

// Format prints the outcome with the Coverage and ConfigWarnings pointers
// dereferenced, so the output shows what they say and not their addresses.
func (r RedactFileResult) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "scan.RedactFileResult{RedactedFilePath:%q RedactionCount:%d Strategy:%q",
		r.RedactedFilePath, r.RedactionCount, r.Strategy)
	if r.Coverage != nil {
		fmt.Fprintf(s, " Coverage:%s", fmt.Sprint(*r.Coverage))
	}
	if r.ConfigWarnings != nil {
		fmt.Fprintf(s, " ConfigWarnings:%s", fmt.Sprint(*r.ConfigWarnings))
	}
	_, _ = s.Write([]byte("}"))
}

// LogValue renders the same summary as a slog group.
func (r RedactFileResult) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("redacted_file_path", r.RedactedFilePath),
		slog.Int("redaction_count", r.RedactionCount),
		slog.String("strategy", r.Strategy),
	}
	if r.Coverage != nil {
		attrs = append(attrs, slog.Any("coverage", *r.Coverage))
	}
	if r.ConfigWarnings != nil {
		attrs = append(attrs, slog.Any("config_warnings", *r.ConfigWarnings))
	}
	return slog.GroupValue(attrs...)
}

package redact

import (
	"fmt"
	"log/slog"
)

// Printing a Result or a Request.
//
// fmt reads unexported fields by reflection, so without these methods
// log.Printf("%+v", res) or slog's text handler would print every matched
// substring held in Result.findings (#1124). Result and Request therefore
// implement fmt.Formatter (which also covers %#v, unlike String) and
// slog.LogValuer, on value receivers so that T and *T are both covered.
//
// A printed value shows counts and byte lengths only: no redacted body (it
// holds bystander prose and, under FormatPreserving, trailing digits), no
// matched text, no input. The deliberate accessors are unchanged:
// Findings(), AuditRecord() and FindingsWithMatchText().
//
// Limits. fmt handles %T and %p itself, before it looks for a Formatter. %p of
// a pointer prints an address, but %p of a Result or Request value is a bad
// verb: fmt prints the raw fields inside "%!p(...)" and calls no method (go
// vet does not report it, because vet accepts any verb for a Formatter). A
// struct that keeps a Result or Request in an unexported field prints it raw
// too, because fmt cannot call methods through one. Do not print such values.
//
// The methods must never format the receiver with a reflecting verb: that
// would recurse into Format.

var (
	_ fmt.Formatter  = Result{}
	_ slog.LogValuer = Result{}
	_ fmt.Formatter  = Request{}
	_ slog.LogValuer = Request{}
)

// suppressedCount is the number of findings a suppression rule let through.
func (r Result) suppressedCount() int {
	n := 0
	for _, f := range r.findings {
		if f.SuppressedBy != "" {
			n++
		}
	}
	return n
}

// Format prints a payload-free summary for every verb fmt passes to a
// Formatter (all but %T and %p, see Limits above):
//
//	redact.Result{Redacted:[N bytes] Findings:N Suppressed:N Incomplete:false}
//
// IncompleteReason is appended (quoted) when Incomplete is set. Use Findings()
// for type and line, AuditRecord() for the audit summary.
func (r Result) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "redact.Result{Redacted:[%d bytes] Findings:%d Suppressed:%d Incomplete:%t",
		len(r.Redacted), len(r.findings), r.suppressedCount(), r.Incomplete)
	if r.Incomplete {
		fmt.Fprintf(f, " IncompleteReason:%q", r.IncompleteReason)
	}
	_, _ = f.Write([]byte("}"))
}

// LogValue renders the same summary as a slog group, so slog's text handler
// prints it instead of reflecting over the unexported findings.
func (r Result) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.Int("redacted_bytes", len(r.Redacted)),
		slog.Int("findings", len(r.findings)),
		slog.Int("suppressed", r.suppressedCount()),
		slog.Bool("incomplete", r.Incomplete),
	}
	if r.Incomplete {
		attrs = append(attrs, slog.String("incomplete_reason", r.IncompleteReason))
	}
	return slog.GroupValue(attrs...)
}

// strategyName names the strategy a request will use: its own when
// OverrideStrategy is set, else the engine default.
func (q Request) strategyName() string {
	if q.OverrideStrategy {
		return q.Strategy.String()
	}
	return "engine-default"
}

// Format prints Label, the input length in bytes, the strategy and the
// suppression rule count, never Text, for every verb fmt passes to a Formatter
// (all but %T and %p, see Limits above).
func (q Request) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "redact.Request{Label:%q Text:[%d bytes] Strategy:%s Rules:%d}",
		q.Label, len(q.Text), q.strategyName(), len(q.AllowSuppressions))
}

// LogValue renders the same summary as a slog group.
func (q Request) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("label", q.Label),
		slog.Int("text_bytes", len(q.Text)),
		slog.String("strategy", q.strategyName()),
		slog.Int("rules", len(q.AllowSuppressions)),
	)
}

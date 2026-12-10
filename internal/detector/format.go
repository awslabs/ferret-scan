// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package detector

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
)

// Printing a Match, a ContextInfo or a SuppressedMatch (#1124).
//
// fmt reads exported and unexported fields by reflection, so without these
// methods log.Printf("%+v", m) or slog's text handler would print Text, the
// context lines and any metadata value. Each type therefore implements
// fmt.Formatter (which, unlike String, also covers %#v and %x) and
// slog.LogValuer, on value receivers so that T and *T are both covered.
//
// A printed value shows type, line, score, validator, a quoted filename, byte
// lengths and metadata KEY names. Never Text, never the context text, never a
// metadata value. Callers that need the matched text read m.Text on purpose.
//
// The methods must never format the receiver with a reflecting verb: that
// would recurse into Format.
//
// Limits. Three routes never reach these methods, and each prints the payload:
//
//   - %p with a value. fmt handles %T and %p itself, before it looks for a
//     Formatter. %p of a pointer, slice or map prints an address. %p of a
//     Match value, or of an array or struct holding one, is a bad verb: fmt
//     prints the raw fields inside "%!p(...)" and calls no method. go vet does
//     not report it, because vet accepts any verb for a type that implements
//     fmt.Formatter.
//   - An unexported struct field. fmt cannot call methods through one, so a
//     struct that keeps a Match in an unexported field prints it raw.
//   - encoding/json. It never consults LogValue or Format on nested elements,
//     so a []Match or a map holding Matches given to slog's JSON handler still
//     marshals Text, exactly as json.Marshal does.
//
// Do not print or log such a value. The static guard in internal/payloadguard
// covers the types, not the call sites.

var (
	_ fmt.Formatter  = Match{}
	_ slog.LogValuer = Match{}
	_ fmt.Formatter  = ContextInfo{}
	_ slog.LogValuer = ContextInfo{}
	_ fmt.Formatter  = SuppressedMatch{}
	_ slog.LogValuer = SuppressedMatch{}
)

// metadataKeys returns the sorted key names of m. Values are never read.
func metadataKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Format prints a payload-free summary for every verb fmt passes to a
// Formatter (all but %T and %p, see Limits above).
func (c ContextInfo) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "detector.ContextInfo{BeforeText:[%d bytes] AfterText:[%d bytes] FullLine:[%d bytes] PositiveKeywords:%d NegativeKeywords:%d ConfidenceImpact:%g}",
		len(c.BeforeText), len(c.AfterText), len(c.FullLine),
		len(c.PositiveKeywords), len(c.NegativeKeywords), c.ConfidenceImpact)
}

// LogValue renders the same summary as a slog group.
func (c ContextInfo) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("before_bytes", len(c.BeforeText)),
		slog.Int("after_bytes", len(c.AfterText)),
		slog.Int("full_line_bytes", len(c.FullLine)),
		slog.Int("positive_keywords", len(c.PositiveKeywords)),
		slog.Int("negative_keywords", len(c.NegativeKeywords)),
		slog.Float64("confidence_impact", c.ConfidenceImpact),
	)
}

// Format prints a payload-free summary for every verb fmt passes to a
// Formatter (all but %T and %p, see Limits above).
func (m Match) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "detector.Match{Type:%q Line:%d Confidence:%g Validator:%q Filename:%q SourceKind:%q Columns:%d-%d Text:[%d bytes] SecureText:%t Context:%s Metadata:[%s]}",
		m.Type, m.LineNumber, m.Confidence, m.Validator, m.Filename, string(m.SourceKind),
		m.StartColumn, m.EndColumn, len(m.Text), m.SecureText != nil,
		fmt.Sprint(m.Context), strings.Join(metadataKeys(m.Metadata), ","))
}

// LogValue renders the same summary as a slog group.
func (m Match) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("type", m.Type),
		slog.Int("line", m.LineNumber),
		slog.Float64("confidence", m.Confidence),
		slog.String("validator", m.Validator),
		slog.String("filename", m.Filename),
		slog.String("source_kind", string(m.SourceKind)),
		slog.Int("start_column", m.StartColumn),
		slog.Int("end_column", m.EndColumn),
		slog.Int("text_bytes", len(m.Text)),
		slog.Any("context", m.Context),
		slog.String("metadata_keys", strings.Join(metadataKeys(m.Metadata), ",")),
	)
}

// Format prints the wrapped match's summary plus the suppression record.
func (s SuppressedMatch) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "detector.SuppressedMatch{Match:%s SuppressedBy:%q RuleReason:%q Expired:%t}",
		fmt.Sprint(s.Match), s.SuppressedBy, s.RuleReason, s.Expired)
}

// LogValue renders the same summary as a slog group.
func (s SuppressedMatch) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("match", s.Match),
		slog.String("suppressed_by", s.SuppressedBy),
		slog.String("rule_reason", s.RuleReason),
		slog.Bool("expired", s.Expired),
	)
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package detector

import (
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/security"
)

// ContextInfo stores contextual information about a match
type ContextInfo struct {
	// Text before and after the match
	BeforeText string
	AfterText  string

	// Line containing the match
	FullLine string

	// Contextual keywords found near the match
	PositiveKeywords []string // Keywords that increase confidence
	NegativeKeywords []string // Keywords that decrease confidence

	// Impact on confidence score
	ConfidenceImpact float64
}

// Validator interface defines methods for validating sensitive data.
//
// Validators operate exclusively on pre-extracted content via ValidateContent;
// the file-reading Validate(filePath) method that this interface used to carry
// was a dead surface — every implementation was a no-op that returned no matches
// without ever reading the file (production always routed extracted text through
// ValidateContent), so it was removed in v2 (gap 3.2).
type Validator interface {
	CalculateConfidence(match string) (float64, map[string]bool)

	// New method for contextual analysis
	AnalyzeContext(match string, context ContextInfo) float64

	// New method for validating preprocessed content
	ValidateContent(content string, originalPath string) ([]Match, error)
}

// SourceKind classifies the origin of a Match's content. The zero value is
// SourceKindFile, so existing call sites that don't set this field continue
// to behave as if the match came from a real filesystem path.
type SourceKind string

const (
	// SourceKindFile indicates the match originated from a real filesystem
	// path (the default for the file-driven scan pipeline).
	SourceKindFile SourceKind = ""

	// SourceKindVirtual indicates the match originated from an in-memory or
	// streamed source such as stdin. Formatters use this to skip path
	// normalization (e.g. SARIF's %SRCROOT% prefix) and to render a synthetic
	// label like "<stdin>" instead of treating it as a relative path.
	SourceKindVirtual SourceKind = "virtual"
)

// Match represents a detected sensitive data match
type Match struct {
	Text       string
	SecureText *security.SecureString // Secure version of Text
	LineNumber int
	Type       string
	Confidence float64
	Metadata   map[string]any
	Filename   string // Path to the file where the match was found
	Validator  string // Name of the validator that created this match

	// SourceKind classifies the origin (file vs. virtual). Zero value
	// (SourceKindFile) keeps existing behavior unchanged.
	SourceKind SourceKind `json:"source_kind,omitempty"`

	// StartColumn and EndColumn locate the match WITHIN ITS LINE, as 1-based byte
	// columns, with EndColumn exclusive (the column after the last byte). SARIF's region and
	// the json, yaml, csv, text and junit column fields report them; gitlab-sast does not.
	//
	// Zero means "no position", which is why these are 1-based: the zero value has
	// to mean absent, and column 0 would otherwise be a legitimate offset. A
	// consumer must therefore test StartColumn > 0 before using it. Findings whose
	// Text is synthesised rather than lifted from the line — SOCIAL_MEDIA_CLUSTER,
	// the consolidated intellectual-property text — have no literal span and
	// correctly keep the zero value.
	//
	// Deliberately a within-line column and not a file-absolute offset. Six
	// coordinate systems are live at once (plaintext document-absolute, the office
	// scan's extraction, the office redactor's private concatenation, legacy-OLE
	// per-stream, the preprocessors' per-extract text, and metadata's synthetic
	// "Field: value" strings). A bare absolute offset invites comparing two of them,
	// which is exactly the defect that once dropped a body match and left an SSN in
	// cleartext. A column is meaningful in the line that is already reported
	// alongside it.
	//
	// Populated at the scan convergence by AssignLineColumns; a producer that knows
	// its own offset may set it first and will not be overwritten.
	StartColumn int `json:"start_column,omitempty"`
	EndColumn   int `json:"end_column,omitempty"`

	// New field for context information
	Context ContextInfo
}

// IsVirtual reports whether this match originates from a virtual source
// (e.g. stdin, in-memory buffer) rather than a real filesystem path.
func (m Match) IsVirtual() bool {
	return m.SourceKind == SourceKindVirtual
}

// SuppressedMatch represents a finding that was suppressed by a rule
type SuppressedMatch struct {
	Match        Match      `json:"finding"`
	SuppressedBy string     `json:"suppressed_by"`
	RuleReason   string     `json:"rule_reason"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	Expired      bool       `json:"expired"`
}

// Clear securely wipes sensitive data from memory
func (m *Match) Clear() {
	// Clear sensitive text
	m.Text = ""
	if m.SecureText != nil {
		m.SecureText.Clear()
		m.SecureText = nil
	}

	// Clear context
	m.Context.BeforeText = ""
	m.Context.AfterText = ""
	m.Context.FullLine = ""

	// Drop the advisory explanation annotation (internal/explain attaches it
	// under this key). It carries no payload bytes today, but keeping it on
	// the same lifecycle as Text/Context prevents it from becoming a retention
	// surface if a richer backend ever echoes content. The key is duplicated
	// here as a literal to avoid an import cycle (explain imports detector);
	// it must stay in sync with explain.MetadataKey.
	if m.Metadata != nil {
		delete(m.Metadata, "explanation")

		// Scrub the NESTED matches a consolidated finding carries.
		//
		// Clearing the fields above scrubs one match's payload. A
		// SOCIAL_MEDIA_CLUSTER finding stores the matches it replaced under this
		// key, and each of those carries its own Text AND its own
		// Context.FullLine — so the match type that holds the MOST cleartext,
		// N values plus N whole source lines, was the one Clear() left
		// untouched. It reported success having scrubbed the summary string
		// while every value it summarised stayed in the map.
		//
		// This matters most through pkg/redact, where Clear() is the documented
		// scrubbing contract an embedding caller relies on: the caller cleared
		// its matches and still held the input's cleartext.
		//
		// The key is a literal for the same reason as "explanation" — importing
		// internal/redactors here would be a cycle. It must stay in sync with
		// redactors.ClusterMembersKey.
		//
		// Deleted BEFORE the members are cleared, so a structure that somehow
		// referenced itself terminates instead of recursing forever. In practice
		// depth is one: the validator builds these with a copy that omits
		// Metadata.
		if members, ok := m.Metadata[clusterMembersMetadataKey].([]Match); ok {
			delete(m.Metadata, clusterMembersMetadataKey)
			for i := range members {
				members[i].Clear()
			}
		}
	}
}

// clusterMembersMetadataKey is where a consolidated finding stores the matches it
// replaced. Kept next to Clear because scrubbing is the only reason detector needs
// to know the key; see redactors.ClusterMembersKey for the canonical definition.
const clusterMembersMetadataKey = "cluster_members"

// ContextExtractor extracts context from a file around a specific match
type ContextExtractor struct {
	// Number of lines before and after the match to consider
	ContextLines int

	// Number of characters before and after the match to consider
	ContextChars int
}

// NewContextExtractor creates a new context extractor with default settings
func NewContextExtractor() *ContextExtractor {
	return &ContextExtractor{
		ContextLines: 2,  // Look at 2 lines before and after by default
		ContextChars: 50, // Look at 50 chars before and after by default
	}
}

// WithContextLines sets the number of context lines
func (ce *ContextExtractor) WithContextLines(lines int) *ContextExtractor {
	ce.ContextLines = lines
	return ce
}

// WithContextChars sets the number of context characters
func (ce *ContextExtractor) WithContextChars(chars int) *ContextExtractor {
	ce.ContextChars = chars
	return ce
}

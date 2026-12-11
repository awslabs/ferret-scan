// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package gitlabsast

import (
	"fmt"
	"github.com/awslabs/ferret-scan/v2/internal/displaytext"
	"regexp"
	"sort"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/explain"
	"github.com/awslabs/ferret-scan/v2/internal/formatters/shared"
)

// DataSanitizer handles sanitization of sensitive data for GitLab security reports
// It leverages the existing redaction system and provides context-aware descriptions
type DataSanitizer struct{}

// NewDataSanitizer creates a new DataSanitizer instance
func NewDataSanitizer() DataSanitizerInterface {
	return &DataSanitizer{}
}

// SanitizeMessage creates a safe message for GitLab vulnerability reports
// It respects the existing ShowMatch flag and provides useful context without exposing sensitive data
func (s *DataSanitizer) SanitizeMessage(match detector.Match) string {
	// Use secure defaults - never show actual sensitive data in GitLab reports
	// This ensures GitLab Security Dashboard doesn't expose sensitive information
	matchText := "[HIDDEN]"

	// Create context-aware message based on check type
	checkTypeDescription := s.GetCheckTypeDescription(match.Type)

	// Build message with context
	message := fmt.Sprintf("%s detected: %s", checkTypeDescription, matchText)

	// Add confidence information
	confidenceLevel := s.GetConfidenceLevel(match.Confidence)
	message += fmt.Sprintf(" (confidence: %s)", confidenceLevel)

	return message
}

// SanitizeDescription creates a detailed but safe description for GitLab vulnerability reports.
//
// reportedPath is the path the vulnerability's own location.file carries. It is passed in rather
// than recomputed so the two CANNOT disagree: this description used to splice in the raw
// match.Filename, which after #707 made a single vulnerability contradict itself —
//
//	"location": {"file": "src/nested/config.py", "start_line": 2},
//	"description": "...**Location:** /builds/group/project/src/nested/config.py (line 2)..."
//
// — and kept publishing the CI runner's group, project and checkout layout into the Security
// Dashboard, which is exactly the disclosure location.file had just been cleaned up to avoid. An
// empty reportedPath falls back to match.Filename, for a caller that assembles a description
// without having mapped a location.
func (s *DataSanitizer) SanitizeDescription(match detector.Match, reportedPath string, showMatch bool) string {
	var description strings.Builder

	// Start with check type description
	checkTypeDescription := s.GetCheckTypeDescription(match.Type)
	description.WriteString(fmt.Sprintf("Ferret Scan detected %s in this file.\n\n", strings.ToLower(checkTypeDescription)))

	// Add location context. displaytext.SanitizeDisplayText stays on the path independently of
	// where the path came from: hostile_content_test pins that control bytes in a filename cannot
	// reach the description, and a root-relative path carries the same filename bytes.
	locationPath := reportedPath
	if locationPath == "" {
		locationPath = match.Filename
	}
	description.WriteString(fmt.Sprintf("**Location:** %s (line %d)\n",
		displaytext.SanitizeDisplayText(locationPath), match.LineNumber))

	// Add confidence information
	confidenceLevel := s.GetConfidenceLevel(match.Confidence)
	description.WriteString(fmt.Sprintf("**Confidence:** %s (%.1f%%)\n", confidenceLevel, match.Confidence))

	// Add validator information
	if match.Validator != "" {
		description.WriteString(fmt.Sprintf("**Detected by:** %s validator\n", match.Validator))
	}

	// Add the raw context line ONLY when the operator opted in with --show-match.
	// The previous code always embedded EnsureNoSensitiveData(FullLine), but that
	// pattern-based scrub is fail-open: it masked the card-shaped substring yet
	// left names and SSN-shaped values in the line. Deny-by-default: omit the
	// surrounding line entirely unless ShowMatch, so no unrecognized PII leaks.
	if match.Context.FullLine != "" {
		if showMatch {
			// BOUNDED: this line is embedded once per finding, so a single-long-line
			// document made the report quadratic — 3.0MB to 771MB on a real 892KB export.
			// A line within the cap passes through unchanged. See
			// shared.ContextSnippetCap and #521.
			// The window is centred on the finding's own column, so a value repeated on a
			// long line shows each vulnerability its own occurrence (#1230).
			snippet := shared.BoundedContextSnippet(match.Context.FullLine, match.Text, match.StartColumn)
			fence := displaytext.MarkdownFenceFor(snippet)
			description.WriteString(fmt.Sprintf("\n**Context:**\n%s\n%s\n%s\n",
				fence, snippet, fence))
		} else {
			description.WriteString("\n**Context:** [HIDDEN] (use --show-match to include the surrounding line)\n")
		}
	} else if showMatch && match.Text != "" {
		// Validator-independent reveal path. SanitizeMessage always emits
		// "[HIDDEN]", so the Context line above is normally the only place the
		// matched value can surface — but a match that spans lines has no single
		// line to report and leaves Context.FullLine empty (the multi-line SECRETS
		// types: SSH_PRIVATE_KEY, CERTIFICATE, PGP_PRIVATE_KEY), so --show-match
		// would reveal nothing for them, contradicting the flag's contract. Fall
		// back to the matched value itself so every validator honors --show-match,
		// while the deny-by-default branch (no --show-match) still emits nothing
		// here.
		fence := displaytext.MarkdownFenceFor(match.Text)
		description.WriteString(fmt.Sprintf("\n**Matched value:**\n%s\n%s\n%s\n",
			fence, match.Text, fence))
	}

	// Add metadata information if available
	if len(match.Metadata) > 0 {
		// First, collect safe metadata items, in sorted key order. Ranging the
		// metadata map directly reordered these bullet lines between runs, so
		// the same finding produced a different description string — and GitLab
		// keys a vulnerability's identity partly on that description, so an
		// unchanged finding could read as a new one.
		keys := make([]string, 0, len(match.Metadata))
		for key := range match.Metadata {
			keys = append(keys, key)
		}
		sort.Strings(keys)

		var safeMetadata []string
		for _, key := range keys {
			// Only include safe metadata keys
			if s.IsSafeMetadataKey(key) {
				safeMetadata = append(safeMetadata, fmt.Sprintf("- %s: %v", key, match.Metadata[key]))
			}
		}

		// Only add the section if we have safe metadata to show
		if len(safeMetadata) > 0 {
			description.WriteString("\n**Additional Information:**\n")
			for _, item := range safeMetadata {
				description.WriteString(item + "\n")
			}
		}
	}

	// Add the advisory explanation when present (--explain). The rationale and
	// verdict carry no payload bytes (they reference the finding's type and the
	// signals the engine computed, not its content), so they are safe to
	// include in this payload-careful description.
	if ex, ok := explain.FromMatch(match); ok {
		description.WriteString(fmt.Sprintf("\n**Why:** %s\n", ex.Rationale))
		description.WriteString(fmt.Sprintf("**Verdict:** %s\n", ex.Verdict))
		if ex.DraftSuppressReason != "" {
			description.WriteString(fmt.Sprintf("**Suggested suppression reason:** %s\n", ex.DraftSuppressReason))
		}
	}

	// Add remediation guidance
	remediation := s.getRemediationGuidance(match.Type)
	if remediation != "" {
		description.WriteString(fmt.Sprintf("\n**Remediation:**\n%s", remediation))
	}

	return description.String()
}

// EnsureNoSensitiveData ensures that text doesn't contain actual sensitive data
// This is a safety net that replaces common sensitive patterns with placeholders
func (s *DataSanitizer) EnsureNoSensitiveData(text string) string {
	if text == "" {
		return text
	}

	// Replace common sensitive data patterns with safe placeholders
	sanitized := text

	// Credit card patterns (16 digits with optional separators)
	sanitized = s.replacePattern(sanitized, `\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`, "[CREDIT-CARD]")

	// SSN patterns (XXX-XX-XXXX)
	sanitized = s.replacePattern(sanitized, `\b\d{3}-\d{2}-\d{4}\b`, "[SSN]")

	// Phone number patterns
	sanitized = s.replacePattern(sanitized, `\b\d{3}[-.]?\d{3}[-.]?\d{4}\b`, "[PHONE]")

	// Email patterns
	sanitized = s.replacePattern(sanitized, `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b`, "[EMAIL]")

	// AWS Access Key patterns (AKIA followed by 16 alphanumeric characters)
	sanitized = s.replacePattern(sanitized, `\bAKIA[A-Z0-9]{16}\b`, "[AWS-ACCESS-KEY]")

	// AWS Secret Key patterns (40 character base64-like strings)
	sanitized = s.replacePattern(sanitized, `\b[A-Za-z0-9/+=]{40}\b`, "[AWS-SECRET-KEY]")

	// API key patterns (long alphanumeric strings with underscores)
	sanitized = s.replacePattern(sanitized, `\b[A-Za-z0-9_]{32,}\b`, "[API-KEY]")

	// IP address patterns
	sanitized = s.replacePattern(sanitized, `\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`, "[IP-ADDRESS]")

	// VIN patterns (17 alphanumeric, no I/O/Q)
	sanitized = s.replacePattern(sanitized, `\b[A-HJ-NPR-Z0-9]{17}\b`, "[VIN]")

	return sanitized
}

// GetCheckTypeDescription returns a human-readable description for check types
// Made public for testing
func (s *DataSanitizer) GetCheckTypeDescription(checkType string) string {
	// Human-readable per-type description from the central type-metadata
	// registry (core.TypeMeta — v2 gap 3.3). Types without an entry fall back to
	// the readable-format conversion below, unchanged.
	// DescribeType: see #662.
	if d := core.DescribeType(checkType); d.GitLabCheckDesc != "" {
		return d.GitLabCheckDesc
	}

	// Fallback: convert check type to readable format
	readable := strings.ReplaceAll(checkType, "_", " ")
	readable = strings.ToLower(readable)
	return fmt.Sprintf("Sensitive data (%s)", readable)
}

// GetConfidenceLevel returns a human-readable confidence level
// Made public for testing
func (s *DataSanitizer) GetConfidenceLevel(confidence float64) string {
	switch {
	case confidence >= 90:
		return "HIGH"
	case confidence >= 60:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// IsSafeMetadataKey determines if a metadata key is safe to include in reports
// Made public for testing
func (s *DataSanitizer) IsSafeMetadataKey(key string) bool {
	safeKeys := map[string]bool{
		"card_type":           true,
		"vendor":              true,
		"confidence_level":    true,
		"context_impact":      true,
		"source":              true,
		"validator_version":   true,
		"check_type":          true,
		"pattern_type":        true,
		"reconstruction_type": true,
		"consolidated_count":  true,
		"cluster_type":        true,
		"analysis_confidence": true,
		"manufacturer":        true,
	}

	// Exclude keys that might contain sensitive data
	unsafeKeys := map[string]bool{
		"original_text":  true,
		"raw_match":      true,
		"full_content":   true,
		"before_context": true,
		"after_context":  true,
		"line_content":   true,
	}

	if unsafeKeys[key] {
		return false
	}

	return safeKeys[key]
}

// getRemediationGuidance provides remediation guidance based on check type
func (s *DataSanitizer) getRemediationGuidance(checkType string) string {
	// #nosec G101 -- human-readable remediation strings shown in GitLab
	// SAST output. No credentials.
	//
	// Per-type remediation from the central type-metadata registry
	// (core.TypeMeta — v2 gap 3.3). Note this map historically had FEWER keys
	// than GetCheckTypeDescription (e.g. no SLACK_TOKEN/AUTHOR_INFO), so those
	// types correctly fall through to the generic guidance below — the registry
	// leaves GitLabRemediation empty for them, preserving that behavior.
	// DescribeType: see #662.
	if d := core.DescribeType(checkType); d.GitLabRemediation != "" {
		return d.GitLabRemediation
	}

	return "Review the detected sensitive data and remove or replace it with appropriate test data or placeholders."
}

// replacePattern is a helper function to replace regex patterns with placeholders
func (s *DataSanitizer) replacePattern(text, pattern, replacement string) string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		// If regex compilation fails, return original text
		return text
	}
	return re.ReplaceAllString(text, replacement)
}

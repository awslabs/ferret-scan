// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/explain"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	"github.com/awslabs/ferret-scan/v2/internal/formatters/shared"
	"github.com/awslabs/ferret-scan/v2/internal/suppressions"
)

// VulnerabilityMapper converts ferret-scan detector matches to SARIF results
type VulnerabilityMapper struct {
	ruleManager *RuleManager

	// columns converts byte columns to the run's columnKind. Per mapper, so per report.
	columns columnConverter
}

// NewVulnerabilityMapper creates a new VulnerabilityMapper instance
func NewVulnerabilityMapper(ruleManager *RuleManager) *VulnerabilityMapper {
	return &VulnerabilityMapper{
		ruleManager: ruleManager,
	}
}

// roundFloat rounds a float64 to 1 decimal place for cleaner SARIF output
func roundFloat(val float64) float64 {
	return math.Round(val*10) / 10
}

// roundMetadataFloats recursively rounds all float64 values in metadata to 1 decimal place
func roundMetadataFloats(data any) any {
	switch v := data.(type) {
	case float64:
		return roundFloat(v)
	case float32:
		return roundFloat(float64(v))
	case map[string]interface{}:
		result := make(map[string]interface{})
		for key, value := range v {
			result[key] = roundMetadataFloats(value)
		}
		return result
	case map[string]float64:
		// Handle strongly-typed float64 maps
		result := make(map[string]float64)
		for key, value := range v {
			result[key] = roundFloat(value)
		}
		return result
	case map[string]bool:
		// Pass through boolean maps unchanged
		return v
	case []interface{}:
		result := make([]interface{}, len(v))
		for i, value := range v {
			result[i] = roundMetadataFloats(value)
		}
		return result
	case []string:
		// Pass through string slices unchanged
		return v
	default:
		// Pass through other types unchanged (int, string, bool, etc.)
		return v
	}
}

// MapToSARIFResult converts a detector.Match to a SARIF result
// All sensitive data findings are mapped to "error" level since they represent
// security/compliance issues regardless of detection confidence
func (m *VulnerabilityMapper) MapToSARIFResult(match detector.Match, options formatters.FormatterOptions) (*SARIFResult, error) {
	// Ensure the rule exists for this detection type
	m.ruleManager.GetOrCreateRule(match.Type)

	result := &SARIFResult{
		RuleID:              match.Type,
		Level:               LevelError, // All sensitive data findings are errors
		Message:             m.buildMessage(match, options),
		Locations:           []SARIFLocation{m.buildLocation(match, options)},
		PartialFingerprints: buildPartialFingerprints(match),
		Properties:          m.buildProperties(match, options),
		Rank:                m.calculateRank(match),
	}

	return result, nil
}

// buildPartialFingerprints is every result's partialFingerprints map: the
// finding's line-move-stable identity under its versioned key. One entry
// today; a future formula adds a key beside it rather than changing this one.
func buildPartialFingerprints(match detector.Match) map[string]string {
	return map[string]string{
		suppressions.FindingIdentityFingerprintName: suppressions.FindingIdentityFingerprint(match),
	}
}

// MapSuppressedMatch converts a suppressed match to a SARIF result with level "none"
// and includes suppression information
func (m *VulnerabilityMapper) MapSuppressedMatch(suppressed detector.SuppressedMatch, options formatters.FormatterOptions) (*SARIFResult, error) {
	// Ensure the rule exists for this detection type
	m.ruleManager.GetOrCreateRule(suppressed.Match.Type)

	result := &SARIFResult{
		RuleID:              suppressed.Match.Type,
		Level:               LevelNone, // Suppressed results use "none" level
		Message:             m.buildMessage(suppressed.Match, options),
		Locations:           []SARIFLocation{m.buildLocation(suppressed.Match, options)},
		PartialFingerprints: buildPartialFingerprints(suppressed.Match),
		Properties:          m.buildPropertiesForSuppressed(suppressed, options),
		Suppressions: &[]SARIFSuppression{
			{
				Kind:          SuppressionKindExternal,
				Status:        SuppressionStatusAccepted,
				Justification: suppressed.RuleReason,
			},
		},
		Rank: m.calculateRank(suppressed.Match),
	}

	return result, nil
}

// buildLocation creates a SARIF location with file URI and region information
func (m *VulnerabilityMapper) buildLocation(match detector.Match, options formatters.FormatterOptions) SARIFLocation {
	location := SARIFLocation{
		PhysicalLocation: SARIFPhysicalLocation{
			ArtifactLocation: m.buildArtifactLocation(match, options),
			Region:           m.buildRegion(match, options),
		},
	}

	// Add context region only when ShowMatch is set: its snippet embeds the raw
	// surrounding line(s) (BeforeText/FullLine/AfterText), which contain the
	// matched value, so emitting it while the value is hidden would leak it.
	if options.ShowMatch {
		if contextRegion := m.buildContextRegion(match); contextRegion != nil {
			location.PhysicalLocation.ContextRegion = contextRegion
		}
	}

	return location
}

// buildArtifactLocation renders a finding's file as SARIF's two-field location: a uri relative
// to a symbolic base, plus the uriBaseId naming that base.
//
// That mechanism existed here and was UNREACHABLE from the CLI. The %SRCROOT% branch was
// conditioned on `!filepath.IsAbs(match.Filename)`, and cmd/main.go resolves every input with
// filepath.Abs before the walk, so the else branch always won and the whole absolute path
// landed in uri. Measured on main, scanning ./src/nested/config.py with
// `--file . --recursive --format sarif`:
//
//	"artifactLocation": {"uri": "file:///tmp/p2/src/nested/config.py"}
//
// with no uriBaseId anywhere. GitHub code scanning, Azure DevOps and every other consumer
// resolve a result through uriBaseId, so with an absolute file: URI and no base, none of them
// can map the result to a source file (#711).
//
// The base is now decided by CONTAINMENT rather than by spelling: a path inside
// FormatterOptions.SourceRoot is emitted relative with uriBaseId %SRCROOT%, which
// run.originalUriBaseIds defines (see buildOriginalURIBaseIDs — without that definition
// %SRCROOT% was a dangling reference, the second half of #711).
//
// Two behaviours are kept exactly as they were:
//
//   - Virtual sources (stdin, in-memory buffers) have no filesystem location, so the synthetic
//     label is emitted verbatim with no scheme and no base.
//   - A path the root does not contain still becomes an absolute file: URI through
//     absoluteFileURI. That is the #633 fix and its percent-encoding and empty-authority
//     handling are still needed there. It is also the only resolvable fallback: a basename is
//     neither root-relative-with-a-base nor absolute, so no consumer could resolve it.
func (m *VulnerabilityMapper) buildArtifactLocation(match detector.Match, options formatters.FormatterOptions) SARIFArtifactLocation {
	if match.IsVirtual() {
		return SARIFArtifactLocation{URI: match.Filename}
	}

	if rel, ok := formatters.RelativeToRootOK(match.Filename, options.SourceRoot); ok {
		if !options.ShowMatch {
			rel = formatters.MaskSensitivePath(rel)
		}
		return SARIFArtifactLocation{URI: rel, URIBaseID: srcRootBaseID}
	}

	abs := filepath.ToSlash(filepath.Clean(match.Filename))
	if !options.ShowMatch {
		abs = formatters.MaskSensitivePath(abs)
	}
	return SARIFArtifactLocation{
		URI: absoluteFileURI(abs),
	}
}

// absoluteFileURI renders an absolute filesystem path as a file: URI with an EMPTY authority and a
// percent-encoded path.
//
// It replaced `"file://" + cleanPath`, which was correct on POSIX only by accident -- the path's own
// leading slash supplied the third one -- and wrong in three separate ways otherwise. Measured with
// net/url.Parse on what that expression produced:
//
//	/tmp/report.txt        file:///tmp/report.txt          host=""   path="/tmp/report.txt"      ok
//	C:/Users/a/report.txt  file://C:/Users/a/report.txt    host="C:" path="/Users/a/report.txt"  the
//	                       DRIVE LETTER became the authority and the path lost it, so no consumer
//	                       resolves the file
//	/tmp/a#b.txt           file:///tmp/a#b.txt             host=""   path="/tmp/a"               the
//	                       '#' starts a fragment and the filename is TRUNCATED -- a consumer resolves
//	                       a different file, silently
//	/tmp/100% done.txt     file:///tmp/100% done.txt       PARSE ERROR: invalid URL escape "% d"
//	                       -- the URI is not parseable at all, so a strict consumer rejects it
//
// Both specifications are explicit about the shape. SARIF 2.1.0 3.10.2: for a path that is not
// network-accessible the producer "SHOULD NOT include the host name", and on omitting the authority
// the URI "SHOULD start with 'file:///'" -- its own example is `file:///C:/src`. RFC 8089 2 states
// that `file:///c:/path/to/file` is "already supported by the path-absolute rule", and Appendix D.2
// that "the drive letter (e.g., "c:") is typically mapped into the first path segment"; Appendix B
// calls the empty-authority form "the most common format in use today". SARIF 3.10.1 additionally
// requires the value to be "a string in the format specified by the standard [RFC3986]", which the
// unencoded space and percent violate outright.
//
// url.URL.String does the encoding, so the escaping rules live in the standard library rather than in
// a hand-written set here. Ordinary POSIX paths are UNCHANGED -- file:///tmp/report.txt either way --
// so this only alters output that was malformed.
func absoluteFileURI(slashPath string) string {
	// A Windows path is "C:/..." after ToSlash, with no leading slash, so the drive letter would land
	// in the authority. Rooting the path is what makes it the first path SEGMENT instead.
	if !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}
	u := url.URL{Scheme: "file", Path: slashPath}
	return u.String()
}

// buildRegion extracts line number, column information, and snippet text from matches
func (m *VulnerabilityMapper) buildRegion(match detector.Match, options formatters.FormatterOptions) SARIFRegion {
	region := SARIFRegion{
		StartLine: match.LineNumber,
	}

	// Ensure line number is at least 1 (SARIF requirement)
	if region.StartLine < 1 {
		region.StartLine = 1
	}

	// Add snippet if ShowMatch is enabled and we have the full line.
	//
	// BOUNDED: the line is embedded once per finding, so a document whose content sits on
	// one long line made this report quadratic in findings x line length — 4.8MB to 1.54GB
	// on a real 892KB export. A line within the cap is passed through unchanged, which is
	// 91.4% of real findings. See shared.ContextSnippetCap and #521. On a longer line the
	// window is centred on the finding's own column, so it holds this region (#1230).
	if options.ShowMatch && match.Context.FullLine != "" {
		region.Snippet = &SARIFSnippet{
			Text: shared.BoundedContextSnippet(match.Context.FullLine, match.Text, match.StartColumn),
		}
	}

	// The finding's byte span, 1-based with an exclusive end, in the decoded line.
	//
	// Prefer the column recorded on the match. It resolves each finding to its OWN
	// occurrence, whereas the strings.Index fallback below always returns the FIRST:
	// two findings for the same value on one line were both given the first
	// occurrence's region, so those characters were annotated twice and the second
	// occurrence's characters never at all.
	var startByte, endByte int
	switch {
	case match.StartColumn > 0:
		startByte = match.StartColumn
		if match.EndColumn > match.StartColumn {
			endByte = match.EndColumn
		} else {
			endByte = match.StartColumn + len(match.Text)
		}

	case match.Context.FullLine != "" && match.Text != "":
		// No recorded column: a synthesised match text (a social-media cluster, a
		// consolidated intellectual-property span) has no literal position, and a
		// caller constructing a Match by hand may not have set one. Fall back to the
		// first occurrence, which is what this did unconditionally before.
		index := strings.Index(match.Context.FullLine, match.Text)
		if index >= 0 {
			startByte = index + 1
			endByte = index + len(match.Text) + 1
		}
	}

	// SARIF counts columns in the run's columnKind, not in bytes: see columnKind. A span that
	// cannot be converted leaves both columns out, so the region is the whole line.
	if startByte > 0 {
		if start, end, ok := m.columns.span(match.Filename, match.LineNumber, match.Context.FullLine, startByte, endByte); ok {
			region.StartColumn = start
			region.EndColumn = end
		}
	}

	return region
}

// buildContextRegion includes surrounding context when available from detector.Match.Context
func (m *VulnerabilityMapper) buildContextRegion(match detector.Match) *SARIFRegion {
	// Only include context region if we have before or after text
	if match.Context.BeforeText == "" && match.Context.AfterText == "" {
		return nil
	}

	// Build context text from before and after
	var contextText strings.Builder
	if match.Context.BeforeText != "" {
		contextText.WriteString(match.Context.BeforeText)
		contextText.WriteString("\n")
	}
	if match.Context.FullLine != "" {
		// Bounded for the same reason as the region snippet above: this text is also
		// emitted per finding. See shared.ContextSnippetCap.
		contextText.WriteString(shared.BoundedContextSnippet(match.Context.FullLine, match.Text, match.StartColumn))
	}
	if match.Context.AfterText != "" {
		contextText.WriteString("\n")
		contextText.WriteString(match.Context.AfterText)
	}

	if contextText.Len() == 0 {
		return nil
	}

	// Context region starts a few lines before the match
	// We'll estimate based on the number of newlines in BeforeText
	contextStartLine := match.LineNumber
	if match.Context.BeforeText != "" {
		beforeLines := strings.Count(match.Context.BeforeText, "\n")
		contextStartLine = match.LineNumber - beforeLines
		if contextStartLine < 1 {
			contextStartLine = 1
		}
	}

	return &SARIFRegion{
		StartLine: contextStartLine,
		Snippet: &SARIFSnippet{
			Text: contextText.String(),
		},
	}
}

// buildProperties includes confidence, confidenceLevel, validator, and metadata in result properties
func (m *VulnerabilityMapper) buildProperties(match detector.Match, options formatters.FormatterOptions) map[string]interface{} {
	properties := make(map[string]interface{})

	// Add confidence information (rounded to 1 decimal place)
	properties["confidence"] = roundFloat(match.Confidence)
	properties["confidenceLevel"] = shared.GetConfidenceLevel(match.Confidence)

	// Add validator name if available
	if match.Validator != "" {
		properties["validator"] = match.Validator
	}

	// Add metadata if available (with rounded floats). The shared sanitizer
	// drops the explanation key (surfaced as a first-class property below) and,
	// when ShowMatch is false, redacts any value that embeds the raw matched
	// text so metadata cannot leak what the snippet/message redaction hides.
	sanitized := shared.SanitizeMetadata(match.Metadata, match.Text, options.ShowMatch, options.SourceRoot)
	if len(sanitized) > 0 {
		roundedMetadata := make(map[string]interface{}, len(sanitized))
		for key, value := range sanitized {
			roundedMetadata[key] = roundMetadataFloats(value)
		}
		properties["metadata"] = roundedMetadata
	}

	// Add the advisory explanation as a structured, first-class property.
	if ex, ok := explain.FromMatch(match); ok {
		properties["explanation"] = map[string]interface{}{
			"rationale":             ex.Rationale,
			"verdict":               string(ex.Verdict),
			"draft_suppress_reason": ex.DraftSuppressReason,
		}
	}

	// Add context keywords if available
	if len(match.Context.PositiveKeywords) > 0 {
		properties["positiveKeywords"] = match.Context.PositiveKeywords
	}
	if len(match.Context.NegativeKeywords) > 0 {
		properties["negativeKeywords"] = match.Context.NegativeKeywords
	}

	return properties
}

// buildPropertiesForSuppressed builds properties for suppressed matches
// including expiration information
func (m *VulnerabilityMapper) buildPropertiesForSuppressed(suppressed detector.SuppressedMatch, options formatters.FormatterOptions) map[string]interface{} {
	properties := m.buildProperties(suppressed.Match, options)

	// Add suppression-specific properties
	properties["suppressedBy"] = suppressed.SuppressedBy
	properties["expired"] = suppressed.Expired

	// Add expiration date if available
	if suppressed.ExpiresAt != nil {
		properties["expiresAt"] = suppressed.ExpiresAt.Format("2006-01-02T15:04:05Z07:00")
	}

	return properties
}

// calculateRank computes priority ranking based on data type sensitivity and detection confidence
// Returns a value between 0.0 and 100.0 as required by SARIF specification
// Higher rank values indicate higher priority findings
func (m *VulnerabilityMapper) calculateRank(match detector.Match) float64 {
	// Sensitivity weight (0-10 scale) comes from the central type-metadata
	// registry (core.TypeMeta — v2 gap 3.3). Preserve the historical quirk: a
	// missing/zero weight defaults to 5.0 (byte-identical to the prior map-miss
	// behavior).
	sensitivity := 5.0
	// DescribeType so a sub-type inherits its family's weight: 49 types reached the default 5.0,
	// including every card brand, whose family CREDIT_CARD carries 10, and every token type, whose
	// family SECRETS carries 9 (#662).
	if d := core.DescribeType(match.Type); d.SARIFSensitivityWeight != 0 {
		sensitivity = d.SARIFSensitivityWeight
	}

	// Normalize confidence to 0-10 scale (confidence is 0-100)
	normalizedConfidence := match.Confidence / 10.0

	// Calculate rank: (sensitivity * 5) + (normalizedConfidence * 5)
	// This gives us a range of 0-100 with both factors contributing equally
	// Sensitivity contributes 0-50, confidence contributes 0-50
	rank := (sensitivity * 5.0) + (normalizedConfidence * 5.0)

	// Ensure rank is within valid range [0, 100]
	if rank > 100.0 {
		rank = 100.0
	}
	if rank < 0.0 {
		rank = 0.0
	}

	// Round to 1 decimal place for cleaner output
	return roundFloat(rank)
}

// buildMessage creates descriptive messages respecting FormatterOptions.Verbose and ShowMatch settings
func (m *VulnerabilityMapper) buildMessage(match detector.Match, options formatters.FormatterOptions) SARIFMessage {
	var message strings.Builder

	// Get the rule description for context
	desc := GetRuleDescription(match.Type)

	// Start with the short description
	message.WriteString(desc.Short)

	// Add file and line information.
	//
	// The SAME path the result's own artifactLocation carries, not filepath.Base: a result
	// whose prose names a different file than its location is self-contradicting, and #712
	// filed both halves of that together. A path outside SourceRoot keeps the basename here
	// while artifactLocation falls back to an absolute file: URI — the one place the two
	// deliberately differ, because the URI has to be resolvable where the message is prose,
	// and prose repeating an absolute host path is the disclosure #715 is about.
	reportPath := formatters.RelativeToRoot(match.Filename, options.SourceRoot)
	if !options.ShowMatch {
		reportPath = formatters.MaskSensitivePath(reportPath)
	}
	message.WriteString(fmt.Sprintf(" in %s at line %d", reportPath, match.LineNumber))

	// Add confidence information
	confidenceLevel := shared.GetConfidenceLevel(match.Confidence)
	message.WriteString(fmt.Sprintf(" (confidence: %.1f%% - %s)", match.Confidence, confidenceLevel))

	// Add matched text if ShowMatch is enabled
	if options.ShowMatch && match.Text != "" {
		// Truncate long matches for readability
		matchText := match.Text
		if len(matchText) > 50 {
			matchText = matchText[:47] + "..."
		}
		message.WriteString(fmt.Sprintf(". Matched text: '%s'", matchText))
	}

	// Add verbose information if enabled
	if options.Verbose {
		if match.Validator != "" {
			message.WriteString(fmt.Sprintf(". Detected by: %s", match.Validator))
		}

		// Add context keywords if available
		if len(match.Context.PositiveKeywords) > 0 {
			message.WriteString(fmt.Sprintf(". Positive indicators: %s", strings.Join(match.Context.PositiveKeywords, ", ")))
		}
		if len(match.Context.NegativeKeywords) > 0 {
			message.WriteString(fmt.Sprintf(". Negative indicators: %s", strings.Join(match.Context.NegativeKeywords, ", ")))
		}
	}

	// Surface the advisory explanation in the message itself (present only when
	// scanned with --explain) so it reaches the GitHub code-scanning annotation
	// a reviewer actually reads — not just the result's properties bag.
	if ex, ok := explain.FromMatch(match); ok {
		message.WriteString(fmt.Sprintf("\nWhy: %s\nVerdict: %s", ex.Rationale, ex.Verdict))
	}

	return SARIFMessage{
		Text: message.String(),
	}
}

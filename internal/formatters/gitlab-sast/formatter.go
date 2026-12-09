// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package gitlabsast

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	"github.com/awslabs/ferret-scan/v2/internal/formatters/shared"
	"github.com/awslabs/ferret-scan/v2/internal/version"
)

// Formatter implements the GitLab SAST security report formatter
type Formatter struct {
	mapper    VulnerabilityMapperInterface
	sanitizer DataSanitizerInterface
	validator SchemaValidatorInterface
}

// VulnerabilityMapperInterface defines the contract for vulnerability mapping
type VulnerabilityMapperInterface interface {
	MapToGitLabVulnerability(match detector.Match, sourceRoot string) (*GitLabVulnerability, error)
	GenerateVulnerabilityID(match detector.Match, sourceRoot string) string
	MapConfidenceLevelToSeverity(confidenceLevel string) string
	ValidateMapping(match detector.Match) error
}

// DataSanitizerInterface defines the contract for data sanitization
type DataSanitizerInterface interface {
	SanitizeMessage(match detector.Match) string
	SanitizeDescription(match detector.Match, reportedPath string, showMatch bool) string
	EnsureNoSensitiveData(text string) string
}

// SchemaValidatorInterface defines the contract for schema validation
type SchemaValidatorInterface interface {
	ValidateReport(report *GitLabSecurityReport) error
	ValidateVulnerability(vuln *GitLabVulnerability) error
	IsValidSeverity(severity string) bool
}

// NewFormatter creates a new GitLab SAST formatter with injected dependencies
func NewFormatter() *Formatter {
	return &Formatter{
		mapper:    NewVulnerabilityMapper(),
		sanitizer: NewDataSanitizer(),
		validator: NewSchemaValidator(),
	}
}

// Name returns the formatter name
func (f *Formatter) Name() string {
	return "gitlab-sast"
}

// Description returns the formatter description
func (f *Formatter) Description() string {
	return "GitLab Security Report format for integration with GitLab Security Dashboard"
}

// FileExtension returns the file extension for this format
func (f *Formatter) FileExtension() string {
	return "json"
}

// Format converts Ferret Scan results to GitLab SAST format
func (f *Formatter) Format(matches []detector.Match, suppressedMatches []detector.SuppressedMatch, options formatters.FormatterOptions) (string, error) {
	startTime := time.Now()

	// Log debug information if needed
	if options.Verbose {
		log.Printf("GitLab SAST Formatter: Processing %d matches, %d suppressed matches", len(matches), len(suppressedMatches))
	}

	// Apply the confidence filter every other formatter applies. This one never
	// did, so `--confidence high` still shipped every LOW-confidence finding into
	// GitLab's security dashboard — the operator's filter was silently ignored on
	// the one output a security dashboard consumes.
	matches = shared.FilterMatchesByConfidence(matches, options)

	// Create the GitLab security report structure with proper metadata
	report := &GitLabSecurityReport{
		Version:         GitLabSASTSchemaVersion, // Use constant from models.go
		Vulnerabilities: make([]GitLabVulnerability, 0, len(matches)),
		Remediations:    []GitLabRemediation{}, // Always include empty array as required by schema
		Scan: GitLabScanInfo{
			Analyzer: GitLabAnalyzer{
				ID:      FerretAnalyzerID,
				Name:    FerretAnalyzerName,
				URL:     FerretAnalyzerURL,
				Vendor:  GitLabVendor{Name: FerretVendorName},
				Version: version.Short(), // Use actual version from version package
			},
			Scanner: GitLabScanner{
				ID:      FerretAnalyzerID,
				Name:    FerretAnalyzerName,
				URL:     FerretAnalyzerURL,
				Vendor:  GitLabVendor{Name: FerretVendorName},
				Version: version.Short(), // Use actual version from version package
			},
			Type:      GitLabSASTScanType,
			StartTime: startTime.Format("2006-01-02T15:04:05"),  // GitLab schema format
			EndTime:   time.Now().Format("2006-01-02T15:04:05"), // GitLab schema format
			Status:    "success",                                // Will be updated to "failure" if errors occur
		},
	}

	// The not-examined disclosure, BEFORE the zero-matches early return below.
	//
	// Placement is the whole correctness argument here. A scan that found nothing
	// AND could not read some of its files is the single most dangerous report this
	// tool can produce — an empty vulnerabilities array that looks like a clean bill
	// of health — and it is exactly the path that returns early. Attaching this
	// alongside the `truncated` block further down (which runs only when there are
	// matches) would make the signal vanish in the one case it exists for.
	//
	// Status deliberately stays "success": the scan DID succeed. The enum is only
	// success|failure, so reporting "failure" would claim the analyzer broke, which
	// is a different and false statement. Coverage is reported through messages, and
	// the exit code (with --fail-on-incomplete) carries the verdict.
	addNotExaminedMessages(report, options)
	addUnredactedMessages(report, options)
	addScopeMessages(report, options, len(suppressedMatches) > 0)

	// Handle empty results - return valid empty GitLab report structure
	if len(matches) == 0 && len(suppressedMatches) == 0 {
		if options.Verbose {
			log.Printf("GitLab SAST Formatter: No matches found, returning empty report")
		}

		// Update end time for empty report
		report.Scan.EndTime = time.Now().Format("2006-01-02T15:04:05") // GitLab schema format

		// Validate the empty report
		if err := f.validator.ValidateReport(report); err != nil {
			// If validation fails, set status to failure but still return the report
			report.Scan.Status = "failure"
			if options.Verbose {
				log.Printf("GitLab SAST Formatter: Empty report validation failed: %v", err)
			}
		}

		// Marshal empty report to JSON
		jsonBytes, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return "", NewFormatterError("failed to marshal empty report JSON", err)
		}

		return string(jsonBytes), nil
	}

	// Apply the shared total display order before emitting. This is the one
	// formatter that never sorted its findings at all, so the vulnerabilities
	// array followed the scanner's arrival order (per-file worker completion) and
	// every run of one unchanged scan produced a differently-ordered report.
	sortedMatches := make([]detector.Match, len(matches))
	copy(sortedMatches, matches)
	sort.SliceStable(sortedMatches, func(i, j int) bool {
		return shared.LessByPriority(sortedMatches[i], sortedMatches[j])
	})

	// Honor --limit, after the sort so the vulnerabilities kept are the
	// highest-confidence ones rather than an arbitrary prefix.
	sortedMatches, totalVulns, truncated := shared.ApplyLimit(sortedMatches, options)

	// Say so when --limit dropped vulnerabilities.
	//
	// Without this the report is indistinguishable from a complete one: a GitLab
	// security dashboard counting `vulnerabilities` sees the capped number and
	// nothing anywhere says more existed. Silently under-reporting is worse than
	// reporting nothing, because the count looks authoritative. text/json/yaml
	// already disclose this; the four machine-readable formats did not.
	if truncated {
		report.Scan.Truncated = true
		report.Scan.TotalVulnerabilities = totalVulns
	}

	// Process each match with proper error handling
	processedCount := 0
	errorCount := 0

	// Last-resort guard against two findings sharing an id.
	//
	// The column now in the id distinguishes findings whose text was lifted from the
	// line, but a SYNTHESISED match text — a social-media cluster, a consolidated
	// intellectual-property span — has no literal position and so carries no column.
	// Two of those on one line still hash alike, and GitLab deduplicates by id, so a
	// collision silently drops a reported finding. Disambiguate instead, walking
	// sortedMatches so the suffix is stable run to run.
	idSeen := make(map[string]int, len(sortedMatches))

	// Suppressed findings (populated only under --show-suppressed) follow the active
	// ones in the same total order, so a default run is byte-identical to before.
	sortedSuppressed := make([]detector.SuppressedMatch, len(suppressedMatches))
	copy(sortedSuppressed, suppressedMatches)
	shared.SortSuppressedByPriority(sortedSuppressed)

	items := make([]emitItem, 0, len(sortedMatches)+len(sortedSuppressed))
	for _, m := range sortedMatches {
		items = append(items, emitItem{match: m})
	}
	for i := range sortedSuppressed {
		items = append(items, emitItem{match: sortedSuppressed[i].Match, suppressed: &sortedSuppressed[i]})
	}

	for i, item := range items {
		match := item.match
		// Validate the match before processing
		if err := f.mapper.ValidateMapping(match); err != nil {
			errorCount++
			if options.Verbose {
				log.Printf("GitLab SAST Formatter: Skipping invalid match %d: %v", i, err)
			}
			continue
		}

		// Map to GitLab vulnerability format
		vuln, err := f.mapper.MapToGitLabVulnerability(match, options.SourceRoot)
		if err != nil {
			errorCount++
			if options.Verbose {
				log.Printf("GitLab SAST Formatter: Failed to map match %d: %v", i, err)
			}
			continue
		}

		// Sanitize the vulnerability data to ensure no sensitive information is exposed.
		//
		// The description is handed the location the mapper just produced, not match.Filename:
		// a vulnerability whose free text names a different path than its own location.file is
		// internally inconsistent, and the absolute spelling is the host layout disclosure
		// location.file exists to keep out of the report (#712).
		vuln.Message = f.sanitizer.SanitizeMessage(match)
		vuln.Description = f.sanitizer.SanitizeDescription(match, vuln.Location.File, options.ShowMatch)
		if item.suppressed != nil {
			markSuppressed(vuln, *item.suppressed)
		}

		// See idSeen: a repeat id would be dropped by the consumer, so suffix it.
		baseID := vuln.ID
		if n := idSeen[baseID]; n > 0 {
			vuln.ID = fmt.Sprintf("%s-%d", baseID, n)
		}
		idSeen[baseID]++

		// Validate the vulnerability before adding
		if err := f.validator.ValidateVulnerability(vuln); err != nil {
			errorCount++
			if options.Verbose {
				log.Printf("GitLab SAST Formatter: Vulnerability validation failed for match %d: %v", i, err)
			}
			continue
		}

		report.Vulnerabilities = append(report.Vulnerabilities, *vuln)
		processedCount++
	}

	// Update end time after processing
	report.Scan.EndTime = time.Now().Format("2006-01-02T15:04:05") // GitLab schema format

	// Log processing summary
	if options.Verbose {
		log.Printf("GitLab SAST Formatter: Successfully processed %d/%d matches", processedCount, len(items))
		if errorCount > 0 {
			log.Printf("GitLab SAST Formatter: %d matches had errors and were skipped", errorCount)
		}
	}

	// Set scan status based on processing results
	if errorCount > 0 && processedCount == 0 {
		// All matches failed to process
		report.Scan.Status = "failure"
	} else if errorCount > 0 {
		// Some matches failed but some succeeded - still mark as success
		// GitLab will show the vulnerabilities that were successfully processed
		report.Scan.Status = "success"
	}

	// Validate the complete report
	if err := f.validator.ValidateReport(report); err != nil {
		// If final validation fails, set status to failure but still return the report
		report.Scan.Status = "failure"
		if options.Verbose {
			log.Printf("GitLab SAST Formatter: Final report validation failed: %v", err)
		}
		// Continue to return the report even if validation fails
		// This ensures GitLab gets some output rather than a complete failure
	}

	// Marshal to JSON with proper error handling
	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", NewFormatterError("failed to marshal report JSON", err)
	}

	return string(jsonBytes), nil
}

// Register the formatter during package initialization
func init() {
	formatters.Register(NewFormatter())
}

// emitItem is one finding on its way into the report: an active match, or a
// suppressed one (suppressed != nil) listed under --show-suppressed.
type emitItem struct {
	match      detector.Match
	suppressed *detector.SuppressedMatch
}

// maxSuppressionReasonLen caps the rule reason copied into a description.
const maxSuppressionReasonLen = 500

// markSuppressed turns an already-mapped vulnerability into a suppressed one: severity Info (the
// schema's lowest) and a description that leads with the rule id, reason and expiry. The id, location
// and identifiers stay those of an active finding, so suppressing a finding changes the severity of
// the GitLab record it already has instead of resolving it and creating another (#1166).
func markSuppressed(vuln *GitLabVulnerability, s detector.SuppressedMatch) {
	vuln.Severity = "Info"

	var b strings.Builder
	b.WriteString("**Suppressed by rule ")
	b.WriteString(oneLine(s.SuppressedBy, 100))
	b.WriteString(".**")
	if reason := oneLine(s.RuleReason, maxSuppressionReasonLen); reason != "" {
		b.WriteString(" Reason: ")
		b.WriteString(reason)
	}
	if s.ExpiresAt != nil {
		b.WriteString(" Expires: ")
		b.WriteString(s.ExpiresAt.UTC().Format("2006-01-02"))
		b.WriteString(".")
	}
	if s.Expired {
		b.WriteString(" The rule has expired.")
	}
	b.WriteString("\n\n")
	b.WriteString(vuln.Description)
	vuln.Description = b.String()
}

// oneLine collapses whitespace (including newlines) and caps the length, so a rule's free text
// cannot break the description's layout.
func oneLine(text string, limit int) string {
	text = strings.Join(strings.Fields(text), " ")
	if r := []rune(text); len(r) > limit {
		text = string(r[:limit]) + "..."
	}
	return text
}

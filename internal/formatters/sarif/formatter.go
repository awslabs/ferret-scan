// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	"github.com/awslabs/ferret-scan/v2/internal/formatters/shared"
	"github.com/awslabs/ferret-scan/v2/internal/version"
)

// Formatter implements the formatters.Formatter interface for SARIF output.
//
// It is intentionally stateless: the per-call rule set is built fresh inside
// each Format() call (see below). Earlier versions cached a RuleManager on the
// Formatter, which — because the formatter is registered as a process singleton
// in formatters.DefaultRegistry — accumulated rules across Format() calls, so a
// SARIF report's tool.driver.rules array depended on everything formatted
// earlier in the same process. Harmless for the CLI (one Format per process)
// but a real cross-invocation contamination bug for long-lived embedders (the
// web server formats repeatedly). Building the RuleManager per call makes each
// report depend only on its own matches and is concurrency-safe.
type Formatter struct{}

// NewFormatter creates a new SARIF formatter instance.
func NewFormatter() *Formatter {
	return &Formatter{}
}

// Name returns the name of the formatter
func (f *Formatter) Name() string {
	return "sarif"
}

// Description returns a brief description of the formatter
func (f *Formatter) Description() string {
	return "SARIF 2.1.0 format for integration with GitHub Security, IDEs, and security platforms"
}

// FileExtension returns the recommended file extension for SARIF files
func (f *Formatter) FileExtension() string {
	return ".sarif"
}

// Format converts matches and suppressed matches to SARIF 2.1.0 format
func (f *Formatter) Format(matches []detector.Match, suppressedMatches []detector.SuppressedMatch, options formatters.FormatterOptions) (string, error) {
	// Handle nil inputs gracefully
	if matches == nil {
		matches = []detector.Match{}
	}
	if suppressedMatches == nil {
		suppressedMatches = []detector.SuppressedMatch{}
	}

	// Apply confidence filtering before conversion
	filteredMatches := shared.FilterMatchesByConfidence(matches, options)

	// Give the results the shared total order. Safe to sort in place: the filter
	// above returned a fresh slice, so the caller's slice is untouched.
	shared.SortMatchesByPriority(filteredMatches)

	// Suppressed results carry the same total order as active ones, so the
	// `results` array of two SARIF reports of one unchanged scan is comparable.
	shared.SortSuppressedByPriority(suppressedMatches)

	// Honor --limit before the report is built, so tool.driver.rules is derived
	// from the results actually emitted rather than from findings the report
	// never mentions.
	filteredMatches, totalFindings, truncated := shared.ApplyLimit(filteredMatches, options)

	// Fresh per-call rule manager + mapper so the rules array derives only from
	// THIS call's matches (no cross-call accumulation).
	ruleManager := NewRuleManager()
	mapper := NewVulnerabilityMapper(ruleManager)

	// Build the SARIF report
	report := f.buildReport(mapper, ruleManager, filteredMatches, suppressedMatches, options, totalFindings, truncated)

	// Marshal to JSON with indentation for readability
	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal SARIF report: %w", err)
	}

	return string(jsonBytes), nil
}

// buildReport constructs the complete SARIF report structure. The mapper and
// ruleManager are per-call (constructed in Format) so the rules array reflects
// only this report's matches.
func (f *Formatter) buildReport(mapper *VulnerabilityMapper, ruleManager *RuleManager, matches []detector.Match, suppressedMatches []detector.SuppressedMatch, options formatters.FormatterOptions, totalFindings int, truncated bool) *SARIFReport {
	// Convert matches to SARIF results.
	//
	// Non-nil, not `var results []SARIFResult`. A nil slice marshals to JSON null,
	// and SARIF 2.1.0 types run.results as the single string "array" — not
	// ["array","null"] — so a scan that finds nothing emitted:
	//
	//	"results": null
	//
	// which is schema-INVALID. That matters far more than it looks: GitLab ingests
	// SARIF via artifacts:reports:sarif and rejects the WHOLE report on a schema
	// error, and github/codeql-action validates before upload. So the one case where
	// the tool has nothing to report — a clean scan — was the case where the report
	// could be thrown away in its entirety.
	//
	// The empty array says "scanned, found nothing", which is a true and useful
	// statement. Null says nothing at all, and invalidly.
	//
	// 5 of the 44 committed SARIF goldens carried the null before this change.
	results := []SARIFResult{}

	// Process active matches
	for _, match := range matches {
		result, err := mapper.MapToSARIFResult(match, options)
		if err != nil {
			// Log error but continue processing other matches
			// In production, you might want to use a proper logger here
			continue
		}
		results = append(results, *result)
	}

	// Process suppressed matches
	for _, suppressed := range suppressedMatches {
		result, err := mapper.MapSuppressedMatch(suppressed, options)
		if err != nil {
			// Log error but continue processing other matches
			continue
		}
		results = append(results, *result)
	}

	// SARIF 2.1.0 §3.27.23: the suppressions values of all results in a run are
	// either all null (absent) or all non-null. When any result carries a
	// suppression, every other result states "not suppressed" with an empty
	// array. Enforced here, once, so every result kind inherits it.
	anySuppressed := false
	for i := range results {
		if results[i].Suppressions != nil {
			anySuppressed = true
			break
		}
	}
	if anySuppressed {
		for i := range results {
			if results[i].Suppressions == nil {
				results[i].Suppressions = &[]SARIFSuppression{}
			}
		}
	}

	// Build tool driver with metadata and rules
	driver := f.buildDriver(ruleManager)

	// Create the SARIF run, declaring the base every result's uriBaseId refers to and the unit
	// every region's columns are counted in.
	run := SARIFRun{
		Tool: SARIFTool{
			Driver: driver,
		},
		Results:            results,
		OriginalURIBaseIDs: buildOriginalURIBaseIDs(options.SourceRoot),
		ColumnKind:         columnKind,
	}

	// Say so when --limit dropped results.
	//
	// Without this the report is indistinguishable from a complete one: a consumer
	// counting `results` gets the capped number and nothing anywhere says more
	// findings existed. For a security tool feeding a dashboard or a gate, silently
	// under-reporting is worse than reporting nothing, because the number looks
	// authoritative. text/json/yaml already disclose it; these four formats did not.
	if truncated {
		run.Properties = map[string]interface{}{
			"ferretScanTruncated":     true,
			"ferretScanTotalFindings": totalFindings,
			"ferretScanResultsShown":  len(results),
		}
	}

	// Declare the files that were NOT examined.
	//
	// Unconditional — outside the `truncated` branch above and reached on every
	// path, including a scan that produced zero results. A clean-looking report over
	// unreadable files is the most dangerous document this tool can emit, so the
	// disclosure must not sit behind a has-findings condition.
	attachNotExamined(&run, options)
	attachUnredacted(&run, options)
	// Before the sub-type notifications, so a run that narrowed both says the wider fact first.
	attachScope(&run, options)
	attachDisabledDetectionTypes(&run, options)
	attachConfigWarnings(&run, options)

	// Create the top-level SARIF report
	report := &SARIFReport{
		Schema:  SARIFSchemaURL,
		Version: SARIFVersion,
		Runs:    []SARIFRun{run},
	}

	return report
}

// buildDriver constructs the SARIF tool driver with metadata and rules from the
// per-call ruleManager.
func (f *Formatter) buildDriver(ruleManager *RuleManager) SARIFDriver {
	// Get version information
	versionStr := version.Short()

	// Collect all rules that were encountered during processing
	rules := ruleManager.GetAllRules()

	driver := SARIFDriver{
		Name:            ToolName,
		Version:         versionStr,
		SemanticVersion: versionStr,
		InformationURI:  ToolInformationURI,
		Rules:           rules,
	}

	return driver
}

// buildOriginalURIBaseIDs declares what %SRCROOT% means, so a consumer can resolve the
// root-relative uri on every result.
//
// This replaces a hardcoded versionControlProvenance block that described the WRONG
// repository. Measured on main, for every SARIF file the tool has ever emitted:
//
//	"versionControlProvenance": [{
//	  "repositoryUri": "https://github.com/awslabs/ferret-scan",   <- OUR repository, not the
//	                                                                  one being scanned
//	  "revisionId": "0.0.0-development",                           <- the TOOL version, where
//	                                                                  the field wants the
//	                                                                  scanned repo's commit
//	  "mappedTo": {"uriBaseId": "%SRCROOT%"}
//	}]
//
// SARIF 2.1.0 §3.14.7 types versionControlDetails as the repository the analyzed source came
// from, and mappedTo as where that repository's root sits in the local file system. Ours
// described the analyzer, which made the %SRCROOT% binding misleading as well as wrong — every
// report claimed the scanned source was awslabs/ferret-scan (#713).
//
// originalUriBaseIds (§3.14.14) is the direct mechanism and needs nothing from version control,
// which matters because this tool deliberately does not discover repositories: it runs on
// arbitrary directories and on phones, so there is no commit to report (see #710 for why the
// root is the scan target rather than a discovered .git). Populating the provenance block
// correctly would have required exactly the git knowledge #710 rejected.
//
// Empty when no root is known. The uri then appears only where a result fell back to an
// absolute file: URI, which needs no base — and a %SRCROOT% with no definition is what #711
// called a dangling reference.
func buildOriginalURIBaseIDs(sourceRoot string) map[string]SARIFArtifactLocation {
	if sourceRoot == "" {
		return nil
	}
	abs, err := filepath.Abs(sourceRoot)
	if err != nil {
		return nil
	}

	// §3.14.14: the uri is absolute and, naming a directory, "SHOULD end with a slash".
	slashRoot := filepath.ToSlash(abs)
	if !strings.HasSuffix(slashRoot, "/") {
		slashRoot += "/"
	}

	return map[string]SARIFArtifactLocation{
		srcRootBaseID: {URI: absoluteFileURI(slashRoot)},
	}
}

// init registers the SARIF formatter with the global formatter registry
func init() {
	formatters.Register(NewFormatter())
}

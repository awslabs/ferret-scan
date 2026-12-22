// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package text

import (
	"fmt"
	"github.com/awslabs/ferret-scan/v2/internal/displaytext"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/explain"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	"github.com/awslabs/ferret-scan/v2/internal/formatters/shared"

	"github.com/fatih/color"
)

// Formatter implements text-based output formatting
type Formatter struct {
	colors map[string]*color.Color
}

// NewFormatter creates a new text formatter
func NewFormatter() *Formatter {
	return &Formatter{
		colors: map[string]*color.Color{
			"green":   color.New(color.FgGreen),
			"yellow":  color.New(color.FgYellow),
			"red":     color.New(color.FgRed),
			"cyan":    color.New(color.FgCyan),
			"magenta": color.New(color.FgMagenta),
			"blue":    color.New(color.FgBlue),
			"white":   color.New(color.FgWhite, color.Bold),
		},
	}
}

// displayMatchText returns the text to print for a match's value, honoring the
// ShowMatch redaction control. The raw matched value is revealed ONLY when
// --show-match is set; --verbose controls how much detail/structure is shown,
// not whether the secret is exposed. Every site that would otherwise print
// match.Text must go through this helper so verbose output cannot re-leak a
// value that ShowMatch is meant to hide.
// displayPath masks sensitive values embedded in a path unless --show-match
// was passed, matching formatters.ReportPath for the machine formats.
func displayPath(path string, options formatters.FormatterOptions) string {
	if options.ShowMatch {
		return path
	}
	return formatters.MaskSensitivePath(path)
}

func displayMatchText(match detector.Match, options formatters.FormatterOptions) string {
	if !options.ShowMatch {
		return "[HIDDEN]"
	}
	return match.Text
}

func (f *Formatter) Name() string {
	return "text"
}

func (f *Formatter) Description() string {
	return "Human-readable text output with colors and tables"
}

func (f *Formatter) FileExtension() string {
	return ".txt"
}

func (f *Formatter) Format(matches []detector.Match, suppressedMatches []detector.SuppressedMatch, options formatters.FormatterOptions) (string, error) {
	// Disable colors if requested
	if options.NoColor {
		color.NoColor = true
	}

	// Give the suppressed findings the same total order as the active ones.
	// Done here, before any of the branches below, because every one of them can
	// reach an emit path (empty-matches, precommit, and the normal report all
	// print [SUPP] rows).
	shared.SortSuppressedByPriority(suppressedMatches)

	// Check if we're in pre-commit mode for optimized output
	isPrecommitMode := f.isPrecommitMode(options)

	if len(matches) == 0 {
		if len(suppressedMatches) > 0 {
			if isPrecommitMode {
				return f.formatPrecommitOutput([]detector.Match{}, suppressedMatches, options), nil
			}
			return f.formatTextWithSuppressed([]detector.Match{}, suppressedMatches, options), nil
		}
		if isPrecommitMode && options.MayStaySilent() {
			return "", nil // Silent success in pre-commit mode when no matches
		}
		if isPrecommitMode {
			// The run BLOCKS. Silence here rejects the commit with no explanation on any
			// stream — see FormatterOptions.MayStaySilent.
			return f.formatPrecommitOutput(matches, suppressedMatches, options), nil
		}
		return f.noMatchesText("No matches found.", options), nil
	}

	// Filter matches by confidence level
	filteredMatches := f.filterMatchesByConfidence(matches, options)
	if len(filteredMatches) == 0 {
		if len(suppressedMatches) > 0 {
			if isPrecommitMode {
				return f.formatPrecommitOutput([]detector.Match{}, suppressedMatches, options), nil
			}
			return f.formatTextWithSuppressed([]detector.Match{}, suppressedMatches, options), nil
		}
		if isPrecommitMode && options.MayStaySilent() {
			return "", nil // Silent success in pre-commit mode when no matches at specified levels
		}
		if isPrecommitMode {
			// Blocking, but the confidence filter emptied the report: render the UNFILTERED
			// matches, because the exit policy judged those. MatchesToReport owns that choice.
			return f.formatPrecommitOutput(filteredMatches, suppressedMatches, options), nil
		}
		return f.noMatchesText("No matches found at the specified confidence levels.", options), nil
	}

	// Sort by confidence descending, then type ascending for priority ordering
	f.sortMatchesByPriority(filteredMatches)

	if isPrecommitMode {
		return f.formatPrecommitOutput(filteredMatches, suppressedMatches, options), nil
	}

	// Determine output writer: stream directly if StreamWriter is set,
	// otherwise buffer into a strings.Builder.
	var w io.Writer
	if options.StreamWriter != nil {
		w = options.StreamWriter
	} else {
		w = &strings.Builder{}
	}

	f.writeFormattedOutput(w, filteredMatches, suppressedMatches, options)

	// If streaming, content was already written — return empty string.
	if options.StreamWriter != nil {
		return "", nil
	}
	return w.(*strings.Builder).String(), nil
}

// sortMatchesByPriority sorts matches by the shared total display order:
// confidence descending, then type, line, filename and text ascending. The
// tiebreakers past type make it a total order, so the printed sequence is stable
// run to run even when the caller's input order is not (upstream map iteration
// can permute same-(confidence,type) findings). Shares shared.LessByPriority
// with the JSON/YAML path so the two orderings cannot drift apart.
func (f *Formatter) sortMatchesByPriority(matches []detector.Match) {
	sort.SliceStable(matches, func(i, j int) bool {
		return shared.LessByPriority(matches[i], matches[j])
	})
}

// writeFormattedOutput writes the formatted text output to the given writer,
// applying limit truncation and summary header/footer.
func (f *Formatter) writeFormattedOutput(w io.Writer, matches []detector.Match, suppressedMatches []detector.SuppressedMatch, options formatters.FormatterOptions) {
	// Apply limit: determine how many findings to show. The summary keeps
	// reporting the pre-truncation total.
	displayMatches, totalFindings, truncated := shared.ApplyLimit(matches, options)

	// Add headers for non-verbose mode
	if !options.Verbose && (len(displayMatches) > 0 || len(suppressedMatches) > 0) {
		f.appendHeaders(w, displayMatches, options)
	}

	// Display findings
	for _, match := range displayMatches {
		confidenceLevel := f.getConfidenceLevel(match.Confidence)

		if !options.Verbose {
			f.appendSummaryLine(w, match, confidenceLevel, displayMatches, false, options)
			continue
		}

		f.appendDetailedMatch(w, match, confidenceLevel, options)
	}

	// Display suppressed findings if provided
	if len(suppressedMatches) > 0 {
		for _, suppressed := range suppressedMatches {
			match := suppressed.Match
			confidenceLevel := f.getConfidenceLevel(match.Confidence)

			if !options.Verbose {
				f.appendSummaryLine(w, match, confidenceLevel, displayMatches, true, options)
				continue
			}

			f.appendDetailedSuppressedMatch(w, suppressed, confidenceLevel, options)
		}
	}

	// Print truncation footer
	if truncated {
		remaining := totalFindings - len(displayMatches)
		footer := fmt.Sprintf("\n... and %d more findings (use --limit 0 to show all)\n", remaining)
		fmt.Fprint(w, footer)
	}

	// Print summary footer when stats are available
	if options.Stats != nil {
		f.writeSummaryHeader(w, options)
	}

	// The scope of a narrowed run, last. Set apart by a blank line when there was no summary block
	// to close the findings above it.
	if line := scopeLine(options); line != "" {
		if options.Stats == nil {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, line)
	}
}

// scopeLine is the "Scope:" line a NARROWED run's text report carries, then a "Config:" line when a
// configuration other than the built-in one governed the run, or "" (#904, #1007). A discovered
// project config is named whether or not it narrowed anything.
//
// Without it, `--checks SSN` over a file holding an email address printed "No matches found." — the
// exact words a clean full scan prints. A full-scope run has no scope, so its text keeps every byte,
// and pre-commit text never reaches this: that output is read mid-commit, and the machine reports
// carry the profile.
//
// Sanitized because the profile name is config-supplied and this goes to a terminal.
func scopeLine(options formatters.FormatterOptions) string {
	if options.Scan == nil {
		return ""
	}
	var lines []string
	if options.Scan.Narrowed() {
		lines = append(lines, options.Scan.TextLine())
	}
	if c := options.Scan.ConfigLine(); c != "" {
		lines = append(lines, c)
	}
	return displaytext.SanitizeDisplayText(strings.Join(lines, "\n"))
}

// withScopeLine appends the scope line to a "no matches" report, which has no trailing newline.
func withScopeLine(s string, options formatters.FormatterOptions) string {
	if line := scopeLine(options); line != "" {
		return s + "\n" + line
	}
	return s
}

// noMatchesText renders the empty-result message, plus the not-examined footer when
// there is one.
//
// The four "no matches" early returns bypass writeSummaryHeader entirely, so before
// this a scan of two unreadable files printed exactly "No matches found." — the most
// dangerous output the tool can produce, because it is the same text a genuinely
// clean scan produces. The footer is the only thing distinguishing "I looked and
// found nothing" from "I could not look".
// disclosureFooter is everything the summary frame must enclose below its own line.
//
// Two independent disclosures land here — coverage gaps (files never fully read) and
// redaction refusals (values reported but left in cleartext) — and a run can have
// both. They are joined rather than given separate frames because the frame's job is
// to keep one contiguous block on ONE stream: two frames printed in sequence read as
// two reports, and a piped stdout could receive one and not the other.
//
// Each block carries its own heading, so no divider is added between them; the
// headings already say which is which.
func disclosureFooter(options formatters.FormatterOptions) string {
	// The redaction block is rendered HERE from the structured disclosure, so it does
	// not depend on a caller having built prose. UnredactedFooter remains an override
	// for a caller that wants its own wording; empty means "derive it", which is what
	// the CLI, the web UI and every library consumer do.
	unredacted := options.UnredactedFooter
	if unredacted == "" {
		total := 0
		if options.Stats != nil {
			total = options.Stats.TotalFiles
		}
		// The exit hint is omitted when the not-examined block above already carries
		// it: both feed the same --fail-on-incomplete escalation, so printing the same
		// instruction twice inside one frame reads as two separate policies.
		unredacted = formatters.RenderBlock(options.Unredacted, total, options.FailOnIncomplete,
			options.NotExaminedFooter == "")
	}

	switch {
	case options.NotExaminedFooter == "":
		return unredacted
	case unredacted == "":
		return options.NotExaminedFooter
	default:
		return options.NotExaminedFooter + unredacted
	}
}

func (f *Formatter) noMatchesText(msg string, options formatters.FormatterOptions) string {
	footer := disclosureFooter(options)
	if footer == "" {
		return withScopeLine(msg, options)
	}

	width := summaryRuleFloor
	for _, line := range strings.Split(footer, "\n") {
		if n := displayWidth(line); n > width {
			width = n
		}
	}
	if width > summaryRuleCeiling {
		width = summaryRuleCeiling
	}

	return withScopeLine(msg+"\n\n"+
		rule("─", width)+"\n"+
		footer+
		rule("═", width), options)
}

// Rule width bounds.
//
// The frame grows to fit its content but stops at summaryRuleCeiling: a single deep
// file path can be 200+ characters, and a rule that long wraps in any normal
// terminal, which looks far worse than a path overhanging its frame by a few
// characters. 120 is the widest common terminal default.
const (
	summaryRuleFloor   = 80
	summaryRuleCeiling = 120
)

// rule repeats r to the given width.
func rule(r string, width int) string {
	return strings.Repeat(r, width)
}

// displayWidth counts RUNES, not bytes.
//
// The summary and footer contain an em-dash and a middle dot, which are 3 and 2
// bytes in UTF-8. Sizing a rule with len() therefore over-ran the text by several
// characters for every non-ASCII glyph on the line.
func displayWidth(s string) int {
	return len([]rune(s))
}

// writeSummaryHeader writes the scan summary block to the writer.
//
// Frame: DOUBLE rule at the top and bottom of the whole block, SINGLE rule between
// the summary counts and the not-examined detail. The two sections are one block
// with a divider, not two stacked boxes.
//
// Rules are sized to the widest line they enclose. At a fixed 80 characters the
// summary line ("Files: 276 scanned, 24 NOT examined | Findings: 4631 (1131 high,
// 2535 medium, 965 low)" is 86) ran past its own frame.
func (f *Formatter) writeSummaryHeader(w io.Writer, options formatters.FormatterOptions) {
	stats := options.Stats

	summaryLine := fmt.Sprintf("Files: %d scanned", stats.FilesProcessed)
	// Only mention the categories that actually occurred. A clean run reads
	// "Files: 12 scanned | Findings: 0" rather than carrying two zeroes the reader
	// has to check every time.
	if stats.FilesNotExamined > 0 {
		summaryLine += fmt.Sprintf(", %d NOT examined", stats.FilesNotExamined)
	}
	if stats.FilesSkipped > 0 {
		summaryLine += fmt.Sprintf(", %d skipped", stats.FilesSkipped)
		// Name the types. A bare count leaves the operator unable to tell build detritus from
		// documents they care about, on the one axis where a mistake is silent.
		if h := formatters.FormatSkippedTypes(stats.SkippedTypes); h != "" {
			summaryLine += " " + h
		}
	}
	summaryLine += fmt.Sprintf(" | Findings: %d (%d high, %d medium, %d low)",
		stats.TotalFindings, stats.High, stats.Medium, stats.Low)
	if stats.Suppressed > 0 {
		summaryLine += fmt.Sprintf(" | %d suppressed", stats.Suppressed)
	}

	// Width covers every line the frame encloses, including the footer's.
	width := summaryRuleFloor
	if n := displayWidth(summaryLine); n > width {
		width = n
	}
	footer := disclosureFooter(options)
	for _, line := range strings.Split(footer, "\n") {
		if n := displayWidth(line); n > width {
			width = n
		}
	}
	if width > summaryRuleCeiling {
		width = summaryRuleCeiling
	}

	const heading = "═══ Scan Summary "
	top := heading + rule("═", width-displayWidth(heading))

	fmt.Fprintf(w, "\n%s\n", top)
	fmt.Fprintln(w, summaryLine)

	if footer == "" {
		fmt.Fprintf(w, "%s\n", rule("═", width))
		return
	}

	// Single rule divides the two sections; double rule closes the block.
	fmt.Fprintf(w, "%s\n", rule("─", width))
	fmt.Fprint(w, footer)
	fmt.Fprintf(w, "%s\n", rule("═", width))
}

// filterMatchesByConfidence filters matches based on confidence level settings
func (f *Formatter) filterMatchesByConfidence(matches []detector.Match, options formatters.FormatterOptions) []detector.Match {
	var filtered []detector.Match
	for _, match := range matches {
		if (match.Confidence >= 90 && options.ConfidenceLevel["high"]) ||
			(match.Confidence >= 60 && match.Confidence < 90 && options.ConfidenceLevel["medium"]) ||
			(match.Confidence < 60 && options.ConfidenceLevel["low"]) {
			filtered = append(filtered, match)
		}
	}

	// A run that BLOCKS must not be reported as clean.
	//
	// The confidence filter narrows what the operator sees; the exit policy judges the UNFILTERED
	// set. When those disagree — a finding inside the blocking policy but outside the display
	// filter — every formatter downstream renders an empty or affirmatively-clean document while
	// the commit is rejected. Measured: rc 1 with 0 bytes on stdout and stderr for text/json/yaml/
	// csv, and `failures="0"` / `results: []` for junit/sarif/gitlab-sast.
	//
	// Applied HERE, inside the filter, rather than at each formatter's call site, so a formatter
	// added later cannot miss it. formatters.MatchesToReport widens only when the run blocks and
	// the filter emptied the report, so --confidence keeps meaning what it says on every other run.
	return formatters.MatchesToReport(filtered, matches, options)
}

// formatTextWithSuppressed formats matches and suppressed findings as text output
func (f *Formatter) formatTextWithSuppressed(matches []detector.Match, suppressedMatches []detector.SuppressedMatch, options formatters.FormatterOptions) string {
	var builder strings.Builder
	f.writeFormattedOutput(&builder, matches, suppressedMatches, options)
	return builder.String()
}

// appendHeaders adds column headers to the writer
func (f *Formatter) appendHeaders(w io.Writer, matches []detector.Match, options formatters.FormatterOptions) {
	matchWidth := f.calculateMatchColumnWidth(matches, options)
	headerStr := fmt.Sprintf("%-8s %-12s %-20s %-8s %-10s %-*s %s\n",
		"LEVEL", "VALIDATOR", "TYPE", "CONF%", "LINE", matchWidth, "MATCH", "FILE")
	if !options.NoColor {
		headerStr = f.colors["white"].Sprintf("%-8s %-12s %-20s %-8s %-10s %-*s %s\n",
			"LEVEL", "VALIDATOR", "TYPE", "CONF%", "LINE", matchWidth, "MATCH", "FILE")
	}
	io.WriteString(w, headerStr)

	// Add separator line with dynamic width
	totalWidth := 8 + 1 + 12 + 1 + 20 + 1 + 8 + 1 + 10 + 1 + matchWidth + 1 + 10 // approximate
	separator := strings.Repeat("-", totalWidth) + "\n"
	if !options.NoColor {
		separator = f.colors["white"].Sprint(strings.Repeat("-", totalWidth) + "\n")
	}
	io.WriteString(w, separator)
}

// calculateMatchColumnWidth calculates the optimal width for the match column
func (f *Formatter) calculateMatchColumnWidth(matches []detector.Match, options formatters.FormatterOptions) int {
	maxWidth := 10 // Minimum width for "[HIDDEN]"
	for _, match := range matches {
		if options.ShowMatch {
			matchText := strings.ReplaceAll(match.Text, "\n", " ")
			matchText = strings.ReplaceAll(matchText, "\t", " ")
			runeCount := len([]rune(matchText))
			if runeCount > maxWidth {
				maxWidth = runeCount
			}
		}
	}
	// Cap at 30 characters for readability
	if maxWidth > 30 {
		maxWidth = 30
	}
	return maxWidth
}

// appendSummaryLine adds a single line summary to the writer
func (f *Formatter) appendSummaryLine(w io.Writer, match detector.Match, confidenceLevel string, allMatches []detector.Match, suppressed bool, options formatters.FormatterOptions) {
	// Get the appropriate color for the confidence level
	var levelColor *color.Color
	if suppressed {
		// Use dimmed colors for suppressed findings
		levelColor = f.colors["white"] // Dimmed appearance
	} else {
		switch confidenceLevel {
		case "HIGH":
			levelColor = f.colors["red"]
		case "MEDIUM":
			levelColor = f.colors["yellow"]
		case "LOW":
			levelColor = f.colors["green"]
		}
	}

	// Format confidence level (fixed width)
	var levelStr string
	if suppressed {
		levelStr = fmt.Sprintf("[%-6s]", "SUPP")
		if !options.NoColor {
			levelStr = f.colors["white"].Sprintf("[%-6s]", "SUPP")
		}
	} else {
		levelStr = fmt.Sprintf("[%-6s]", confidenceLevel)
		if !options.NoColor {
			levelStr = levelColor.Sprintf("[%-6s]", confidenceLevel)
		}
	}

	// Format type (fixed width, with smart truncation)
	typeDisplay := match.Type
	// For INTELLECTUAL_PROPERTY, show the specific sub-type (copyright, patent, etc.)
	if match.Type == "INTELLECTUAL_PROPERTY" && match.Metadata != nil {
		if ipType, ok := match.Metadata["ip_type"].(string); ok && ipType != "" {
			typeDisplay = strings.ToUpper(ipType)
		} else if ipTypes, ok := match.Metadata["ip_types"].([]string); ok && len(ipTypes) > 0 {
			typeDisplay = strings.ToUpper(ipTypes[0])
			if len(ipTypes) > 1 {
				typeDisplay += fmt.Sprintf("+%d", len(ipTypes)-1)
			}
		}
	}
	if len(typeDisplay) > 20 {
		typeDisplay = typeDisplay[:17] + "..."
	}
	typeStr := fmt.Sprintf("%-20s", typeDisplay)
	if !options.NoColor {
		typeStr = f.colors["cyan"].Sprintf("%-20s", typeDisplay)
	}

	// Format confidence percentage (fixed width)
	confidenceStr := fmt.Sprintf("%7.2f%%", match.Confidence)
	if !options.NoColor {
		confidenceStr = f.colors["blue"].Sprintf("%7.2f%%", match.Confidence)
	}

	// Format line number (fixed width, right-aligned)
	lineStr := fmt.Sprintf("line %8s", shared.LineColumn(match.LineNumber, match.StartColumn))
	if !options.NoColor {
		lineStr = f.colors["magenta"].Sprintf("line %8s", shared.LineColumn(match.LineNumber, match.StartColumn))
	}

	// Format validator name (fixed width)
	validatorName := match.Validator
	if len(validatorName) > 12 {
		validatorName = validatorName[:9] + "..."
	}
	validatorStr := fmt.Sprintf("%-12s", validatorName)
	if !options.NoColor {
		validatorStr = f.colors["green"].Sprintf("%-12s", validatorName)
	}

	// Show match text (dynamic width for alignment). Revealed only when
	// ShowMatch is set; --verbose alone must not expose the value.
	targetWidth := f.calculateMatchColumnWidth(allMatches, options)
	matchText := displayMatchText(match, options)
	if options.ShowMatch {
		matchText = strings.ReplaceAll(matchText, "\n", " ")
		matchText = strings.ReplaceAll(matchText, "\t", " ")

		// For metadata fields, extract just the value part to avoid redundancy with TYPE column
		if match.Validator == "metadata" && strings.Contains(matchText, ":") {
			parts := strings.SplitN(matchText, ":", 2)
			if len(parts) == 2 {
				value := strings.TrimSpace(parts[1])
				if value != "" {
					matchText = value
				}
			}
		}

		// Truncate if needed for consistent alignment using rune count
		runes := []rune(matchText)
		if len(runes) > targetWidth {
			matchText = string(runes[:targetWidth-3]) + "..."
		}
	}
	// Ensure exactly targetWidth visible characters by padding with spaces
	runeCount := len([]rune(matchText))
	padding := targetWidth - runeCount
	if padding > 0 {
		matchText += strings.Repeat(" ", padding)
	}
	matchStr := matchText

	// Format filename with smart path display
	// Sanitized BEFORE colouring: colour wraps the string, so escaping afterwards would
	// have to reach inside ferret's own ANSI. The filename is borrowed from the scanned
	// tree, so its control bytes are attacker input at a display sink (#381).
	filename := displaytext.SanitizeDisplayText(displayPath(f.getSmartFilename(match.Filename, allMatches), options))
	filenameStr := filename
	if !options.NoColor {
		filenameStr = f.colors["white"].Sprint(filename)
	}

	// Output in columnar format with better spacing
	fmt.Fprintf(w, "%s %s %s %s %s %s %s\n",
		levelStr,
		validatorStr,
		typeStr,
		confidenceStr,
		lineStr,
		matchStr,
		filenameStr)
}

// appendDetailedMatch adds detailed match information to the writer
func (f *Formatter) appendDetailedMatch(w io.Writer, match detector.Match, confidenceLevel string, options formatters.FormatterOptions) {
	// Title with color
	if !options.NoColor {
		f.colors["white"].Fprintf(w, "=== Match Details ===\n")
	} else {
		fmt.Fprintf(w, "=== Match Details ===\n")
	}

	// Match text with filename and line number. The value is shown only when
	// ShowMatch is set; verbose detail must not expose a hidden secret.
	shownText := displayMatchText(match, options)
	// Sanitized ONCE, before the branch, and that is the point: the two arms disagreed. The
	// NoColor arm escaped the filename and the coloured arm printed it raw, so `--verbose`
	// leaked control bytes on the DEFAULT invocation and was clean only when the operator
	// happened to pass --no-color. Measured: 1 raw ESC byte on stdout with colour, 0 without.
	// Deriving both arms from one value is what stops the next edit reintroducing the asymmetry.
	safeName := displaytext.SanitizeDisplayText(displayPath(match.Filename, options))
	if !options.NoColor {
		f.colors["cyan"].Fprintf(w, "Match found in ")
		f.colors["white"].Fprintf(w, "%s", safeName)
		f.colors["cyan"].Fprintf(w, " on ")
		f.colors["magenta"].Fprintf(w, "line %s", shared.LineColumn(match.LineNumber, match.StartColumn))
		f.colors["cyan"].Fprintf(w, ": %s\n", shownText)
	} else {
		fmt.Fprintf(w, "Match found in %s on line %s: %s\n",
			safeName, shared.LineColumn(match.LineNumber, match.StartColumn), shownText)
	}

	// Type
	if !options.NoColor {
		f.colors["cyan"].Fprintf(w, "Type: ")
		f.colors["white"].Fprintf(w, "%s\n", match.Type)
	} else {
		fmt.Fprintf(w, "Type: %s\n", match.Type)
	}

	// Vendor (if available)
	if vendor, ok := match.Metadata["vendor"].(string); ok {
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Vendor: ")
			f.colors["white"].Fprintf(w, "%s\n", vendor)
		} else {
			fmt.Fprintf(w, "Vendor: %s\n", vendor)
		}
	}

	// Country (if available)
	if country, ok := match.Metadata["country"].(string); ok {
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Country: ")
			f.colors["white"].Fprintf(w, "%s\n", country)
		} else {
			fmt.Fprintf(w, "Country: %s\n", country)
		}
	}

	// Format (if available)
	if format, ok := match.Metadata["format"].(string); ok {
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Format: ")
			f.colors["white"].Fprintf(w, "%s\n", format)
		} else {
			fmt.Fprintf(w, "Format: %s\n", format)
		}
	}

	// Confidence level
	var levelColor *color.Color
	switch confidenceLevel {
	case "HIGH":
		levelColor = f.colors["red"]
	case "MEDIUM":
		levelColor = f.colors["yellow"]
	case "LOW":
		levelColor = f.colors["green"]
	}

	if !options.NoColor {
		f.colors["cyan"].Fprintf(w, "Confidence level: ")
		f.colors["white"].Fprintf(w, "%.2f%% ", match.Confidence)
		levelColor.Fprintf(w, "(%s)\n", confidenceLevel)
	} else {
		fmt.Fprintf(w, "Confidence level: %.2f%% (%s)\n", match.Confidence, confidenceLevel)
	}

	// Context impact (if available)
	if impact, ok := match.Metadata["context_impact"].(float64); ok {
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Context impact: ")
			if impact > 0 {
				f.colors["green"].Fprintf(w, "+%.2f%%\n", impact)
			} else if impact < 0 {
				f.colors["red"].Fprintf(w, "%.2f%%\n", impact)
			} else {
				f.colors["white"].Fprintf(w, "0.00%%\n")
			}
		} else {
			if impact > 0 {
				fmt.Fprintf(w, "Context impact: +%.2f%%\n", impact)
			} else {
				fmt.Fprintf(w, "Context impact: %.2f%%\n", impact)
			}
		}
	}

	// Validation checks
	if checks, ok := match.Metadata["validation_checks"].(map[string]bool); ok {
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Validation results:\n")
		} else {
			fmt.Fprintf(w, "Validation results:\n")
		}

		// Emit in sorted key order. Ranging the map directly made the verbose
		// block's line order vary run to run, so diffing two --verbose reports of
		// the same file showed spurious changes.
		checkNames := make([]string, 0, len(checks))
		for check := range checks {
			checkNames = append(checkNames, check)
		}
		sort.Strings(checkNames)

		for _, check := range checkNames {
			result := checks[check]
			checkName := f.formatCheckName(check)
			if !options.NoColor {
				fmt.Fprintf(w, "- %s: ", checkName)
				if result {
					f.colors["green"].Fprintf(w, "true\n")
				} else {
					f.colors["red"].Fprintf(w, "false\n")
				}
			} else {
				fmt.Fprintf(w, "- %s: %v\n", checkName, result)
			}
		}
	}

	// Context keywords
	if len(match.Context.PositiveKeywords) > 0 || len(match.Context.NegativeKeywords) > 0 {
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Context analysis:\n")
		} else {
			fmt.Fprintf(w, "Context analysis:\n")
		}

		// Positive keywords
		if len(match.Context.PositiveKeywords) > 0 {
			if !options.NoColor {
				fmt.Fprintf(w, "- Supporting keywords: ")
				f.colors["green"].Fprintf(w, "%s\n", strings.Join(match.Context.PositiveKeywords, ", "))
			} else {
				fmt.Fprintf(w, "- Supporting keywords: %s\n", strings.Join(match.Context.PositiveKeywords, ", "))
			}
		}

		// Negative keywords
		if len(match.Context.NegativeKeywords) > 0 {
			if !options.NoColor {
				fmt.Fprintf(w, "- Contradicting keywords: ")
				f.colors["red"].Fprintf(w, "%s\n", strings.Join(match.Context.NegativeKeywords, ", "))
			} else {
				fmt.Fprintf(w, "- Contradicting keywords: %s\n", strings.Join(match.Context.NegativeKeywords, ", "))
			}
		}
	}

	// Show context snippet if available and verbose mode is on. Gated on
	// ShowMatch too: the snippet prints the raw before/[match]/after text, so
	// emitting it when ShowMatch is false would re-leak the secret that hiding
	// is meant to suppress (consistent with the JSON/YAML/SARIF/JUnit formatters).
	if options.Verbose && options.ShowMatch && (match.Context.BeforeText != "" || match.Context.AfterText != "") {
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Context snippet:\n")
			if match.Context.BeforeText != "" {
				fmt.Fprintf(w, "... %s", match.Context.BeforeText)
			}
			f.colors["yellow"].Fprintf(w, "[%s]", match.Text)
			if match.Context.AfterText != "" {
				fmt.Fprintf(w, "%s ...\n", match.Context.AfterText)
			} else {
				fmt.Fprintln(w)
			}
		} else {
			fmt.Fprintf(w, "Context snippet:\n")
			fmt.Fprintf(w, "... %s[%s]%s ...\n",
				match.Context.BeforeText,
				match.Text,
				match.Context.AfterText)
		}
	}

	// Advisory explanation (present only when scanned with --explain).
	f.appendExplanation(w, match, options)

	fmt.Fprintln(w)
}

// appendExplanation renders the advisory explanation attached by the
// --explain pass, if present. It is purely additive narrative — no payload
// bytes, no effect on confidence or suppression.
func (f *Formatter) appendExplanation(w io.Writer, match detector.Match, options formatters.FormatterOptions) {
	ex, ok := explain.FromMatch(match)
	if !ok {
		return
	}
	if !options.NoColor {
		f.colors["cyan"].Fprintf(w, "Explanation:\n")
		fmt.Fprintf(w, "- Why: %s\n", ex.Rationale)
		fmt.Fprintf(w, "- Verdict: ")
		switch ex.Verdict {
		case explain.VerdictLikelyReal:
			f.colors["red"].Fprintf(w, "%s\n", ex.Verdict)
		case explain.VerdictLikelyTest:
			f.colors["green"].Fprintf(w, "%s\n", ex.Verdict)
		default:
			f.colors["yellow"].Fprintf(w, "%s\n", ex.Verdict)
		}
		if ex.DraftSuppressReason != "" {
			fmt.Fprintf(w, "- Suggested suppression reason: %s\n", ex.DraftSuppressReason)
		}
	} else {
		fmt.Fprintf(w, "Explanation:\n")
		fmt.Fprintf(w, "- Why: %s\n", ex.Rationale)
		fmt.Fprintf(w, "- Verdict: %s\n", ex.Verdict)
		if ex.DraftSuppressReason != "" {
			fmt.Fprintf(w, "- Suggested suppression reason: %s\n", ex.DraftSuppressReason)
		}
	}
}

// appendDetailedSuppressedMatch adds detailed suppressed match information to the writer
func (f *Formatter) appendDetailedSuppressedMatch(w io.Writer, suppressed detector.SuppressedMatch, confidenceLevel string, options formatters.FormatterOptions) {
	match := suppressed.Match

	// Title with color
	if !options.NoColor {
		f.colors["white"].Fprintf(w, "=== Suppressed Match Details ===\n")
	} else {
		fmt.Fprintf(w, "=== Suppressed Match Details ===\n")
	}

	// Match text with filename and line number. Shown only when ShowMatch is set.
	shownText := displayMatchText(match, options)
	// Both arms printed the filename raw here — unlike the detail path above, where only the
	// coloured arm did. A suppressed finding is displayed from the same borrowed path as any
	// other, so it needs the same escaping.
	safeName := displaytext.SanitizeDisplayText(displayPath(match.Filename, options))
	if !options.NoColor {
		f.colors["cyan"].Fprintf(w, "Suppressed match found in ")
		f.colors["white"].Fprintf(w, "%s", safeName)
		f.colors["cyan"].Fprintf(w, " on ")
		f.colors["magenta"].Fprintf(w, "line %s", shared.LineColumn(match.LineNumber, match.StartColumn))
		f.colors["cyan"].Fprintf(w, ": %s\n", shownText)
	} else {
		fmt.Fprintf(w, "Suppressed match found in %s on line %s: %s\n", safeName, shared.LineColumn(match.LineNumber, match.StartColumn), shownText)
	}

	// Suppression info
	if !options.NoColor {
		f.colors["cyan"].Fprintf(w, "Suppressed by: ")
		f.colors["white"].Fprintf(w, "%s\n", suppressed.SuppressedBy)
		f.colors["cyan"].Fprintf(w, "Reason: ")
		f.colors["white"].Fprintf(w, "%s\n", suppressed.RuleReason)
	} else {
		fmt.Fprintf(w, "Suppressed by: %s\n", suppressed.SuppressedBy)
		fmt.Fprintf(w, "Reason: %s\n", suppressed.RuleReason)
	}

	// Expiration info
	if suppressed.ExpiresAt != nil {
		expirationStatus := f.formatExpirationStatus(suppressed.ExpiresAt, suppressed.Expired)
		if !options.NoColor {
			f.colors["cyan"].Fprintf(w, "Expiration: ")
			if suppressed.Expired {
				f.colors["red"].Fprintf(w, "%s\n", expirationStatus)
			} else {
				f.colors["white"].Fprintf(w, "%s\n", expirationStatus)
			}
		} else {
			fmt.Fprintf(w, "Expiration: %s\n", expirationStatus)
		}
	}

	// Original match details (dimmed)
	f.appendDetailedMatch(w, match, confidenceLevel, options)
}

// formatCheckName formats a check name from snake_case to Title Case
func (f *Formatter) formatCheckName(check string) string {
	words := strings.Split(check, "_")
	for i, word := range words {
		if word == "" {
			continue
		}
		words[i] = strings.ToUpper(word[:1]) + word[1:]
	}
	return strings.Join(words, " ")
}

// sortMatches sorts matches by confidence level (HIGH, MEDIUM, LOW) and then by confidence score
func (f *Formatter) sortMatches(matches []detector.Match) {
	// Sort using a custom comparison function
	for i := 0; i < len(matches)-1; i++ {
		for j := i + 1; j < len(matches); j++ {
			// Get confidence levels
			level1 := f.getConfidenceLevel(matches[i].Confidence)
			level2 := f.getConfidenceLevel(matches[j].Confidence)

			// Define level priority (lower number = higher priority)
			levelPriority := map[string]int{"HIGH": 0, "MEDIUM": 1, "LOW": 2}

			// Compare by level first
			if levelPriority[level1] > levelPriority[level2] {
				// Swap if level1 has lower priority than level2
				matches[i], matches[j] = matches[j], matches[i]
			} else if levelPriority[level1] == levelPriority[level2] {
				// Same level, sort by confidence score (higher first)
				if matches[i].Confidence < matches[j].Confidence {
					matches[i], matches[j] = matches[j], matches[i]
				}
			}
		}
	}
}

// getSmartFilename returns a smart filename that avoids conflicts
func (f *Formatter) getSmartFilename(fullPath string, allMatches []detector.Match) string {
	// Handle embedded media paths (format: "originalfile.pptx -> image.png")
	if strings.Contains(fullPath, " -> ") {
		return fullPath // Return embedded media path as-is
	}

	if !strings.Contains(fullPath, "/") {
		return fullPath // No path separators, return as-is
	}

	parts := strings.Split(fullPath, "/")
	basename := parts[len(parts)-1]

	// Check if any other files have the same basename
	conflicts := false
	for _, match := range allMatches {
		if match.Filename != fullPath && strings.Contains(match.Filename, "/") {
			otherParts := strings.Split(match.Filename, "/")
			otherBasename := otherParts[len(otherParts)-1]
			if basename == otherBasename {
				conflicts = true
				break
			}
		}
	}

	// If no conflicts, return basename only
	if !conflicts {
		return basename
	}

	// If conflicts exist, return parent/basename
	if len(parts) >= 2 {
		parent := parts[len(parts)-2]
		return parent + "/" + basename
	}

	return basename
}

// getConfidenceLevel returns the confidence level as a string
func (f *Formatter) getConfidenceLevel(confidence float64) string {
	switch {
	case confidence >= 90:
		return "HIGH"
	case confidence >= 60:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// formatExpirationStatus returns a human-readable expiration status
func (f *Formatter) formatExpirationStatus(expiresAt *time.Time, expired bool) string {
	if expiresAt == nil {
		return "never expires"
	}

	if expired {
		daysAgo := int(time.Since(*expiresAt).Hours() / 24)
		if daysAgo == 0 {
			return "expired today"
		} else if daysAgo == 1 {
			return "expired 1 day ago"
		} else {
			return fmt.Sprintf("expired %d days ago", daysAgo)
		}
	}

	daysUntil := int(time.Until(*expiresAt).Hours() / 24)
	if daysUntil == 0 {
		return "expires today"
	} else if daysUntil == 1 {
		return "expires in 1 day"
	} else {
		return fmt.Sprintf("expires in %d days", daysUntil)
	}
}

// isPrecommitMode detects if we're running in pre-commit mode based on formatter options
func (f *Formatter) isPrecommitMode(options formatters.FormatterOptions) bool {
	return options.PrecommitMode
}

// formatPrecommitOutput formats output optimized for pre-commit workflows
func (f *Formatter) formatPrecommitOutput(matches []detector.Match, suppressedMatches []detector.SuppressedMatch, options formatters.FormatterOptions) string {
	if len(matches) == 0 && len(suppressedMatches) == 0 {
		return ""
	}

	var builder strings.Builder

	// Sort matches by confidence level for consistent output
	f.sortMatches(matches)

	// Group matches by file for cleaner pre-commit output, then walk the groups
	// in sorted filename order. Ranging the map directly reordered the per-file
	// blocks between runs, which is especially unhelpful here: this is the format
	// a developer reads in a pre-commit hook, and it made the same staged changes
	// report their files in a different order each attempt.
	fileMatches := f.groupMatchesByFile(matches)
	filenames := make([]string, 0, len(fileMatches))
	for filename := range fileMatches {
		filenames = append(filenames, filename)
	}
	sort.Strings(filenames)

	// Output format: FILE: ISSUE_COUNT issues found
	for _, filename := range filenames {
		fileMatchList := fileMatches[filename]
		highCount := 0
		mediumCount := 0
		lowCount := 0

		for _, match := range fileMatchList {
			switch f.getConfidenceLevel(match.Confidence) {
			case "HIGH":
				highCount++
			case "MEDIUM":
				mediumCount++
			case "LOW":
				lowCount++
			}
		}

		// Format: filename: X high, Y medium, Z low confidence issues
		var issueParts []string
		if highCount > 0 {
			issueParts = append(issueParts, fmt.Sprintf("%d high", highCount))
		}
		if mediumCount > 0 {
			issueParts = append(issueParts, fmt.Sprintf("%d medium", mediumCount))
		}
		if lowCount > 0 {
			issueParts = append(issueParts, fmt.Sprintf("%d low", lowCount))
		}

		if len(issueParts) > 0 {
			fmt.Fprintf(&builder, "%s: %s confidence issues found\n",
				displaytext.SanitizeDisplayText(displayPath(f.getSmartFilename(filename, matches), options)),
				strings.Join(issueParts, ", "))

			// Add specific issue details for actionable guidance
			for _, match := range fileMatchList {
				confidenceLevel := f.getConfidenceLevel(match.Confidence)
				fmt.Fprintf(&builder, "  line %d: %s (%s confidence)\n",
					match.LineNumber,
					f.getPrecommitIssueDescription(match),
					strings.ToLower(confidenceLevel))

				// Honor --show-match here too, so the resolution hint below
				// ("Use --show-match flag to see exact matches") is truthful in
				// pre-commit mode. displayMatchText returns "[HIDDEN]" by default
				// and the raw value only when ShowMatch is set, so the default
				// pre-commit output still never prints the matched value.
				fmt.Fprintf(&builder, "    match: %s\n", displayMatchText(match, options))

				// Per-finding explanation when scanned with --explain: promote
				// the "why" and a verdict to the pre-commit gate, the highest-
				// friction moment, instead of leaving it in verbose-only output.
				if ex, ok := explain.FromMatch(match); ok {
					fmt.Fprintf(&builder, "    why: %s\n", ex.Rationale)
					fmt.Fprintf(&builder, "    verdict: %s\n", ex.Verdict)
					if ex.DraftSuppressReason != "" {
						fmt.Fprintf(&builder, "    suppression reason: %s\n", ex.DraftSuppressReason)
					}
				}
			}
		}
	}

	// Add resolution guidance if there are findings
	if len(matches) > 0 {
		builder.WriteString("\n")
		builder.WriteString(f.getPrecommitResolutionGuidance(matches, options))
	}

	return builder.String()
}

// groupMatchesByFile groups matches by filename for organized output
func (f *Formatter) groupMatchesByFile(matches []detector.Match) map[string][]detector.Match {
	fileMatches := make(map[string][]detector.Match)
	for _, match := range matches {
		fileMatches[match.Filename] = append(fileMatches[match.Filename], match)
	}
	return fileMatches
}

// getPrecommitIssueDescription returns a concise, actionable description for pre-commit
func (f *Formatter) getPrecommitIssueDescription(match detector.Match) string {
	switch match.Type {
	case "CREDIT_CARD":
		return "Credit card number detected"
	case "SSN":
		return "Social Security Number detected"
	case "PASSPORT":
		return "Passport number detected"
	case "EMAIL":
		return "Email address detected"
	case "PHONE":
		return "Phone number detected"
	case "IP_ADDRESS":
		return "IP address detected"
	case "SECRETS":
		return "API key or secret detected"
	case "INTELLECTUAL_PROPERTY":
		return "Intellectual property notice detected"
	case "SOCIAL_MEDIA":
		return "Social media handle detected"
	case "VIN":
		return "Vehicle Identification Number detected"
	default:
		// For metadata and other types, try to extract meaningful info
		if match.Validator == "metadata" && strings.Contains(match.Text, ":") {
			parts := strings.SplitN(match.Text, ":", 2)
			if len(parts) == 2 {
				return fmt.Sprintf("Metadata field '%s' detected", strings.TrimSpace(parts[0]))
			}
		}
		return fmt.Sprintf("%s detected", strings.ReplaceAll(match.Type, "_", " "))
	}
}

// getPrecommitResolutionGuidance provides actionable guidance for resolving issues
func (f *Formatter) getPrecommitResolutionGuidance(matches []detector.Match, options formatters.FormatterOptions) string {
	var guidance strings.Builder

	guidance.WriteString("Resolution options:\n")
	guidance.WriteString("1. Remove or redact the sensitive data\n")
	guidance.WriteString("2. Add suppression rules if data is intentional (run `ferret-scan --help` for the suppression flags, or see https://github.com/awslabs/ferret-scan)\n")
	// Only suggest --show-match when it is not already in effect: suggesting a
	// flag the operator has already passed is misleading. When ShowMatch is on,
	// the per-finding "match:" lines above already show the exact values.
	if !options.ShowMatch {
		guidance.WriteString("3. Use --show-match flag to see exact matches for review (otherwise shows [HIDDEN])\n")
	}

	// Render the verdict the resolver reached; do not re-derive it.
	//
	// This block used to compute its own answer — any match with Confidence >= 90 — and print
	// "commit blocked for security" on that basis alone. The exit code came from
	// PrecommitConfig.ExitOnFindings in a different package, so FERRET_PRECOMMIT_EXIT_ON=none
	// printed this line and exited 0. Two policies, one of them invisible to the other.
	//
	// precommit.Resolve now returns the message and the exit code together, and the caller puts
	// the message here. An empty message means this run does not block, in which case nothing is
	// printed at all — a non-blocking pre-commit run should add no line.
	if options.PrecommitBlockMessage != "" {
		guidance.WriteString("\n" + options.PrecommitBlockMessage + "\n")
	}

	return guidance.String()
}

// Register the formatter during package initialization
func init() {
	formatters.Register(NewFormatter())
}

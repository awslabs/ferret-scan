// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package help

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/fatih/color"

	"github.com/awslabs/ferret-scan/v2/internal/paths"
	"github.com/awslabs/ferret-scan/v2/internal/version"
)

// ProjectConfigNames are the files config.FindConfigFile looks for in the current directory, in
// order. It is a copy because internal/config cannot be imported here without a cycle;
// cmd/help_flags_test.go pins it to the real lookup order.
var ProjectConfigNames = []string{"config.yaml", "ferret.yaml", "ferret.yml", ".ferret-scan.yaml", ".ferret-scan.yml"}

// CheckInfo contains standardized information about a check
type CheckInfo struct {
	Name                string             // Name of the check (e.g., "CREDIT_CARD")
	ShortDescription    string             // Short description for the checks list
	DetailedDescription string             // Detailed description of what the check does
	Patterns            []string           // Patterns the check looks for
	SupportedFormats    []string           // Formats or types supported by the check
	ConfidenceFactors   []ConfidenceFactor // Factors affecting confidence
	PositiveKeywords    []string           // Keywords that increase confidence
	NegativeKeywords    []string           // Keywords that decrease confidence
	ConfigurationInfo   string             // Information about how to configure the check
	Examples            []string           // Usage examples
}

// ConfidenceFactor represents a factor that affects confidence scoring
type ConfidenceFactor struct {
	Name        string  // Name of the factor
	Description string  // Description of the factor
	Weight      float64 // Weight of the factor in the confidence score (percentage)
}

// Provider defines the interface for help content providers
type Provider interface {
	GetCheckInfo() CheckInfo
}

// System manages help content for the application
type System struct {
	providers map[string]Provider
	noColor   bool
	colors    map[string]*color.Color
}

// NewSystem creates a new help system
func NewSystem(noColor bool) *System {
	// Disable colors if requested
	if noColor {
		color.NoColor = true
	}

	return &System{
		providers: make(map[string]Provider),
		noColor:   noColor,
		colors: map[string]*color.Color{
			"title":    color.New(color.FgWhite, color.Bold),
			"subtitle": color.New(color.FgCyan, color.Bold),
			"header":   color.New(color.FgBlue, color.Bold),
			"item":     color.New(color.FgCyan),
			"emphasis": color.New(color.FgWhite, color.Bold),
			"positive": color.New(color.FgGreen),
			"negative": color.New(color.FgRed),
			"warning":  color.New(color.FgYellow),
			"example":  color.New(color.FgMagenta),
		},
	}
}

// RegisterProvider adds a help provider to the system
func (h *System) RegisterProvider(provider Provider) {
	info := provider.GetCheckInfo()
	h.providers[strings.ToLower(info.Name)] = provider
}

// ShowGeneralHelp displays general help information
func (h *System) ShowGeneralHelp() {
	h.colors["title"].Println("Ferret Scan - Sensitive Data Detection Tool")
	fmt.Println("===========================================")
	fmt.Println()
	h.colors["header"].Println("USAGE:")
	fmt.Println("  ferret-scan --file <path-to-file> [options]")
	fmt.Println("  cat input | ferret-scan --stdin [options]    # Stream content from stdin")
	fmt.Println("  ferret-scan --web [--port <port>] [--bind <addr>]  # Web server mode")
	fmt.Println()

	h.colors["header"].Println("OPTIONS:")

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "  --file\t<path>\tPath to the input file or directory to scan (required for file mode; use '-' to read from stdin)")
	fmt.Fprintln(w, "  --stdin\t\tRead content to scan from standard input (treated as plain text)")
	fmt.Fprintln(w, "\t\t\tNote: Pair with --enable-redaction to act as a streaming redaction gateway (redacted content -> stdout, findings -> stderr or --output)")
	fmt.Fprintln(w, "\t\t\tNote: Mutually exclusive with --file <path>, positional file args, --recursive, and --web")
	fmt.Fprintln(w, "  --stdin-name\t<label>\tSynthetic label used as the filename in findings when scanning stdin (default: <stdin>)")
	fmt.Fprintln(w, "  --config\t<path>\tPath to configuration file (YAML)")
	fmt.Fprintln(w, "  --profile\t<name>\tProfile name to use from config file")
	fmt.Fprintln(w, "  --list-profiles\t\tList available profiles in config file")
	fmt.Fprintln(w, "  --check-config\t\tReport the config a scan would use and every configured value that would not take effect, without scanning (exit 1 if any)")
	fmt.Fprintln(w, "  --recursive\t\tRecursively scan directories")
	fmt.Fprintln(w, "  --exclude\t<patterns>\tComma-separated list of patterns to exclude from scanning (e.g., '.git,*.log,temp/')")
	fmt.Fprintln(w, "\t\t\tNote: Repeatable; values append: --exclude .git --exclude '*.log' is --exclude '.git,*.log'")
	fmt.Fprintln(w, "\t\t\tNote: Uses glob patterns, not regex - dots and other characters are literal (use '.git', not '\\.git')")
	fmt.Fprintln(w, "  --respect-gitignore\t\tHonor .gitignore, .git/info/exclude, and global git excludes when scanning (opt-in; .git always skipped when enabled)")
	fmt.Fprintln(w, "\t\t\tNote: .gitignore often hides .env, *.pem, and credential files — leave off for deep audits")
	fmt.Fprintln(w, "  --format\t<format>\tOutput format: text, json, csv, yaml, junit, gitlab-sast, sarif (default: text)")
	fmt.Fprintln(w, "\t\t\tNote: gitlab-sast generates GitLab Security Report format for integration with GitLab Security Dashboard")
	fmt.Fprintln(w, "\t\t\tNote: sarif generates SARIF 2.1.0 format for integration with GitHub Security and other SARIF-compatible tools")
	// NOTE: this check-name list must stay in sync with the single source of
	// truth, core.CheckNames() (derived from core.validatorConstructors). It is
	// duplicated here as a literal — not derived — because internal/core depends
	// (transitively, via the validator packages) on internal/help, so help
	// cannot import core without an import cycle. The other three copies (the
	// --checks flag help and the two parseChecksToRun sites in cmd/main.go) are
	// sourced from core.CheckNames(); this is the one that cannot be. Keep the
	// no-space comma separators to match historical output.
	fmt.Fprintln(w, "  --checks\t<checks>\tSpecific checks to run: BANK_ACCOUNT,CLOUD_RESOURCES,CREDIT_CARD,DATE_OF_BIRTH,DRIVERS_LICENSE,EMAIL,INTELLECTUAL_PROPERTY,IP_ADDRESS,MEDICAL_ID,METADATA,NATIONAL_ID,OTP,PASSPORT,PERSON_NAME,PHONE,PHYSICAL_ADDRESS,SECRETS,SOCIAL_MEDIA,SSN,VIN,all (default: all; repeatable, values append)")
	fmt.Fprintln(w, "\t\t\tNote: INTELLECTUAL_PROPERTY requires configuration for internal URL detection")
	fmt.Fprintln(w, "\t\t\tNote: METADATA validator now includes enhanced preprocessor-aware validation for images, documents, audio, and video")
	fmt.Fprintln(w, "  --confidence\t<levels>\tConfidence levels to display: high,medium,low,all (default: all; repeatable, values append)")
	fmt.Fprintln(w, "  --verbose\t\tDisplay detailed information for each finding")
	fmt.Fprintln(w, "  --debug\t\tEnable debug logging to show preprocessing, content routing, and validation flow")
	fmt.Fprintln(w, "  --output\t<path>\tPath to output file (if not specified, output to stdout)")
	fmt.Fprintln(w, "  --no-color\t\tDisable colored output")
	fmt.Fprintln(w, "  --show-match\t\tDisplay the actual matched text in findings (otherwise shows [HIDDEN])")
	fmt.Fprintln(w, "  --enable-preprocessors\t\tEnable text extraction from documents (PDF, Office files) (default: true, use --enable-preprocessors=false to disable)")
	fmt.Fprintln(w, "  --preprocess-only, -p\t\tOutput preprocessed text and exit (no validation or redaction)")
	fmt.Fprintln(w, "  --explain\t\tAnnotate each finding with a plain-language rationale, a verdict (likely real/test/uncertain), and a drafted suppression reason. Fully offline; no data leaves the host.")
	fmt.Fprintln(w, "  --suppression-file\t<path>\tPath to suppression configuration file (default: suppressions.yaml in the config directory, or suppressions.file from the config; a file in the current directory is not read unless named here)")
	fmt.Fprintln(w, "  --show-suppressed\t\tInclude suppressed findings with the rule that matched (marked [SUPP] in text, a suppressed array in JSON). Values stay [HIDDEN] unless --show-match. Not valid with --preprocess-only or --web. Config: defaults.show_suppressed")
	fmt.Fprintln(w, "  --generate-suppressions\t\tGenerate suppression rules for all findings (disabled by default)")
	// Listed here as well as registered, because a registered flag absent from this text is a
	// capability nobody discovers. cmd/suppression_expiry_alignment_test.go asserts that this line
	// names every form the parser accepts AND the config key, which is how the omission was caught:
	// the flag shipped registered and unmentioned.
	fmt.Fprintln(w, "  --suppression-expires\t<spec>\tLifetime for rules written by --generate-suppressions: 30 (days), 30d, 4w, 720h, an absolute date 2026-12-31, or never (default). Config: suppressions.expires_in")
	fmt.Fprintln(w, "  --quiet\t\tSuppress progress output and the suppression, exclusion and config-provenance notes on stderr, which the report carries (not under --format csv)")
	fmt.Fprintln(w, "  --pre-commit-mode\t\tEnable pre-commit optimizations (quiet mode, no colors, appropriate exit codes)")
	fmt.Fprintln(w, "  --allow-project-config\t\tIn pre-commit mode, use a config file found in the working directory instead of refusing it (exit 1). Command line only; no config key or environment variable sets it")
	fmt.Fprintln(w, "  --fail-on-incomplete\t\tExit 3 when the exit code would otherwise be 0 and any file was NOT FULLY EXAMINED (cannot read; cannot parse; no body text (metadata still scanned); coverage cut short; symlink not followed; file too large to scan; not a regular file; path refused as traversal) or, with --enable-redaction, a file's reported values were left in cleartext. Default off: the exit code is unaffected and the report still prints, in the text summary on stdout when files were scanned and otherwise on stderr. See docs/COVERAGE_DISCLOSURE.md")
	fmt.Fprintln(w, "  --disable-ip-types\t<types>\tComma-separated list of IP sub-types to skip: copyright,patent,trademark,trade_secret,internal_url (repeatable; values append)")
	fmt.Fprintln(w, "  --validator-budget\t<spec>\tPer-validator time budget as NAME=DURATION pairs; DURATION accepts any Go unit — ms, s, m, h (e.g. 'SSN=500ms,IP_ADDRESS=2m'). Use 'all=<dur>' for every validator, specific names override. Over-budget validators are stopped and the scan is marked incomplete. METADATA (also covered by all=) is checked between metadata items: one already running finishes first. Default: none. Repeatable; values append.")
	fmt.Fprintln(w, "  --max-live-bytes\t<size>\tCap total extracted content held in memory across concurrently scanned files, e.g. '256MB' or '1GB' (units: B, KB, MB, GB; bare number = bytes). Bounds peak memory on constrained hosts so many large files cannot multiply memory. Default: no cap.")
	fmt.Fprintln(w, "  --enable-redaction\t\tEnable redaction of sensitive data found in documents")
	fmt.Fprintln(w, "  --redaction-output-dir\t<path>\tDirectory where redacted files will be stored (default: ./redacted)")
	fmt.Fprintln(w, "  --redaction-strategy\t<strategy>\tRedaction strategy, exactly one of: simple, format_preserving, or synthetic (default: format_preserving); any other spelling exits 1")
	fmt.Fprintln(w, "  --redaction-audit-log\t<path>\tPath to save redaction audit log file (JSON format for compliance)")
	fmt.Fprintln(w, "  --limit\t<n>\tMaximum findings to display (default: 200, 0 = unlimited)")
	fmt.Fprintln(w, "  --web\t\tStart web server mode instead of CLI scanning")
	fmt.Fprintln(w, "  --port\t<port>\tPort for web server (default: 8080, only used with --web)")
	fmt.Fprintln(w, "  --bind\t<addr>\tNetwork interface for --web (default: 127.0.0.1; 0.0.0.0 when FERRET_CONTAINER_MODE=true or /.dockerenv exists)")
	fmt.Fprintln(w, "\t\t\tNote: The web UI has no authentication: bind a non-loopback address only on a trusted network")
	fmt.Fprintln(w, "  --version\t\tShow version information")
	fmt.Fprintln(w, "  --help\t\tShow this help message")
	fmt.Fprintln(w, "  --help checks\t\tList all available checks")
	fmt.Fprintln(w, "  --help <check>\t\tShow detailed help for a specific check")
	w.Flush()

	fmt.Println()
	h.colors["header"].Println("EXAMPLES:")
	fmt.Println("  Basic Usage:")
	h.colors["example"].Println("    ferret-scan --file sample.txt")
	h.colors["example"].Println("    ferret-scan --file sample.txt --confidence high,medium --verbose")
	h.colors["example"].Println("    ferret-scan --file sample.txt --explain  # add a plain-language why/verdict to each finding (offline)")
	fmt.Println("  File Exclusion:")
	h.colors["example"].Println("    ferret-scan --file . --recursive --exclude '.git,*.log'")
	h.colors["example"].Println("    ferret-scan --file '*.txt' --exclude 'test_*,temp/'")
	h.colors["example"].Println("    ferret-scan --file /path/to/project --recursive --exclude 'node_modules,target,*.tmp'")
	h.colors["example"].Println("    ferret-scan --file . --recursive --respect-gitignore  # honor .gitignore (opt-in)")
	fmt.Println("  Configuration and Profiles:")
	h.colors["example"].Println("    ferret-scan --file . --config ferret.yaml --profile production")
	h.colors["example"].Println("    ferret-scan --list-profiles --config ferret.yaml")
	h.colors["example"].Println("    ferret-scan --check-config  # which config a run would use, and any value in it that would not take effect")

	fmt.Println()
	h.colors["header"].Println("Redaction Examples:")
	h.colors["example"].Println("  ferret-scan --file document.txt --enable-redaction  # Redact sensitive data")
	// A .docx and not a *.pdf. PDF content redaction is not implemented and every attempt refuses, so
	// the previous example here could never succeed — a user following it got one refusal per file and
	// no way to tell a limitation from a bug. cmd/documented_redaction_test.go now fails if any
	// documented redaction command names a type internal/redactors reports it cannot rewrite (#686).
	h.colors["example"].Println("  ferret-scan --file report.docx --enable-redaction --redaction-output-dir ./safe-docs")
	h.colors["example"].Println("  # Redaction rewrites the file in place-of-type: .docx->.docx, .jpg->.jpg.")
	h.colors["example"].Println("  # PDF, TIFF, GIF, BMP and WEBP are scanned and reported but cannot be rewritten;")
	h.colors["example"].Println("  # those files are named in the report with the cause \"no redactor for this file type\".")

	fmt.Println()
	h.colors["header"].Println("Stdin / Streaming Examples:")
	h.colors["example"].Println("  cat input.txt | ferret-scan --stdin                                       # Scan piped content")
	h.colors["example"].Println("  git diff | ferret-scan --stdin --pre-commit-mode                          # Scan a diff before committing")
	h.colors["example"].Println("  cat sensitive.log | ferret-scan --stdin --enable-redaction > clean.log    # Streaming redaction gateway")
	h.colors["example"].Println("  cat input | ferret-scan --stdin --enable-redaction --redaction-strategy synthetic")
	h.colors["example"].Println("  echo \"data\" | ferret-scan --file -                                        # POSIX-style alias")
	h.colors["example"].Println("  git diff | ferret-scan --stdin --stdin-name '<git-diff>' --suppression-file ./.ferret-stdin.yaml")

	fmt.Println()
	h.colors["header"].Println("Web Server Examples:")
	h.colors["example"].Println("  ferret-scan --web  # Start web server on default port")
	h.colors["example"].Println("  ferret-scan --web --port 9000  # Start web server on custom port")
	h.colors["example"].Println("  ferret-scan --web --bind 0.0.0.0  # LAN; no authentication")

	fmt.Println()
	h.colors["header"].Println("CONFIGURATION:")
	fmt.Println("  Config directory: $FERRET_CONFIG_DIR, else $XDG_CONFIG_HOME/ferret-scan (Windows: %APPDATA%\\ferret-scan), else ~/.ferret-scan")
	fmt.Println("    this run: " + paths.GetConfigDir())
	fmt.Println("  Default config: config.yaml in the config directory (" + paths.GetConfigFile() + ")")
	fmt.Println("  Default suppression file: suppressions.yaml in the config directory (" + paths.GetSuppressionsFile() + ")")
	fmt.Println("  Project config: " + strings.Join(ProjectConfigNames, ", ") + " (in current directory, first found wins; refused in pre-commit mode unless --allow-project-config)")
	fmt.Println("  Environment: FERRET_CONFIG_DIR - Override config directory")
	fmt.Println("               FERRET_CONTAINER_MODE - Default --bind to 0.0.0.0 when true")
	fmt.Println("               FERRET_DEBUG - Enable debug logging")
	fmt.Println("               FERRET_PRECOMMIT* - Pre-commit tuning; see docs/PRE_COMMIT_INTEGRATION.md")
	fmt.Println("  Check the config a run would use: ferret-scan --check-config")
	fmt.Println()
	h.colors["header"].Println("SUPPORT:")
	fmt.Println("  Issues:  " + version.IssuesURL)
	fmt.Println("  Source:  " + version.RepositoryURL)
}

// ShowChecksHelp displays information about all available checks
func (h *System) ShowChecksHelp() {
	h.colors["title"].Println("Available Checks in Ferret Scan")
	fmt.Println("==============================")
	fmt.Println()
	fmt.Println("The following checks are available for detecting sensitive data:")
	fmt.Println()

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	h.colors["header"].Fprintln(w, "  CHECK\tDESCRIPTION")
	h.colors["header"].Fprintln(w, "  -----\t-----------")

	// Collect each check's display info once, then sort by name. The previous
	// version collected only names, sorted them with a hand-rolled O(n^2) bubble
	// sort, and then re-scanned every provider for each name to find its
	// description again — O(n^2) a second time. Keeping the info alongside the
	// name makes one pass enough.
	type checkRow struct {
		name string
		desc string
	}
	rows := make([]checkRow, 0, len(h.providers))
	for _, provider := range h.providers {
		info := provider.GetCheckInfo()
		rows = append(rows, checkRow{name: info.Name, desc: info.ShortDescription})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].name < rows[j].name })

	for _, row := range rows {
		fmt.Fprintf(w, "  ")
		h.colors["emphasis"].Fprintf(w, "%s", row.name)
		fmt.Fprintf(w, "\t%s\n", row.desc)
	}
	w.Flush()

	fmt.Println()
	fmt.Println("For detailed information about a specific check, use:")
	h.colors["example"].Println("  ferret-scan --help <check>")
	fmt.Println()

	// Use the alphabetically first check as the example. This used to break out
	// of a range over the providers MAP, so `--help checks` suggested a
	// different check on every invocation — 10 different suggestions in 12 runs.
	exampleCheck := "<check>"
	if len(rows) > 0 {
		exampleCheck = rows[0].name
	}

	fmt.Println("Example:")
	h.colors["example"].Printf("  ferret-scan --help %s\n", exampleCheck)
}

// ShowCheckHelp displays detailed help for a specific check
func (h *System) ShowCheckHelp(checkName string) bool {
	provider, exists := h.providers[strings.ToLower(checkName)]
	if !exists {
		h.colors["negative"].Printf("Error: Check '%s' not found.\n", checkName)
		fmt.Println("Use 'ferret-scan --help checks' to see a list of available checks.")
		return false
	}

	info := provider.GetCheckInfo()

	h.colors["title"].Printf("%s Check\n", info.Name)
	fmt.Println(strings.Repeat("=", len(info.Name)+6))
	fmt.Println()
	fmt.Println(info.DetailedDescription)
	fmt.Println()

	// Display patterns
	if len(info.Patterns) > 0 {
		h.colors["header"].Println("PATTERNS DETECTED:")
		for _, pattern := range info.Patterns {
			fmt.Print("  - ")
			h.colors["item"].Println(pattern)
		}
		fmt.Println()
	}

	// Display supported formats
	if len(info.SupportedFormats) > 0 {
		h.colors["header"].Println("SUPPORTED FORMATS:")
		for _, format := range info.SupportedFormats {
			fmt.Print("  - ")
			h.colors["item"].Println(format)
		}
		fmt.Println()
	}

	// Display confidence scoring
	h.colors["header"].Println("CONFIDENCE SCORING:")

	// Group factors by category
	categories := make(map[string][]ConfidenceFactor)
	for _, factor := range info.ConfidenceFactors {
		category := "Other"
		if strings.Contains(strings.ToLower(factor.Name), "format") ||
			strings.Contains(strings.ToLower(factor.Name), "length") ||
			strings.Contains(strings.ToLower(factor.Name), "pattern") ||
			strings.Contains(strings.ToLower(factor.Name), "valid") {
			category = "Format Validation"
		} else if strings.Contains(strings.ToLower(factor.Name), "test") ||
			strings.Contains(strings.ToLower(factor.Name), "sequential") {
			category = "Pattern Analysis"
		} else if strings.Contains(strings.ToLower(factor.Name), "context") ||
			strings.Contains(strings.ToLower(factor.Name), "keyword") {
			category = "Contextual Analysis"
		}
		categories[category] = append(categories[category], factor)
	}

	// Print factors by category
	categoryOrder := []string{"Format Validation", "Pattern Analysis", "Contextual Analysis", "Other"}

	totalWeight := 0.0
	for _, category := range categoryOrder {
		factors, exists := categories[category]
		if !exists || len(factors) == 0 {
			continue
		}

		// Calculate category weight
		categoryWeight := 0.0
		for _, factor := range factors {
			categoryWeight += factor.Weight
		}

		h.colors["emphasis"].Printf("1. %s ", category)
		fmt.Printf("(%.0f%% of base score):\n", categoryWeight)
		for _, factor := range factors {
			fmt.Printf("   - ")
			h.colors["item"].Printf("%s ", factor.Name)
			fmt.Printf("(%.0f%%): %s\n", factor.Weight, factor.Description)
		}

		totalWeight += categoryWeight
		fmt.Println()
	}

	// Display contextual analysis. No weights are printed here: this section is shared by every check,
	// and each check weighs its keywords differently (VIN +25/-15 within +/-50, PHONE +15/-35 within
	// -80/+40, ...), so one set of numbers was wrong for most of them. A check's own weights belong in
	// its DetailedDescription or ConfidenceFactors.
	if len(info.PositiveKeywords) > 0 || len(info.NegativeKeywords) > 0 {
		h.colors["subtitle"].Println("Contextual Analysis (keywords near the match; how much each one moves the score depends on the check):")

		if len(info.PositiveKeywords) > 0 {
			fmt.Print("   - Positive keywords (raise confidence): ")
			h.colors["positive"].Printf("%s",
				strings.Join(info.PositiveKeywords[:min(5, len(info.PositiveKeywords))], ", "))
			if len(info.PositiveKeywords) > 5 {
				fmt.Println("\n     and others...")
			} else {
				fmt.Println()
			}
		}

		if len(info.NegativeKeywords) > 0 {
			fmt.Print("   - Negative keywords (lower confidence): ")
			h.colors["negative"].Printf("%s",
				strings.Join(info.NegativeKeywords[:min(5, len(info.NegativeKeywords))], ", "))
			if len(info.NegativeKeywords) > 5 {
				fmt.Println("\n     and others...")
			} else {
				fmt.Println()
			}
		}
		fmt.Println()
	}

	// Display confidence levels
	h.colors["header"].Println("Confidence Levels:")
	fmt.Print("- ")
	h.colors["negative"].Print("HIGH")
	fmt.Println(" (90-100%): Very likely to be sensitive data")
	fmt.Print("- ")
	h.colors["warning"].Print("MEDIUM")
	fmt.Println(" (60-89%): Possibly sensitive data")
	fmt.Print("- ")
	h.colors["positive"].Print("LOW")
	fmt.Println(" (0-59%): Likely not sensitive data or a false positive")
	fmt.Println()

	// Display configuration information if available
	if info.ConfigurationInfo != "" {
		h.colors["header"].Println("CONFIGURATION:")
		fmt.Println(info.ConfigurationInfo)
		fmt.Println()
	}

	// Display examples
	if len(info.Examples) > 0 {
		h.colors["header"].Println("EXAMPLES:")
		for _, example := range info.Examples {
			fmt.Print("  ")
			h.colors["example"].Println(example)
		}
	}

	return true
}

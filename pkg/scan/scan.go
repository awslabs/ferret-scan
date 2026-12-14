// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package scan is the public detection API for ferret-scan.
//
// It exposes the engine's detection capabilities (find sensitive data in text
// or files) without coupling callers to redaction. Detection and redaction are
// separate concerns:
//
//   - pkg/scan  — "what sensitive data is in this content?" (this package)
//   - pkg/redact — "mask/replace the sensitive data" (consumes scan results)
//
// Both delegate to the same internal detection pipeline (internal/core); this
// package is a thin, stable, public forwarding layer — no detection logic is
// duplicated.
//
// Third-party apps, the gomobile facade, and pkg/redact itself can all import
// this package to detect without depending on redaction internals.
package scan

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/explain"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// TextOptions configures an in-memory text scan.
type TextOptions struct {
	// Checks selects which validators to run. Empty or ["all"] = every
	// validator. Use CheckNames() to discover valid IDs.
	Checks []string

	// Label is the synthetic filename attached to findings (e.g. "clipboard",
	// "contact-note"). Defaults to "<text>" if empty.
	Label string

	// Explain, when true, attaches a plain-language rationale + verdict to each
	// finding (the "why was this flagged" annotation).
	Explain bool

	// LogWriter receives payload-free progress output. Defaults to io.Discard
	// (silent). Never receives matched values or input bytes.
	LogWriter io.Writer

	// ConfigPath pins the config file this scan uses. Empty keeps the historical
	// behaviour: discovery via the process working directory, then the user config dir.
	//
	// Set it, or set DisableConfigDiscovery, to make a scan reproducible. Without one of
	// the two, detection depends on where the calling process happens to be running.
	// Verified with an identical ScanText call differing only in CWD:
	//
	//	cwd=/tmp/empty  findings=1
	//	cwd=/tmp/work   findings=0
	//
	// The second directory held a .ferret-scan.yaml with
	// validators.intellectual_property.disabled_types. An embedded consumer had no way
	// to pin, opt out, or even detect that — and no way to write a hermetic test, since
	// every test inherited whatever config the developer's machine or CWD supplied.
	//
	// This is the same shape as the redact.ValidCheckNames()/SOCIAL_MEDIA case — a
	// successful call, an empty finding list, input treated as clean — except the cause
	// is ambient rather than in the caller's arguments, so the caller could neither
	// detect nor prevent it. See #293.
	ConfigPath string

	// DisableConfigDiscovery ignores all ambient config and uses built-in defaults only.
	//
	// A separate bool rather than a magic ConfigPath value, so "use defaults" is stated
	// rather than encoded in a sentinel string a caller has to look up. Takes precedence
	// over ConfigPath when both are set, because it is the stricter request.
	//
	// This is what a hermetic test or a CI-shaped caller wants: identical behaviour
	// regardless of the working directory or the machine.
	DisableConfigDiscovery bool
}

// FileOptions configures a file-path scan.
type FileOptions struct {
	// Checks selects which validators to run. Empty or ["all"] = every validator.
	Checks []string

	// Explain attaches rationale + verdict annotations to findings.
	Explain bool

	// LogWriter receives payload-free progress output. Defaults to io.Discard.
	LogWriter io.Writer

	// MaxLiveBytes caps the total bytes of extracted content held in memory at
	// once. Zero or negative means unlimited, which is the default and matches the
	// CLI without --max-live-bytes.
	//
	// This exists for the caller the engine cannot see: a memory-constrained host
	// such as a Lambda handler, where a single large container can extract to many
	// times its own size and there is a hard ceiling on the process. The CLI has
	// exposed --max-live-bytes since the limiter was added, and core.ScanConfig has
	// carried the field all along — this package simply never forwarded it, so the
	// one consumer that most needs a memory envelope was the only one that could
	// not set it.
	MaxLiveBytes int64
	// ConfigPath pins the config file this scan uses; empty keeps the historical
	// discovery behaviour (working directory, then user config dir). See
	// TextOptions.ConfigPath for why pinning matters — without it, detection depends on
	// the calling process's working directory. #293.
	ConfigPath string

	// DisableConfigDiscovery ignores all ambient config and uses built-in defaults only.
	// Takes precedence over ConfigPath.
	DisableConfigDiscovery bool
}

// Finding is one piece of sensitive data detected.
//
// Finding is not comparable, and has not been since v2.4.5: that patch release added
// ClusterMembers, a slice (#650), so == does not compile for a Finding, and a Finding cannot be a
// map key, a field of a map key or a comparable type argument. To deduplicate findings, key on a
// struct of the fields that identify one, for example Filename, LineNumber, Type and Text (#1127).
type Finding struct {
	Type       string  // validator-assigned classification (e.g. "SSN", "VISA", "EMAIL")
	Validator  string  // which validator produced it
	Confidence float64 // 0–100
	LineNumber int     // 1-based
	Text       string  // the matched substring of the input as ScanText reads it (handle with care)
	Filename   string  // source file or label
	Rationale  string  // plain-language "why flagged" (empty unless Explain=true)
	Verdict    string  // "likely_real" | "likely_test" | "uncertain" (empty unless Explain)

	// SuppressedBy is always the empty string.
	//
	// Deprecated: this package applies no suppression, so nothing can ever set
	// this field — see the note on Result about suppression. It has read as ""
	// for every finding since the package was introduced, and the check it
	// invites, `if f.SuppressedBy != ""`, therefore answers "nothing was
	// suppressed" for a package that never asked the question. Do not branch on
	// it. It is kept only so existing callers keep compiling and will be removed
	// in the next major version.
	SuppressedBy string

	// ClusterMembers are the individual values a consolidated finding was built from, and they exist
	// so that RedactText can actually mask it.
	//
	// A cluster's own Text is a RENDERED SUMMARY, not a span of the document -- SOCIAL_MEDIA collapses
	// several handles into one SOCIAL_MEDIA_CLUSTER whose Text reads
	// "linkedin: janedoe | twitter: janedoe", a string that occurs nowhere in the input. Every redactor
	// locates a value by searching for its Text, so a cluster masks nothing on its own, and the real
	// spans were dropped when the validator replaced them.
	//
	// internal/redactors.ExpandClusterMatches already solves this for the file-scanning path, keyed on a
	// match's cluster_members metadata. This field is what carries the same information across the public
	// boundary; without it RedactText handed the redactor a cluster with no members, expansion found
	// nothing, and the handles stayed in the clear while Count reported them redacted. Measured before
	// this field existed, on a 3-line fixture with two clustered handles:
	//
	//	simple / synthetic / format_preserving:  Count=1  len(findings)=1  'janedoe' still present: 1
	//
	// Count could not reveal it either: one mapping genuinely occurred (the handle on the cluster's own
	// line), so the documented check Count < len(findings) read 1 < 1 and reported COMPLETE. See #631.
	//
	// Empty for every finding that is not a cluster, which is almost all of them. Members carry only
	// what redaction needs -- Text is the load-bearing field, since that is what the redactor searches
	// for -- and are never nested more than one level deep.
	ClusterMembers []Finding

	// ContextBefore and ContextAfter are the text on either side of the match,
	// excluding the match itself; FullLine is the whole line the match sits on.
	// They answer "how was this value used?", which is the signal that separates
	// a live value from a documentation example — the same signal the validators
	// already score against internally.
	//
	// What is and is not promised:
	//
	//   - Single line. These never span lines, even in multi-line documents:
	//     ContextBefore stops at the start of the match's own line.
	//   - The window width is the validator's own, chosen for its confidence
	//     scoring (currently 30–50 bytes per side depending on the validator).
	//     It is not part of this package's compatibility surface and will move
	//     as validators are tuned. Do not parse against a fixed width.
	//   - MAY BE EMPTY, field by field, and empty always means "not recorded" —
	//     never "the match had no surrounding text". Three shapes exist:
	//
	//       * all three populated, for a validator that found the value at a
	//         position inside a line it can point into. Most findings.
	//       * FullLine only, with ContextBefore and ContextAfter always empty:
	//         METADATA, which reports the document property it read
	//         ("Author: Some Name") rather than an offset within a line, so
	//         there is no before or after to give.
	//       * all three empty, for a match that spans lines and therefore has
	//         no single line to describe: the multi-line SECRETS types
	//         (SSH_PRIVATE_KEY, CERTIFICATE, PGP_PRIVATE_KEY).
	//
	//     So branch on the specific field you read, not on "does this finding
	//     have context", and do not read an empty ContextBefore as evidence
	//     that the value stood alone on its line.
	//   - Rune-aligned. Some validators cut their windows at byte offsets, which
	//     can slice a multi-byte rune in half; the fragment is trimmed here, so
	//     these fields can differ from the internal value by up to three bytes
	//     and are always valid UTF-8, since the line is (ScanText).
	//
	// Sensitivity: raw content copied out of the scanned input, exactly as
	// sensitive as Text and frequently more revealing, since a line of prose
	// around a value can identify the person the value belongs to. They carry
	// `json:"-"` so that adding them cannot silently widen an existing
	// serialization sink — a caller already marshaling Finding keeps its old
	// output and has to opt in explicitly to emit context.
	ContextBefore string `json:"-"`
	ContextAfter  string `json:"-"`
	FullLine      string `json:"-"`
}

// Result holds the output of a scan.
//
// Suppression is NOT applied. Findings is every match the selected validators
// produced; no suppression rule is consulted, and no finding is filtered or
// annotated as suppressed. This differs from the CLI, which does apply a
// suppressions file, so a caller that assumes this package honors the project's
// `.ferret-scan-suppressions.yaml` will see findings an operator has already
// reviewed and accepted. That is the safe direction for a detection API — it
// reports everything and lets the caller decide — but it is worth knowing before
// wiring this into a gate.
//
// This follows the engine's shape rather than departing from it. Detection itself
// never suppresses: core is called with SuppressionManager nil by every consumer
// — the CLI, the web server, the score corpus — and each applies suppression
// itself once the scan returns, if it wants it. cmd/stdin.go states the reason at
// the call site, "applied below so we can run --generate-suppressions on raw
// matches": suppressing inside the scan would hide from rule generation the very
// findings it exists to write rules for.
//
// So the difference between this package and the CLI is not that one opts in and
// the other does not. It is that the CLI runs that post-pass and this package
// leaves it to the caller, because filtering by default would let a stale rule
// silently hide a real value from a caller who never asked for it.
//
// Callers wanting rule-based suppression can apply it over the returned Findings,
// or use pkg/redact, whose Engine matches caller-supplied rules and reports what
// they suppressed.
type Result struct {
	Findings []Finding

	// Incomplete is true when any input was not fully examined, so Findings may be missing
	// some: coverage was cut short (a timeout or cancellation, a validator budget or size cap,
	// a recovered validator panic), or a file could not be read or parsed, or extracted to no
	// text. NotExamined says which input and why. It used to read "timeout, cancellation" only,
	// which undersold it: ScanText on a log over the CLOUD_RESOURCES size cap is Incomplete too.
	Incomplete       bool
	IncompleteReason string

	// NotExamined lists, per file, why it was not fully examined.
	//
	// Incomplete and IncompleteReason above are a bool and one prose line for the whole run, which is
	// all a caller had: enough to know something was missed, not enough to decide what to do about it.
	// The CLI has distinguished six causes all along, in its own layer, so the library and the command
	// disagreed about the same scan (#391).
	NotExamined []NotExaminedFile

	// ConfigWarnings lists the configured values under `validators:` that the validators this scan ran
	// could not use: a regex RE2 rejects (PCRE lookaround, for one), an entry of the wrong type, a scalar
	// where a list belongs, a provider or pattern name the validator does not know. One line each, in the
	// form "config value <path>: <problem> — <effect>", for example
	//
	//	config value validators.cloud_resources.custom_patterns[0]: not a valid RE2 regular expression: … — skipped
	//
	// Each such value was dropped, so the detection, disable or allowlist it configured did not take
	// effect, and the scan otherwise looks normal. Empty when every value was usable; a validator that did
	// not run (Checks excluded it) reports nothing. These used to go nowhere, or straight to the process's
	// stderr past LogWriter (#903). The pattern text is not quoted: the path and index locate it.
	ConfigWarnings []string
}

// NotExaminedFile is one file the scan did not fully examine.
type NotExaminedFile struct {
	// Path is the file.
	Path string

	// Cause is the coarse reason, as one of a fixed set of strings:
	//
	//	"cannot read"                            permissions, a vanished path, an I/O error
	//	"cannot parse"                           the bytes do not match the type; no text recovered
	//	"no body text (metadata still scanned)"  opened and parsed, no body text — metadata WAS scanned
	//	                                         and may already have produced findings
	//	"coverage cut short"                     a budget, size cap or timeout fired; partly scanned
	//	"symlink not followed"                   a link the walk declined; scan the target directly
	//	"file too large to scan"                 over the size limit, never opened
	//	"not a regular file"                     a named pipe, socket, device node, or a Windows
	//	                                         junction/reparse point; the entry is not readable
	//	                                         content and was not opened
	//
	// A STRING rather than an enum because the taxonomy is documented for operators in
	// docs/COVERAGE_DISCLOSURE.md and rendered identically by the CLI, so a caller comparing against
	// what it reads in the terminal gets the same value. It is empty when no producer stated a cause,
	// which a caller should treat as "unknown", not as any particular cause.
	Cause string

	// Detail is the specific, payload-free explanation — "permission denied", or which bound fired.
	Detail string
}

// ScanText detects sensitive data in an in-memory string. It delegates directly
// to the engine's existing in-memory detection pipeline (the same path the CLI's
// --stdin uses). No file I/O, no temp files, no disk.
//
// This is the detection-only counterpart to pkg/redact.Engine.Redact — use it
// when you want findings without redacting.
//
// ctx bounds the scan (#770), following the Go convention:
//
//   - done before the scan starts: (nil, ctx.Err()).
//   - fires during the scan: the validators stop, and ScanText returns the partial
//     Result -- Incomplete set, NotExamined naming the input as "coverage cut short",
//     the findings made before it fired -- together with an error wrapping ctx.Err().
//     A caller that checks only err therefore stops; one that wants the partial
//     findings has them.
//
// A guard inside the engine (a validator size cap, a recovered panic) is not the
// caller's cancellation: it returns (Result{Incomplete: true}, nil), as it always
// has. A nil ctx is treated as context.Background().
//
// Input that is not valid UTF-8, or begins with a UTF-8 byte order mark, is read as
// the CLI reads a file or standard input holding the same bytes, so the three report
// the same findings (#1255): the byte order mark is dropped; mostly single-byte text
// (Windows-125x, ISO-8859-x) is read byte for byte, each byte the character of the
// same number; anything else is UTF-8 with each byte that is not valid UTF-8 read as
// one U+FFFD. Every finding's Text and context are then valid UTF-8, substrings of
// the text as read and not always of text itself, and RedactText reads text the same
// way to mask them. This used to hand the bytes over as they were: a value holding
// one was reported with the raw byte in its Text, or not at all. Valid UTF-8 is
// scanned as it is.
func ScanText(ctx context.Context, text string, opts TextOptions) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	label := opts.Label
	if label == "" {
		label = "<text>"
	}
	logWriter := opts.LogWriter
	if logWriter == nil {
		logWriter = io.Discard
	}

	checks, err := normalizeChecks(opts.Checks)
	if err != nil {
		return nil, err
	}

	// A pinned ConfigPath that exists but fails the strict load is an error, not a
	// silent fall-back to defaults (#772); see resolveConfig.
	cfg, err := resolveConfig(opts.ConfigPath, opts.DisableConfigDiscovery)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Read the text as the CLI reads a file or standard input holding the same bytes; see the
	// note on input that is not valid UTF-8 above.
	text, _ = preprocessors.DecodeString(text)

	coreResult, err := core.ScanContentCtx(ctx, text, core.ContentScanConfig{
		VirtualPath: label,
		Checks:      checks,
		Explain:     opts.Explain,
		Config:      cfg,
		LogWriter:   logWriter,
	})
	if err != nil {
		return nil, err
	}

	return withCallerCancellation(ctx, mapResult(coreResult))
}

// withCallerCancellation returns res with an error wrapping ctx.Err() when res is incomplete and the
// caller's ctx is done -- that is, when the caller's own deadline or cancellation is what cut the
// scan short -- and with a nil error otherwise. A guard inside the engine leaves the caller's ctx
// alive and keeps the historical (Result{Incomplete: true}, nil) contract (#391). A COMPLETE result
// is returned as complete even if ctx expired after the last validator finished: nothing was lost.
func withCallerCancellation(ctx context.Context, res *Result) (*Result, error) {
	if res.Incomplete {
		if cerr := ctx.Err(); cerr != nil {
			return res, fmt.Errorf("scan: cut short by the caller's context: %w", cerr)
		}
	}
	return res, nil
}

// ScanFile detects sensitive data in a file (PDF, DOCX, XLSX, images, text,
// etc.). It delegates directly to the engine's file-scan pipeline (preprocessors,
// worker pool, the "can this be scanned" gate — the same path the CLI's --file
// uses). No new logic; just a public entry point.
//
// Returns an error for unsupported file types. Use CanProcessFile to check
// cheaply before calling this.
//
// ctx bounds the scan exactly as it does for ScanText (#770): done before the
// scan starts, (nil, ctx.Err()); fired during it, the partial Result with an
// error wrapping ctx.Err(). One limit is the file path's own: extraction (the
// preprocessor that turns a PDF or a .docx into text) takes no context and cannot
// be interrupted, so a cancellation that arrives during extraction is observed
// when extraction returns, before any validator runs.
//
// Paths: a path that, once cleaned, still climbs above the working directory
// ("../in.docx") is resolved to an absolute path before the scan, and the file is
// scanned as that path would be; the result's file names stay the string the caller
// passed. Any other path is used exactly as given. The path is not refused: the
// Office reader refuses such a path on its own, which used to drop a document's
// properties and embedded parts without a word (#1198).
func ScanFile(ctx context.Context, path string, opts FileOptions) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Reject unsupported files early with a clear error (before constructing
	// the full validator pipeline).
	if ok, reason := CanProcessFile(path); !ok {
		return nil, fmt.Errorf("scan: unsupported file: %s (%s)", path, reason)
	}

	logWriter := opts.LogWriter
	if logWriter == nil {
		logWriter = io.Discard
	}

	checks, err := normalizeChecks(opts.Checks)
	if err != nil {
		return nil, err
	}

	cfg, err := resolveConfig(opts.ConfigPath, opts.DisableConfigDiscovery)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	alias, err := resolveFilePath(path)
	if err != nil {
		return nil, fmt.Errorf("scan: cannot resolve %s: %w", path, err)
	}

	coreResult, err := core.ScanFileCtx(ctx, core.ScanConfig{
		FilePath:            alias.resolved,
		Checks:              checks,
		EnablePreprocessors: true,
		Explain:             opts.Explain,
		Config:              cfg,
		LogWriter:           logWriter,
		MaxLiveBytes:        opts.MaxLiveBytes,
	})
	if err != nil {
		return nil, err
	}

	res := mapResult(coreResult)
	alias.restoreResult(res)
	return withCallerCancellation(ctx, res)
}

// CheckNames returns the canonical validator IDs the engine recognizes (e.g.
// "CREDIT_CARD", "SSN", "EMAIL"). Use these as values for Options.Checks.
func CheckNames() []string {
	return core.CheckNames()
}

// mapResult converts the internal ScanResult to the public Result, extracting
// findings into the public Finding type. This is the single mapping point —
// internal types never leak to callers.
func mapResult(r *core.ScanResult) *Result {
	findings := make([]Finding, 0, len(r.Matches))
	for _, m := range r.Matches {
		f := Finding{
			Type:       m.Type,
			Validator:  m.Validator,
			Confidence: m.Confidence,
			LineNumber: m.LineNumber,
			Text:       m.Text,
			Filename:   m.Filename,

			// Trim on the cut edge only: the window's outer boundary is the one
			// the validator sliced at a byte offset, while the inner boundary is
			// the match itself and is already rune-aligned.
			ContextBefore: detector.TrimLeadingRuneFragment(m.Context.BeforeText),
			ContextAfter:  detector.TrimTrailingRuneFragment(m.Context.AfterText),
			FullLine:      m.Context.FullLine,
		}
		if ex, ok := explain.FromMatch(m); ok {
			f.Rationale = ex.Rationale
			f.Verdict = string(ex.Verdict)
		}
		// Carry a consolidated finding's members across, or RedactText cannot mask it -- see the field's
		// comment. One level only: a member is never itself a cluster.
		if members, ok := m.Metadata[redactors.ClusterMembersKey].([]detector.Match); ok {
			f.ClusterMembers = make([]Finding, 0, len(members))
			for _, mem := range members {
				if mem.Text == "" {
					continue // nothing to locate, so nothing redaction can do with it
				}
				f.ClusterMembers = append(f.ClusterMembers, Finding{
					Type:       mem.Type,
					Validator:  mem.Validator,
					Confidence: mem.Confidence,
					LineNumber: mem.LineNumber,
					Text:       mem.Text,
					Filename:   mem.Filename,
					FullLine:   mem.Context.FullLine,
				})
			}
		}
		findings = append(findings, f)
	}
	return &Result{
		Findings:         findings,
		Incomplete:       r.Incomplete,
		IncompleteReason: r.IncompleteReason,
		NotExamined:      mapNotExamined(r.NotExamined),
		ConfigWarnings:   r.ConfigWarnings,
	}
}

// mapNotExamined converts the engine's not-examined records to the public type. An unstated cause
// becomes "", which a caller treats as unknown (see NotExaminedFile.Cause).
func mapNotExamined(in []core.NotExaminedFile) []NotExaminedFile {
	var out []NotExaminedFile
	for _, ne := range in {
		cause := ""
		if ne.Cause.Known() {
			cause = ne.Cause.String()
		}
		out = append(out, NotExaminedFile{Path: ne.Path, Cause: cause, Detail: ne.Detail})
	}
	return out
}

// normalizeChecks canonicalizes the caller's Checks and rejects a name no
// validator answers to.
//
// It used to pass the slice through untouched, and core.ParseChecksToRun's loop has
// no else branch — an unrecognized name is discarded silently. So a caller who
// misspelled one got ZERO validators, a nil error, and an empty finding list
// indistinguishable from a clean input. Measured before this change:
//
//	Checks=[]              -> 2 findings   (correct)
//	Checks=["SSN"]         -> 1 finding    (correct)
//	Checks=["BOGUS_CHECK"] -> 0 findings, err=nil
//	Checks=["ADDRESS"]     -> 0 findings, err=nil   (the real id is PHYSICAL_ADDRESS)
//	Checks=["ssn"]         -> 0 findings, err=nil   (case-sensitive)
//	Checks=["ALL"]         -> 0 findings, err=nil   (only lowercase "all" was the sentinel)
//	Checks=[" all"]        -> 0 findings, err=nil   (what strings.Split leaves behind)
//	Checks=["all","SSN"]   -> 1 finding             (the sentinel needs a 1-element list)
//
// RedactFile is where that became a leak rather than a nuisance. With
// Checks=["BOGUS_CHECK"] it returned err=nil and RedactionCount=0, and wrote an
// output file BYTE-IDENTICAL to the input — the SSN sitting in it in cleartext, in a
// file the API's own doc comment describes as the redacted copy. A caller has nothing
// to branch on: RedactionCount 0 is also what a genuinely clean input produces.
//
// pkg/redact already fails closed on the same mistake, returning
// "redact: no validators enabled (Checks=%v)" (engine.go). This brings pkg/scan into
// line with its sibling rather than inventing a policy.
//
// A nil/empty slice still means "every validator", which is the documented contract.
func normalizeChecks(checks []string) ([]string, error) {
	// Trim and drop empties first, so [" "] and [""] behave like [].
	cleaned := make([]string, 0, len(checks))
	for _, c := range checks {
		if t := strings.TrimSpace(c); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return []string{"all"}, nil
	}

	// The "all" sentinel, case-insensitively and whitespace-tolerantly. core's
	// sentinel requires a lowercase single-element list, so "ALL" and " all"
	// previously selected nothing at all.
	if len(cleaned) == 1 && strings.EqualFold(cleaned[0], "all") {
		return []string{"all"}, nil
	}

	valid := make(map[string]bool, len(core.CheckNames()))
	for _, n := range core.CheckNames() {
		valid[n] = true
	}

	out := make([]string, 0, len(cleaned))
	for _, c := range cleaned {
		name := strings.ToUpper(c)
		// "all" mixed with other names is rejected rather than silently resolving
		// to one of the two readings. core's sentinel would have selected only the
		// OTHER names, which is the opposite of what the word means.
		if name == "ALL" {
			return nil, fmt.Errorf("scan: %q cannot be combined with other check names; "+
				"pass nil or []string{\"all\"} alone for every validator", c)
		}
		if !valid[name] {
			return nil, fmt.Errorf("scan: unknown check %q; valid checks are %s",
				c, strings.Join(core.CheckNames(), ", "))
		}
		out = append(out, name)
	}
	return out, nil
}

// resolveConfig turns the two config knobs into a *config.Config.
//
// One place, so ScanText, ScanFile and RedactFile cannot drift about what
// DisableConfigDiscovery means. The precedence is: defaults-only beats an explicit path,
// an explicit path beats discovery, and discovery is the historical default so existing
// callers are unaffected.
//
// Discovery searches the process WORKING DIRECTORY first, so a config beside the scanned
// content wins and can switch off whole detection categories. That is fine for a CLI the
// user is driving and wrong for an embedded consumer that never chose it. See #293.
func resolveConfig(configPath string, disableDiscovery bool) (*config.Config, error) {
	if disableDiscovery {
		// LoadConfig("") is the built-in-defaults constructor and cannot fail.
		cfg, _ := config.LoadConfig("")
		return cfg, nil
	}
	if configPath != "" {
		// Strict: a caller that named a file wants to hear about it.
		//
		// Two failures are told apart here. A path that does not exist (or cannot
		// be stat'ed) falls back to built-in defaults so the scan still runs, which
		// is the #317 contract and is pinned by
		// TestUnreadableConfigPathFallsBackToDefaultsRatherThanCrashing; the caller
		// can tell by inspecting cfg.SourcePath. A file that EXISTS and fails the
		// strict load -- unparseable, or rejected by the schema -- is returned as an
		// error (#772). It used to fall back silently too, and the fallback is what
		// made the schema unsafe to tighten: a pinned config holding a custom
		// pattern plus `strategy: " simple "` found 1 finding under the lenient
		// schema and 0 under the exact one, with err=nil both times, because the
		// whole file was replaced by defaults the moment the schema rejected it.
		if _, statErr := os.Stat(configPath); statErr != nil {
			cfg, _ := config.LoadConfig("")
			return cfg, nil
		}
		return config.LoadConfigStrict(configPath)
	}
	return config.LoadConfigOrDefault(""), nil
}

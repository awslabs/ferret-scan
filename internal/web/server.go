// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/explain"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	formatterShared "github.com/awslabs/ferret-scan/v2/internal/formatters/shared"
	"github.com/awslabs/ferret-scan/v2/internal/parallel"
	"github.com/awslabs/ferret-scan/v2/internal/paths"
	"github.com/awslabs/ferret-scan/v2/internal/platform"
	"github.com/awslabs/ferret-scan/v2/internal/router"
	"github.com/awslabs/ferret-scan/v2/internal/suppressions"
	"github.com/awslabs/ferret-scan/v2/internal/version"

	// Import formatters to register them
	_ "github.com/awslabs/ferret-scan/v2/internal/formatters/csv"
	_ "github.com/awslabs/ferret-scan/v2/internal/formatters/gitlab-sast"
	_ "github.com/awslabs/ferret-scan/v2/internal/formatters/json"
	_ "github.com/awslabs/ferret-scan/v2/internal/formatters/junit"
	_ "github.com/awslabs/ferret-scan/v2/internal/formatters/sarif"
	_ "github.com/awslabs/ferret-scan/v2/internal/formatters/text"
	_ "github.com/awslabs/ferret-scan/v2/internal/formatters/yaml"
)

//go:embed assets/template.html
var embeddedTemplate string

// embeddedAppJS is the front-end script for the web UI, served same-origin at
// /app.js. It lives in a separate file (rather than an inline <script> block
// in the template) so the Content-Security-Policy can use script-src 'self'
// without 'unsafe-inline'.
//
//go:embed assets/app.js
var embeddedAppJS string

// WebServer represents the web server instance.
//
// suppressions/config caching: the manager and resolved config are built
// lazily on first use and reloaded only when the underlying file's mtime
// changes (or the file appears/disappears). This eliminates the per-request
// YAML parse cost that previously dominated /scan and /suppressions latency.
// suppCacheMu guards concurrent reload while readers run.
//
// cachedConfig holds the resolved config validated at Start() and is reused
// across all per-request handlers. It must not be reloaded mid-flight: doing
// so re-introduces the silent-fallback class of bug where a config that
// passed startup validation is later mutated/removed and the server falls
// back to defaults without telling anyone. If operators need a config
// change, they restart the server.
type WebServer struct {
	port             string
	bindAddr         string
	configPath       string
	suppressionsPath string
	excludePatterns  []string
	mux              *http.ServeMux
	server           *http.Server
	cachedConfig     *config.Config

	// opts are the CLI scan flags --web applies to every /scan (#925); profile is opts.ProfileName
	// resolved against cachedConfig at Start().
	opts    ScanOptions
	profile *config.Profile

	suppCacheMu     sync.RWMutex
	suppCacheMgr    *suppressions.SuppressionManager
	suppCacheMtime  time.Time
	suppCacheExists bool

	// scans holds each /scan's result for /export (#923); see scanStore.
	scans *scanStore
}

// ScanResponse represents the response from a scan operation (wraps CLI JSON output)
type ScanResponse struct {
	Success    bool                        `json:"success"`
	Results    []formatterShared.JSONMatch `json:"results"`
	Suppressed []detector.SuppressedMatch  `json:"suppressed,omitempty"`
	Error      string                      `json:"error,omitempty"`
	// Incomplete reports that validator coverage was cut short for at least one
	// uploaded file (a per-file/per-validator timeout, cancellation, or match
	// budget), so findings may be MISSING — the scan must not be presented as
	// clean/complete (v2 Phase 4). Both fields are omitempty, so a fully-complete
	// scan's JSON is byte-identical to before this field existed (older clients
	// ignore unknown fields either way).
	Incomplete       bool   `json:"incomplete,omitempty"`
	IncompleteReason string `json:"incomplete_reason,omitempty"`

	// NotExamined lists, per file, WHY it was not fully examined, using the same six causes the CLI
	// prints. Incomplete and IncompleteReason above are a bool and one prose line naming a single file
	// or a count, so an upload of forty files where three failed differently reported one of them
	// (#417). omitempty, so a complete scan's JSON is unchanged.
	NotExamined []notExaminedFile `json:"not_examined,omitempty"`

	// ScanID names this scan's result, kept server-side for /export (#923): the browser sends the ids
	// back instead of the findings, so the export is the scan the server ran. Empty on an error.
	ScanID string `json:"scan_id,omitempty"`

	// Scan is the block the CLI's json report carries as "scan" (#904): which checks ran and which did
	// not, the confidence bands shown, and the config source. nil, and so absent, for a full-scope scan,
	// exactly as on the CLI.
	Scan *formatters.ScanScope `json:"scan,omitempty"`
}

// notExaminedFile is one uploaded file that was not fully examined.
//
// Cause is a string for the same reason pkg/scan's is: these six spellings are documented for operators
// and printed identically by the CLI, so a UI showing them agrees with the terminal. Empty means no
// cause was stated, which the UI should present as unknown rather than guessing one.
type notExaminedFile struct {
	Path   string `json:"path"`
	Cause  string `json:"cause,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// routerRefusal builds the refusal for a file the router declined.
//
// Extracted for the same reason as oversizeRefusal, so the cause can be asserted directly. An upload
// always lands in a readable regular temp file, so the reachable refusals are the ones about the
// BYTES: an unsupported type, and text carrying NUL bytes (router.ReasonRefusedNotText).
//
// Which refusals are disclosed follows the CLI's file filter: a reason router.RefusalIsCoverageLoss
// classifies as lost coverage (unreadable, or text carrying NUL bytes), and, as before, a refusal of a
// type the router would otherwise process. A text file with a NUL byte used to fall through here as a
// benign skip, because router.CanProcessType sniffs it as not-text, so /scan answered success with no
// finding and no disclosure for a file the CLI reports as `cannot parse` (2 of the 639 public corpus
// files, #924).
//
// The cause follows the reason, as the CLI's does: "cannot parse" for a NUL-bearing text file, whose
// bytes the router read and declined, and "cannot read" otherwise, where nothing is known about the
// content. A type nothing could have read is a benign skip and stays silent, exactly as on the CLI.
func routerRefusal(displayName, reason string, processableType bool) *uploadRefusal {
	cause := coverage.CauseUnreadable
	if strings.HasPrefix(reason, router.ReasonRefusedNotText) {
		cause = coverage.CauseUnparseable
	}
	return &uploadRefusal{
		name:        displayName,
		reason:      reason,
		cause:       cause,
		coverageGap: processableType || router.RefusalIsCoverageLoss(reason),
	}
}

// oversizeRefusal builds the refusal for an upload over the size limit.
//
// Extracted from its call site so the cause can be asserted without moving router.MaxFileSize bytes
// through a multipart body — the existing oversize test skips for exactly that reason, which left this
// refusal's cause unpinned. A mutation removing it survived the suite until this existed.
func oversizeRefusal(displayName string) *uploadRefusal {
	return &uploadRefusal{
		name: displayName,
		// Same wording as the CLI's causeTooLarge entry, so an operator comparing the two surfaces
		// sees one reason rather than two.
		reason:      fmt.Sprintf("file too large to scan (max size: %dMB)", router.MaxFileSize/(1024*1024)),
		cause:       coverage.CauseTooLarge,
		coverageGap: true,
	}
}

// causesOf lifts the causes out of a scan's not-examined records.
//
// A tiny helper so the reduction reads as one expression at the call site; the alternative is a loop
// inline in a function that is already about filename rewriting.
func causesOf(files []core.NotExaminedFile) []coverage.Cause {
	out := make([]coverage.Cause, 0, len(files))
	for _, f := range files {
		out = append(out, f.Cause)
	}
	return out
}

// notExaminedFrom converts the diagnostics into the response shape.
func notExaminedFrom(diags []parallel.FileDiagnostic) []notExaminedFile {
	out := make([]notExaminedFile, 0, len(diags))
	for _, d := range diags {
		cause := ""
		if d.Cause.Known() {
			cause = d.Cause.String()
		}
		out = append(out, notExaminedFile{Path: d.FilePath, Cause: cause, Detail: d.Reason})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ScanOptions are the CLI scan flags a web server applies to every /scan, the way the CLI applies them to
// a --file scan (#925). The zero value changes nothing.
type ScanOptions struct {
	// ProfileName is --profile: the config profile whose checks, confidence, verbose, recursive and
	// preprocessor defaults sit between the config file and the form, and whose validator settings apply.
	// Start() refuses an unknown name, as the CLI does.
	ProfileName string
	// DisableIPTypes is --disable-ip-types; nil leaves the configured set alone.
	DisableIPTypes []string
	// ValidatorBudgets is --validator-budget, parsed; nil means no budget.
	ValidatorBudgets map[string]execguard.ValidatorBudget
	// Debug is --debug: scans run with the debug observer, which writes to the server's stderr.
	Debug bool
}

// SetScanOptions sets the CLI scan flags applied to every /scan. Call it before Start.
func (ws *WebServer) SetScanOptions(o ScanOptions) { ws.opts = o }

// NewWebServerWithOptions creates a new web server instance with config and
// suppression file paths supplied by the caller. Empty strings preserve the
// existing default behavior (search standard locations). excludePatterns from
// --exclude take precedence; empty slice means fall back to whatever the
// loaded config file specifies.
//
// bindAddr controls which interface the server listens on. Resolve it via
// ResolveBindAddress to honor the precedence order (flag → env → /.dockerenv
// → loopback). Pass "" to default to 127.0.0.1.
func NewWebServerWithOptions(port, bindAddr, configPath, suppressionsPath string, excludePatterns []string) *WebServer {
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	return &WebServer{
		port:             port,
		bindAddr:         bindAddr,
		configPath:       configPath,
		suppressionsPath: suppressionsPath,
		excludePatterns:  excludePatterns,
		mux:              http.NewServeMux(),
		scans:            newScanStore(),
	}
}

// Start starts the web server. Binds to ws.bindAddr (default 127.0.0.1) and
// iterates ports 8080-8089 looking for the first free one starting at
// ws.port. Each attempt is the real listener on the bind address, the one the
// server then serves, so a busy 192.168.1.5:8080 isn't masked by an idle
// 127.0.0.1:8080 (or vice versa).
func (ws *WebServer) Start() error {
	// Validate the operator-supplied config once at startup and cache the
	// result. If the user passed --config <path> and the file is missing or
	// malformed, refuse to start instead of silently scanning every request
	// with built-in defaults.
	//
	// The resolved config is cached on the WebServer and reused by every
	// per-request handler — see ws.loadConfiguration. This avoids two
	// failure modes that the per-request reload had: (a) silent fallback
	// when the file is later mutated/removed mid-flight, and (b) re-parsing
	// YAML on every /scan call. To pick up a config change, restart.
	if ws.configPath != "" {
		cfg, err := config.LoadConfigStrict(ws.configPath)
		if err != nil {
			return fmt.Errorf("refusing to start: %w\n"+
				"Hint: regex values in YAML need single-quoted or unquoted "+
				"scalars; double-quoted strings process \\b, \\s, etc. as "+
				"escape sequences", err)
		}
		ws.cachedConfig = cfg
	} else {
		// Auto-discovery path: best-effort load, warn-and-fallback inside
		// LoadConfigOrDefault. Caching means we run discovery once at
		// boot rather than on every request.
		ws.cachedConfig = config.LoadConfigOrDefault("")
	}

	// --profile (#925): an unknown name refuses to start, as it refuses a CLI run, rather than
	// scanning every upload with the defaults.
	if ws.opts.ProfileName != "" {
		if ws.cachedConfig != nil {
			ws.profile = ws.cachedConfig.GetProfile(ws.opts.ProfileName)
		}
		if ws.profile == nil {
			return fmt.Errorf("refusing to start: Profile '%s' not found in config file\n"+
				"Hint: name a profile under `profiles:` in the config given by --config (or discovered)", ws.opts.ProfileName)
		}
	}

	// Configured values a validator could not use (#903), named once here, at
	// load, rather than on every request. Every check, because a request may
	// select any of them; under --profile, the profile's values too.
	for _, w := range core.ConfigWarnings(core.BuildValidatorSet(core.ParseChecksToRun(nil), ws.cachedConfig, ws.profile)) {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}

	// Setup routes with error handling
	if err := ws.setupRoutesWithValidation(); err != nil {
		return fmt.Errorf("failed to setup web server routes: %w\n"+
			"Troubleshooting: Ensure the web server components are properly initialized", err)
	}

	// Try ports starting from the specified port
	var lastError error
	for i := 0; i < 10; i++ {
		currentPort := ws.port
		if i > 0 || ws.port == "8080" {
			currentPort = fmt.Sprintf("%d", 8080+i)
		}

		// Listen once, on the address the server serves, and serve that listener. This used to
		// listen, close, and let ListenAndServe bind the port again, so the probe could pass and the
		// real bind then fail if the port was taken in between; only the real listener's own error
		// cannot race (#926). The address is joined with net.JoinHostPort: concatenated, an IPv6
		// bind such as --bind ::1 left the host unbracketed, which net.Listen refuses ("too many
		// colons"), so it never started.
		listener, err := net.Listen("tcp", net.JoinHostPort(ws.bindAddr, currentPort))
		if err != nil {
			lastError = err
			if i == 0 {
				fmt.Printf("Port %s is not available on %s, trying alternative ports...\n", currentPort, ws.bindAddr)
			}
			continue // Port is busy, try next one
		}

		// Create secure server with timeout configurations.
		ws.server = ws.createSecureServer(currentPort)

		ws.printStartupBanner(currentPort)

		// Serve closes the listener when it returns.
		if err := ws.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			lastError = err
			fmt.Printf("Server on port %s failed: %v\n", currentPort, err)
			continue // Try next port
		}
		return nil
	}

	// If we get here, no ports were available
	return fmt.Errorf("could not find an available port in range 8080-8089 on %s\n"+
		"Last error: %v\n"+
		"Troubleshooting:\n"+
		"  1. Check if other services are using these ports: netstat -an | grep :808\n"+
		"  2. Try a specific port with --port <number>\n"+
		"  3. Ensure you have permission to bind to the requested port\n"+
		"  4. Check firewall settings if accessing from remote machines", ws.bindAddr, lastError)
}

// printStartupBanner emits the post-bind status block. When the server is
// bound to a non-loopback interface, a prominent warning is printed because
// the UI has no authentication and any reachable client can mutate
// suppression rules or upload arbitrary files for scanning.
//
// Neither access hint widens exposure. The loopback line used to suggest
// `--bind 0.0.0.0`, which puts an unauthenticated UI on every interface; it
// now names an SSH local forward to the loopback address instead. The
// container line used to suggest `-p 8082:<port>`, which publishes on every
// host interface, and a host port other than the server's own fails the
// Origin check (sameOriginHostSet accepts localhost:<port> and
// 127.0.0.1:<port> only), so every POST from that page was refused; it now
// names `-p 127.0.0.1:<port>:<port>`. Both forwards keep the port number for
// the same reason.
func (ws *WebServer) printStartupBanner(currentPort string) {
	bound := net.JoinHostPort(ws.bindAddr, currentPort)
	fmt.Printf("Ferret Scan Web UI started on %s\n", bound)
	fmt.Printf("Access URLs:\n")
	if IsLoopbackBind(ws.bindAddr) {
		local := net.JoinHostPort("localhost", currentPort)
		if ws.bindAddr == "::1" {
			// localhost may resolve to 127.0.0.1 first, where nothing listens.
			local = bound
		}
		fmt.Printf("Local:     http://%s\n", local)
		fmt.Printf("(bound to loopback only; from another machine, forward the same port over SSH:\n"+
			"   ssh -N -L %s:%s <this host>   then open http://localhost:%s there)\n",
			currentPort, bound, currentPort)
		return
	}
	fmt.Printf("Listening: http://%s\n", bound)
	fmt.Printf("Container: publish the same port on the host's loopback, -p 127.0.0.1:%s:%s, then open http://localhost:%s\n"+
		"           (a different host port fails the Origin check; a bare -p publishes on every host interface)\n",
		currentPort, currentPort, currentPort)
	if ws.bindAddr == "0.0.0.0" || ws.bindAddr == "::" {
		fmt.Fprintf(os.Stderr,
			"\nWARNING: web UI is bound to %s with no authentication.\n"+
				"Anyone able to reach this host on port %s can scan content,\n"+
				"download findings, and modify suppression rules. Bind to a\n"+
				"specific interface (--bind 127.0.0.1) when not running in a\n"+
				"trusted network or container.\n\n",
			ws.bindAddr, currentPort)
	}
}

// setupRoutesWithValidation configures all HTTP route handlers with validation
func (ws *WebServer) setupRoutesWithValidation() error {
	// Validate template availability
	if err := ws.validateTemplate(); err != nil {
		return fmt.Errorf("template validation failed: %w", err)
	}

	// Setup routes
	ws.setupRoutes()
	return nil
}

// validateTemplate ensures the web template is available
func (ws *WebServer) validateTemplate() error {
	// Try to load template to ensure it's available
	templateContent := ws.loadTemplate()
	if len(templateContent) == 0 {
		return fmt.Errorf("web template is empty or could not be loaded\n" +
			"Troubleshooting: Template should be embedded in the binary")
	}

	// Check if we're using the fallback template
	if strings.Contains(templateContent, "Template not found") {
		return fmt.Errorf("web template not found, using fallback\n" +
			"Troubleshooting: Template should be embedded in the binary at build time")
	}

	return nil
}

// setupRoutes configures all HTTP route handlers on the server's private
// mux. Using a private mux (rather than http.DefaultServeMux) lets us wrap
// the entire handler tree with security middleware before it's installed
// onto the http.Server, and avoids cross-test contamination when multiple
// server instances are constructed in the same process.
func (ws *WebServer) setupRoutes() {
	ws.mux.HandleFunc("/", ws.serveHome)
	ws.mux.HandleFunc("/health", ws.handleHealth)
	// /scan reads and scans the upload before it writes a byte, so its write deadline starts at
	// its response rather than at the end of the request headers (#922).
	ws.mux.Handle("/scan", writeDeadlineFromResponseStart(responseWriteTimeout, http.HandlerFunc(ws.handleScan)))
	ws.mux.HandleFunc("/export", ws.handleExport)
	ws.mux.HandleFunc("/config-info", ws.handleConfigInfo)

	// Static asset serving with security validation
	ws.mux.HandleFunc("/logo", ws.serveLogo)
	ws.mux.HandleFunc("/app.js", ws.serveAppJS)

	// Suppression management endpoints (delegate to CLI suppression system)
	ws.mux.HandleFunc("/suppressions", ws.handleSuppressions)
	ws.mux.HandleFunc("/suppressions/create", ws.handleSuppressionsCreate)
	ws.mux.HandleFunc("/suppressions/edit", ws.handleSuppressionsEdit)
	ws.mux.HandleFunc("/suppressions/remove", ws.handleSuppressionsRemove)
	ws.mux.HandleFunc("/suppressions/enable", ws.handleSuppressionsEnable)
	ws.mux.HandleFunc("/suppressions/disable", ws.handleSuppressionsDisable)
	ws.mux.HandleFunc("/suppressions/bulk-enable", ws.handleSuppressionsBulkEnable)
	ws.mux.HandleFunc("/suppressions/bulk-disable", ws.handleSuppressionsBulkDisable)
	ws.mux.HandleFunc("/suppressions/bulk-delete", ws.handleSuppressionsBulkDelete)
	ws.mux.HandleFunc("/suppressions/bulk-update-expiration", ws.handleSuppressionsBulkUpdateExpiration)
	ws.mux.HandleFunc("/suppressions/bulk-create", ws.handleSuppressionsBulkCreate)
	ws.mux.HandleFunc("/suppressions/download", ws.handleSuppressionsDownload)
	ws.mux.HandleFunc("/suppressions/check-hash", ws.handleSuppressionsCheckHash)
}

// createSecureServer creates an HTTP server with security timeouts and the
// hardening middleware chain (security headers + Origin/Referer check)
// installed in front of the route mux.
func (ws *WebServer) createSecureServer(port string) *http.Server {
	expected := sameOriginHostSet(ws.bindAddr, port)
	handler := securityHeadersMiddleware(
		originCheckMiddleware(expected)(ws.mux),
	)
	return &http.Server{
		Addr:    ws.bindAddr + ":" + port,
		Handler: handler,
		// Timeout for reading request headers (prevents slow header attacks)
		ReadHeaderTimeout: 15 * time.Second,
		// Timeout for reading entire request
		ReadTimeout: 30 * time.Second,
		// Timeout for writing response. It starts when the request headers have been read, so it
		// also covers the handler's work; /scan re-arms it when its response starts (#922).
		WriteTimeout: responseWriteTimeout,
		// Timeout for idle connections
		IdleTimeout: 60 * time.Second,
	}
}

// serveHome serves the main HTML page
func (ws *WebServer) serveHome(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != "GET" {
		http.Error(responseWriter, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Load template
	htmlContent := ws.loadTemplate()

	responseWriter.Header().Set("Content-Type", "text/html")
	responseWriter.WriteHeader(http.StatusOK)
	responseWriter.Write([]byte(htmlContent))
}

// serveAppJS serves the embedded front-end script referenced by the main
// page as <script src="/app.js">. Served same-origin so the strict CSP
// (script-src 'self') permits it.
func (ws *WebServer) serveAppJS(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != "GET" {
		http.Error(responseWriter, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	responseWriter.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	responseWriter.WriteHeader(http.StatusOK)
	responseWriter.Write([]byte(embeddedAppJS))
}

// loadTemplate loads the HTML template from embedded content
func (ws *WebServer) loadTemplate() string {
	// Return embedded template (always available in production binary)
	if embeddedTemplate != "" {
		return embeddedTemplate
	}

	// Fallback if embed somehow failed (should never happen)
	return `<!DOCTYPE html>
<html><head><title>Ferret Scan</title></head>
<body><h1>Ferret Scan</h1><p>Template not found. Please ensure template.html is embedded in the binary.</p></body></html>`
}

// resolveExcludePatterns returns the patterns the front-end should apply when
// walking dropped folders. --exclude (passed at startup) takes precedence over
// whatever the loaded config file specifies, matching the CLI's precedence
// order.
func (ws *WebServer) resolveExcludePatterns() []string {
	if len(ws.excludePatterns) > 0 {
		return ws.excludePatterns
	}
	cfg := ws.loadConfiguration(ws.configPath)
	if cfg != nil && len(cfg.Defaults.ExcludePatterns) > 0 {
		return cfg.Defaults.ExcludePatterns
	}
	return nil
}

// handleConfigInfo returns config-derived values the front-end needs at load
// time (currently just exclude_patterns for client-side folder filtering).
func (ws *WebServer) handleConfigInfo(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != "GET" {
		http.Error(responseWriter, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	patterns := ws.resolveExcludePatterns()
	if patterns == nil {
		patterns = []string{}
	}
	responseWriter.Header().Set("Content-Type", "application/json")
	json.NewEncoder(responseWriter).Encode(map[string]interface{}{
		"exclude_patterns": patterns,
	})
}

// handleHealth provides a health check endpoint with CLI version information
func (ws *WebServer) handleHealth(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != "GET" {
		http.Error(responseWriter, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Get version information from CLI version system
	versionInfo := version.Full()

	// Create health response with identical format as current ferret-web
	healthData := map[string]interface{}{
		"status":    "healthy",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"service":   "ferret-scan-web",
		"version":   versionInfo["version"], // Short version for compatibility
		"build_info": map[string]interface{}{
			"version":    versionInfo["version"],
			"commit":     versionInfo["commit"],
			"build_date": versionInfo["buildDate"],
			"go_version": versionInfo["goVersion"],
			"platform":   versionInfo["platform"],
		},
	}

	responseWriter.Header().Set("Content-Type", "application/json")
	responseWriter.WriteHeader(http.StatusOK)
	json.NewEncoder(responseWriter).Encode(healthData)
}

// handleScan processes file uploads and performs scanning using CLI logic
func (ws *WebServer) handleScan(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != "POST" {
		http.Error(responseWriter, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse multipart form
	err := request.ParseMultipartForm(100 << 20) // 100MB max, consistent with maxFileSize in processUploadedFile
	if err != nil {
		ws.sendError(responseWriter, "Failed to parse form data")
		return
	}

	// Extract parameters (same as CLI flags), falling back to the CONFIG FILE
	// before the built-in default — the same precedence the CLI uses.
	//
	// These used to fall straight through to the literal "all"/"all", so a config
	// with `defaults: {checks: SSN}` was honored by `ferret-scan --file x` and
	// silently ignored by the web UI scanning the same file: 1 finding on the CLI,
	// 3 in the browser. For a tool whose job is deciding what counts as sensitive,
	// two answers from one config is the bug — the operator believes they narrowed
	// the scan and the UI quietly widened it again.
	cfg := ws.loadConfiguration(ws.configPath)

	confidence := request.FormValue("confidence")
	if confidence == "" {
		confidence = "all" // built-in default: show all levels
		if cfg != nil && cfg.Defaults.ConfidenceLevels != "" {
			confidence = cfg.Defaults.ConfidenceLevels
		}
		if ws.profile != nil && ws.profile.ConfidenceLevels != "" {
			confidence = ws.profile.ConfidenceLevels
		}
	}

	checks := request.FormValue("checks")
	if checks == "" {
		checks = "all" // built-in default
		if cfg != nil && cfg.Defaults.Checks != "" {
			checks = cfg.Defaults.Checks
		}
		if ws.profile != nil && ws.profile.Checks != "" {
			checks = ws.profile.Checks
		}
	}

	// An explicit "false" from the form still wins; absent means "use the config".
	verbose := request.FormValue("verbose") == "true"
	if request.FormValue("verbose") == "" && cfg != nil {
		verbose = cfg.Defaults.Verbose
	}
	if request.FormValue("verbose") == "" && ws.profile != nil {
		verbose = ws.profile.Verbose // as resolveConfiguration: a profile's value replaces the config's
	}
	recursive := request.FormValue("recursive") == "true"
	if request.FormValue("recursive") == "" && cfg != nil {
		recursive = cfg.Defaults.Recursive
	}
	if request.FormValue("recursive") == "" && ws.profile != nil {
		recursive = ws.profile.Recursive
	}
	// Optional relative path from a folder drop (e.g. "myrepo/src/foo.go") —
	// Go strips path components from multipart filename headers, so the
	// front-end sends it as a parallel field.
	relativePath := request.FormValue("relative_path")

	// Get uploaded files
	files := request.MultipartForm.File["files"]
	if len(files) == 0 {
		ws.sendError(responseWriter, "No files uploaded")
		return
	}

	// Process all uploaded files using CLI scanning logic
	var allMatches []detector.Match
	var suppressedMatches []detector.SuppressedMatch
	suppressedCount := 0
	var incompleteFiles []parallel.FileDiagnostic
	var skippedPaths []string // benign refusals: a type nothing could have read, counted as skipped
	scanStart := time.Now()

	for i, fileHeader := range files {
		displayName := fileHeader.Filename
		// relative_path applies when there's a single file in the request,
		// which is the front-end's per-file upload pattern.
		if relativePath != "" && len(files) == 1 {
			displayName = relativePath
		}
		matches, suppressed, suppCount, incomplete, err := ws.processUploadedFileWithCLILogic(request.Context(), fileHeader, i, confidence, checks, verbose, recursive, displayName)
		if err != nil {
			// A PER-FILE condition must not abandon the batch.
			//
			// This used to sendError and return, which discarded every match already collected
			// and never looked at the remaining files. Measured: uploading a file containing an
			// SSN together with one unsupported .bin returned `success: false` with ZERO
			// results, while the CLI reported the same SSN at HIGH 100 and exited 0 (#416).
			// Dragging a folder in is the web UI's primary interaction and ordinary folders hold
			// files this tool cannot scan — .DS_Store, Thumbs.db, partial downloads — so any one
			// of them turned a scan that found real PII into "scan failed".
			var refusal *uploadRefusal
			if errors.As(err, &refusal) {
				// Disclose a lost-coverage refusal; stay silent about a benign skip, which is
				// exactly what the CLI does for a type nothing could have read.
				if refusal.coverageGap {
					incompleteFiles = append(incompleteFiles, parallel.FileDiagnostic{
						FilePath: refusal.name,
						Reason:   refusal.reason,
						Cause:    refusal.cause,
					})
				} else {
					skippedPaths = append(skippedPaths, refusal.name)
				}
				continue
			}
			// Anything else is an infrastructure failure for THIS file (could not open it,
			// could not create a temp file). Still per-file: record it and carry on, so one
			// failure cannot hide findings in the others.
			incompleteFiles = append(incompleteFiles, parallel.FileDiagnostic{
				FilePath: displayName,
				Reason:   "could not be scanned",
				// Everything reaching here failed to open or failed to get a temp file, so nothing
				// about the content is known. Stated rather than left blank: blank would send this
				// through a prose classifier whose default is "coverage cut short", which claims the
				// file was PARTLY scanned when it was not scanned at all.
				Cause: coverage.CauseUnreadable,
			})
			continue
		}
		allMatches = append(allMatches, matches...)
		suppressedMatches = append(suppressedMatches, suppressed...)
		suppressedCount += suppCount
		incompleteFiles = append(incompleteFiles, incomplete...)
	}

	// Use CLI's JSON formatter with CLI's confidence parsing.
	//
	// The web UI does redaction CLIENT-SIDE: this /scan response is delivered to
	// the operator's own browser, which stores the real value, displays a
	// "🔒 [HIDDEN]" placeholder, and reveals it only on click. It also recomputes
	// the suppression hash from the real text + context (full_line/before/after),
	// which must match the scan-time hash. So this call MUST receive the real
	// data: ShowMatch:true defeats the formatter's deny-by-default redaction
	// (which is meant for file/stdout output, not the interactive UI), and
	// Verbose:true includes the context fields the hash depends on. The file
	// download path (/export) still honors the user's --show-match choice
	// server-side, so exported artifacts remain redacted by default.
	// A confidence value this parser does not recognise is refused, not ignored.
	//
	// `confidence` here is a user-supplied request parameter. Silently dropping an unrecognised token
	// produced a filter with every level false, so the response carried an EMPTY results array while
	// its own stats block reported findings — the UI would show a clean scan of a document that is not
	// clean. Refusing tells the caller which values exist instead (#683).
	confidenceFilter, err := core.ParseConfidenceLevels(confidence)
	if err != nil {
		ws.sendError(responseWriter, err.Error())
		return
	}

	// No SourceRoot, deliberately: by the time a formatter sees these matches their Filename
	// is already the sanitized name the operator UPLOADED, not the random temp path the scan
	// read (runFullCLIScan rewrites it, so suppression hashes keep matching the upload
	// identity). A relative path is what every machine format wants and
	// formatters.RelativeToRoot returns one untouched, consulting no root — so naming the
	// temp directory as the root would change no output byte while implying the temp path
	// still reaches a report. TestWebReportPathsAreTheUploadedName pins both halves.
	formatterOptions := formatters.FormatterOptions{
		ConfidenceLevel: confidenceFilter,
		Verbose:         true, // Include context fields (needed for suppression creation)
		ShowMatch:       true, // Deliver real data to the browser; UI redacts client-side
	}

	// Use CLI's exact JSON formatting
	jsonOutput, err := formatters.Export("json", allMatches, suppressedMatches, formatterOptions)
	if err != nil {
		ws.sendError(responseWriter, fmt.Sprintf("Failed to format results: %v", err))
		return
	}

	// Parse the CLI JSON output - handle both array and object formats
	var cliResponse formatterShared.JSONResponse

	// First try to unmarshal as JSONResponse object
	if err := json.Unmarshal([]byte(jsonOutput), &cliResponse); err != nil {
		// If that fails, try as array (empty results case)
		var resultsArray []formatterShared.JSONMatch
		if err2 := json.Unmarshal([]byte(jsonOutput), &resultsArray); err2 != nil {
			ws.sendError(responseWriter, fmt.Sprintf("Failed to parse CLI output: %v", err))
			return
		}
		// Convert array to JSONResponse format
		cliResponse = formatterShared.JSONResponse{
			Results:    resultsArray,
			Suppressed: suppressedMatches,
		}
	}

	// Surface degraded coverage (v2 Phase 4): if any uploaded file's validator
	// coverage was cut short, the results may be missing findings — flag it so the
	// UI can warn rather than present a partial scan as clean. omitempty keeps a
	// complete scan's JSON byte-identical to before.
	incompleteReason := summarizeIncompleteFiles(incompleteFiles, len(files))

	scope, disabledTypes, configWarnings := ws.webScanScope(cfg, checks, confidenceFilter)
	stats := webScanStats(len(files), allMatches, suppressedCount, incompleteFiles, skippedPaths, confidenceFilter)
	stats.DisabledDetectionTypes = disabledTypes
	stats.ConfigWarnings = configWarnings
	stats.Duration = time.Since(scanStart).Seconds()

	// Keep this scan's result for /export (#923), as detector values: the export formats exactly these.
	session, err := scanSession(responseWriter, request)
	if err != nil {
		ws.sendErrorWithStatus(responseWriter, "Failed to start a scan session", http.StatusInternalServerError)
		return
	}
	scanID, err := ws.scans.put(session, &storedScan{
		matches:    allMatches,
		settings:   confidence + "|" + checks,
		confidence: confidenceFilter,
		scope:      scope,
		stats:      stats,
	})
	if err != nil {
		ws.sendErrorWithStatus(responseWriter, "Failed to keep the scan result", http.StatusInternalServerError)
		return
	}

	// Return the exact CLI structure wrapped in success response
	responseWriter.Header().Set("Content-Type", "application/json")
	json.NewEncoder(responseWriter).Encode(ScanResponse{
		Success:          true,
		Results:          cliResponse.Results,
		Suppressed:       cliResponse.Suppressed,
		Incomplete:       len(incompleteFiles) > 0,
		IncompleteReason: incompleteReason,
		NotExamined:      notExaminedFrom(incompleteFiles),
		ScanID:           scanID,
		Scan:             scope,
	})
}

// reasonWithoutTempPath rewrites the server's upload temp path out of a coverage-loss reason,
// replacing it with the name the operator uploaded.
//
// The FilePath field of the diagnostic was already the display name, but the REASON text is
// built deeper down by whichever extractor produced it, and those producers embed the path they
// were given. On the CLI that is the operator's own file and naming it is the point; here it is
// the server's temp file, so the operator saw
//
//	/var/folders/fs/nx3gj.../T/ferret_upload_1787253078_0_1151739760.docx: Text Extractor: …
//
// which tells them nothing about their own document and discloses the server's filesystem layout
// and upload naming scheme. Both the full path and its base name are replaced, because some
// producers pass filepath.Base.
func (ws *WebServer) reasonWithoutTempPath(reason, tempPath, originalFilename string) string {
	safe := ws.sanitizeFilenameForDisplay(originalFilename)
	if tempPath != "" {
		reason = strings.ReplaceAll(reason, tempPath, safe)
		if base := filepath.Base(tempPath); base != "" && base != "." {
			reason = strings.ReplaceAll(reason, base, safe)
		}
	}
	return reason
}

// maxJSONRequestBytes bounds every JSON request body this server decodes.
//
// The endpoints that use it accept small objects — a rule id, a suppression hash, a reason
// string, one finding's fields, a list of formats — so 1MB is several orders of magnitude more
// than any legitimate request and exists only to stop an unbounded one. The file-upload path has
// its own, much larger bound: router.MaxFileSize.
const maxJSONRequestBytes = 1 << 20 // 1MB

// uploadRefusal is a condition that applies to ONE uploaded file, carried as an error so the
// existing call chain can return it, but handled by handleScan as a per-file outcome rather
// than a request failure.
//
// The distinction it carries is the one router.CanProcessType exists to make, and the same one
// discovery applies on the CLI side:
//
//   - coverageGap true  — the tool could have found something and did not (too large,
//     unreadable). That is lost coverage and must be disclosed.
//   - coverageGap false — nothing was ever possible from this file (an unsupported type). That
//     is a benign skip, and the CLI stays silent about it.
//
// Either way it must not abort the batch: see handleScan.
type uploadRefusal struct {
	name   string
	reason string

	// cause is the coarse classification, stated where the refusal happens.
	//
	// coverageGap above answers "must this be disclosed at all"; cause answers "as what". Without it
	// the UI had a bool and a prose string where the CLI had six causes, so the two surfaces described
	// the same upload differently (#417).
	cause       coverage.Cause
	coverageGap bool
}

func (e *uploadRefusal) Error() string { return e.name + ": " + e.reason }

// summarizeIncompleteFiles builds a short, payload-free explanation of degraded
// coverage for the scan response, or "" when coverage was complete. It names the
// single offending file, or counts them when several were incomplete.
func summarizeIncompleteFiles(incompleteFiles []parallel.FileDiagnostic, totalFiles int) string {
	switch len(incompleteFiles) {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf("coverage incomplete for %s: %s — findings may be missing",
			incompleteFiles[0].FilePath, incompleteFiles[0].Reason)
	default:
		return fmt.Sprintf("coverage incomplete for %d of %d files — findings may be missing",
			len(incompleteFiles), totalFiles)
	}
}

// processUploadedFileWithCLILogic handles user file uploads using full CLI scanning logic.
// ctx is the request's: a client that disconnects, or a server timeout, cuts the scan short
// rather than leaving it running for nobody (#770).
func (ws *WebServer) processUploadedFileWithCLILogic(ctx context.Context, uploadedFile *multipart.FileHeader, fileIndex int, confidence, checks string, verbose, recursive bool, displayName string) ([]detector.Match, []detector.SuppressedMatch, int, []parallel.FileDiagnostic, error) {
	if displayName == "" {
		displayName = uploadedFile.Filename
	}

	// Open uploaded file
	file, err := uploadedFile.Open()
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("failed to open file %s: %v", displayName, err)
	}
	defer file.Close()

	// Create secure temp file with proper extension using platform-aware temp directory
	tempDir := paths.GetTempDir()
	tempFile, err := os.CreateTemp(tempDir, fmt.Sprintf("ferret_upload_%d_%d_*.%s", time.Now().Unix(), fileIndex, ws.getFileExtension(uploadedFile.Filename)))
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("failed to create temporary file in %s: %v", tempDir, err)
	}
	defer os.Remove(tempFile.Name())
	defer tempFile.Close()

	// Copy the upload to the temp file, REFUSING anything over the limit rather than
	// truncating it.
	//
	// io.LimitReader + io.Copy returns no error when the limit is reached — it simply stops,
	// and the caller cannot tell a complete copy from a truncated one. So a 150MB upload was
	// silently cut to 100MB, scanned, and reported as `success: true` with whatever the first
	// 100MB happened to contain: measured, an SSN at the 110MB mark produced zero findings and
	// no warning of any kind (#415). The CLI refuses the same file and discloses it as
	// `file too large to scan` at exit 3, so the two surfaces disagreed about one input, and
	// the web UI's answer was the dangerous one.
	//
	// Reading ONE byte past the limit is what makes the difference detectable: if the copy
	// reaches maxFileSize+1 the input was larger than we may scan.
	//
	// Deliberately the FLAT ceiling and not router.MaxSizeForPath, which admits a video
	// container up to 500MB on the CLI path (#410). The two surfaces differ because their
	// costs differ: the CLI reads a file the operator already has on disk, and for a video
	// that read is bounded and seeking, so admitting 500MB costs no new resource. This path
	// MATERIALIZES the bytes — it copies the upload into a temp file before anything reads
	// it — so the same allowance would let one unauthenticated request write 500MB of temp
	// disk, chosen by an attacker-supplied filename, and the server binds to a port that
	// --bind can expose beyond loopback.
	//
	// The divergence is safe in the direction that matters: this path refuses MORE than the
	// CLI, and it discloses the refusal as a coverage gap (oversizeRefusal below), so a
	// large video is reported as not examined rather than silently truncated. That is the
	// opposite of #415, where this path was the permissive one and quietly scanned a
	// fragment. Raising it would mean bounding attacker-supplied bytes by an
	// attacker-supplied name, so it needs a compensating control — an upload quota or a
	// streaming scan that never lands the file — not just a bigger number here.
	limitedReader := io.LimitReader(file, router.MaxFileSize+1)
	written, err := io.Copy(tempFile, limitedReader)
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("failed to copy file content: %v", err)
	}
	if written > router.MaxFileSize {
		// Named by displayName, never by the temp path — see the note in handleScan.
		return nil, nil, 0, nil, oversizeRefusal(displayName)
	}

	// Normalize the temporary file path for the current platform
	normalizedTempPath := paths.NormalizePath(tempFile.Name())

	// Classify a refusal HERE, where the path is known, rather than letting core.ScanFile
	// collapse every reason into one string.
	//
	// core.ScanFile discards the router's reason (`canProcess, _ :=`, scanner.go:147) and
	// returns "file type not supported for processing: <temp path>" for an unsupported type, an
	// oversize file, an unreadable one and a device node alike. handleScan then treated that as
	// a request failure, so ONE unsupported file in a batch discarded every other file's
	// findings (#416). Asking the router directly gives back the distinction the CLI relies on.
	if canProcess, reason := router.NewFileRouter(false).CanProcessFile(normalizedTempPath, true); !canProcess {
		return nil, nil, 0, nil, routerRefusal(displayName, reason,
			router.CanProcessType(normalizedTempPath, true))
	}

	// Run full CLI scanning logic on this file with original filename
	return ws.runFullCLIScan(ctx, normalizedTempPath, displayName, confidence, checks, verbose, recursive)
}

// runFullCLIScan executes the full CLI scanning logic with configuration and
// suppression support. The returned []parallel.FileDiagnostic is non-empty when
// this file's validator coverage was cut short (v2 Phase 4 incomplete signal),
// so the caller can surface degraded coverage to the operator.
func (ws *WebServer) runFullCLIScan(ctx context.Context, filePath, originalFilename, confidence, checks string, verbose, recursive bool) ([]detector.Match, []detector.SuppressedMatch, int, []parallel.FileDiagnostic, error) {
	cfg := ws.loadConfiguration(ws.configPath)

	var checksSlice []string
	if checks != "" && checks != "all" {
		checksSlice = strings.Split(checks, ",")
	}

	suppressionManager, err := ws.initializeSuppressionManager(ws.suppressionsPath)
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("failed to initialize suppression manager: %v", err)
	}

	// Scan without applying suppressions — the filename on each match is the
	// random temp path, but suppression hashes were created against the
	// original upload filename. We rename below and then apply suppressions
	// ourselves so the hashes match.
	// Preprocessors default ON (the web UI's whole point is dropping documents in),
	// but an explicit `enable_preprocessors: false` in the config is now honored
	// rather than silently overridden.
	enablePreprocessors := true
	if cfg != nil {
		enablePreprocessors = cfg.Defaults.EnablePreprocessors
	}
	if ws.profile != nil {
		enablePreprocessors = ws.profile.EnablePreprocessors
	}

	scanConfig := core.ScanConfig{
		FilePath:            filePath,
		Checks:              checksSlice,
		Debug:               ws.opts.Debug, // --debug: the observer writes to this process's stderr (LogWriter nil)
		Verbose:             verbose,
		Recursive:           recursive,
		EnablePreprocessors: enablePreprocessors,
		EnableRedaction:     false,
		Config:              cfg,
		Profile:             ws.profile,
		SuppressionManager:  nil,
		ValidatorBudgets:    ws.opts.ValidatorBudgets,
	}
	if ws.opts.DisableIPTypes != nil {
		scanConfig.ValidatorOverrides = &core.ValidatorOverrides{DisabledIPTypes: ws.opts.DisableIPTypes}
	}

	result, err := core.ScanFileCtx(ctx, scanConfig)
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("scanning failed: %v", err)
	}

	// Capture the v2 Phase 4 incomplete-coverage signal, keyed by the display
	// filename (rewritten below for matches; here we use the original name the
	// operator uploaded). Non-empty only when this file's coverage was cut short.
	var incomplete []parallel.FileDiagnostic
	if result.Incomplete {
		// The CAUSE comes from result.NotExamined, not from re-reading the prose line.
		//
		// This used to build the diagnostic from IncompleteReason alone, so the typed cause the scan
		// had just determined was thrown away and the UI received English it could not classify.
		// Measured before the fix: an upload of a .docx that is not a ZIP arrived with
		// detail="cannot parse: …" and cause="" — the right answer was sitting in the string, past
		// the point anything could use it.
		//
		// Only this file's records are consulted: ScanFile was called for one upload, so anything in
		// the list belongs to it. The first stated cause wins, and several records disagreeing is the
		// mixed case coverage.Reduce exists for.
		cause := coverage.Reduce(causesOf(result.NotExamined))
		incomplete = []parallel.FileDiagnostic{{
			FilePath: ws.sanitizeFilenameForDisplay(originalFilename),
			Reason:   ws.reasonWithoutTempPath(result.IncompleteReason, filePath, originalFilename),
			Cause:    cause,
		}}
	}

	// Rewrite each match's filename to the original upload name so hashes
	// computed against the upload identity (rather than the temp path) match
	// any existing suppression rules.
	//
	// The RAW name, not sanitizeFilenameForDisplay's copy. The hash folds in the file's basename, and
	// the display copy strips < > " ' & and control characters, so a file named q&a.txt was hashed as
	// qa.txt: a rule the CLI generated for it suppressed 0 of 2 findings here, and a rule created here
	// suppressed 0 of 2 on the CLI (#866). Stripping is for display, and the browser already escapes
	// every filename it renders (escapeHtml / escapeAttr in app.js), so the raw name is what the
	// matches carry; the diagnostics above keep the display copy.
	//
	// A finding inside an embedded attachment keeps its member: the preprocessor names it
	// "<temp file> -> <member>", and uploadMatchName swaps only the temp file for the upload (#924).
	for i := range result.Matches {
		result.Matches[i].Filename = uploadMatchName(result.Matches[i].Filename, filePath, originalFilename)
		// Metadata carries paths too, and renaming only Filename left them behind: a .docx
		// whose finding came from its properties shipped
		// metadata.original_file = "/var/folders/…/T/ferret_upload_…docx" straight to the
		// browser. Same reasoning as reasonWithoutTempPath — the operator's own name is the
		// only path that means anything here, and the temp path discloses the server's layout.
		for k, v := range result.Matches[i].Metadata {
			if str, ok := v.(string); ok {
				if rewritten := ws.reasonWithoutTempPath(str, filePath, originalFilename); rewritten != str {
					result.Matches[i].Metadata[k] = rewritten
				}
			}
		}
	}

	// Annotate findings with an advisory explanation now that filenames are
	// stable (the drafted suppression reason references the filename). This is
	// always on for the web UI: it powers the "Add Suppression" reason
	// prefill, is fully offline, and writes only Match.Metadata. The current
	// suppression hash reads neither Metadata nor Confidence (identityParts in
	// internal/suppressions; only the legacy formulas v1 and v4 fold
	// Confidence in), so the hashes computed below are unaffected.
	explain.Annotate(result.Matches, explain.NewSignalSynthesizer())

	// Apply suppressions now that filenames are stable.
	var unsuppressed []detector.Match
	var suppressed []detector.SuppressedMatch
	for _, match := range result.Matches {
		if isSuppressed, rule := suppressedUnderUploadName(suppressionManager, match, originalFilename); isSuppressed {
			suppressed = append(suppressed, detector.SuppressedMatch{
				Match:        match,
				SuppressedBy: rule.ID,
				RuleReason:   rule.Reason,
				ExpiresAt:    rule.ExpiresAt,
			})
		} else {
			unsuppressed = append(unsuppressed, match)
		}
	}

	return unsuppressed, suppressed, len(suppressed), incomplete, nil
}

// handleExport formats scans the server ran, named by the scan_id each /scan returned (#923).
//
// It used to rebuild detector.Match from findings the browser posted back. That wire shape drops the
// explanation, the context keywords and the typed metadata, so the export differed from the CLI's
// report of the same findings; and the whole result set had to fit the 1 MiB JSON cap, so 782
// findings answered HTTP 400. Now the request carries ids, the cap holds, and the formatter receives
// exactly the matches and confidence filter the scan produced: the body is
// formatters.Export of that scan, as the CLI renders it. It also carries the scan's own scope block
// and stats, which /scan kept beside the matches (#904): the scope of the first scan (the scans share
// settings, checked below) and the stats of all of them added.
//
// A request still carrying "results" is refused with a message saying what to send: formatting
// caller-supplied findings is the lossy path this replaced. Nothing here logs a matched value.
func (ws *WebServer) handleExport(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != "POST" {
		http.Error(responseWriter, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var exportRequest struct {
		Format    string          `json:"format"`
		ScanIDs   []string        `json:"scan_ids"`
		Results   json.RawMessage `json:"results"`
		ShowMatch bool            `json:"show_match"`
		Verbose   bool            `json:"verbose"`
	}

	// Bounded for the same reason as the suppression endpoints — see maxJSONRequestBytes. The request
	// carries ids, never findings, so the bound is far above any legitimate body.
	if err := json.NewDecoder(http.MaxBytesReader(responseWriter, request.Body, maxJSONRequestBytes)).Decode(&exportRequest); err != nil {
		ws.sendError(responseWriter, "Invalid JSON in request body")
		return
	}

	if exportRequest.Format == "" {
		ws.sendError(responseWriter, "Format is required")
		return
	}
	formatter, exists := formatters.Get(exportRequest.Format)
	if !exists {
		availableFormats := formatters.List()
		ws.sendError(responseWriter, fmt.Sprintf("Unsupported format '%s'. Available formats: %s",
			exportRequest.Format, strings.Join(availableFormats, ", ")))
		return
	}

	if len(exportRequest.ScanIDs) == 0 {
		if len(exportRequest.Results) > 0 {
			ws.sendError(responseWriter, "/export no longer takes results: send scan_ids, the scan_id of each /scan to export")
			return
		}
		ws.sendError(responseWriter, "scan_ids is required: the scan_id of each /scan to export")
		return
	}
	for _, id := range exportRequest.ScanIDs {
		if !validToken(id) {
			ws.sendError(responseWriter, "scan_ids holds a value that is not a scan id")
			return
		}
	}

	scans, ok := ws.scans.get(existingScanSession(request), exportRequest.ScanIDs)
	if !ok {
		// The id is not echoed: it is caller-supplied text, and the message is enough to act on.
		ws.sendErrorWithStatus(responseWriter,
			"Scan result not found: it expired, was evicted, or belongs to another session. Scan again, then export.",
			http.StatusNotFound)
		return
	}

	// One report has one confidence filter and one scope, so scans run with different settings are
	// not merged into one.
	var matches []detector.Match
	stats := scans[0].stats
	for i, s := range scans {
		if s.settings != scans[0].settings {
			ws.sendError(responseWriter, "scan_ids name scans run with different confidence or checks; export them separately")
			return
		}
		matches = append(matches, s.matches...)
		if i > 0 {
			stats = addScanStats(stats, s.stats)
		}
	}

	// No SourceRoot, as in handleScan: every Filename is already the uploaded name. See
	// TestWebReportPathsAreTheUploadedName.
	formatterOptions := formatters.FormatterOptions{
		ConfidenceLevel: scans[0].confidence,
		Verbose:         exportRequest.Verbose,
		NoColor:         true, // Always disable color for exports
		ShowMatch:       exportRequest.ShowMatch,
		Scan:            scans[0].scope,
		Stats:           &stats,
	}

	// No suppressed findings, as before and as the CLI without --show-suppressed: the UI lists them
	// apart and has no switch to export them.
	output, err := formatter.Format(matches, []detector.SuppressedMatch{}, formatterOptions)
	if err != nil {
		ws.sendError(responseWriter, fmt.Sprintf("Failed to format results: %v", err))
		return
	}

	formatInfo := formatters.GetFormatInfo(exportRequest.Format)
	contentType := formatInfo.MimeType
	fileExtension := formatInfo.Extension

	timestamp := time.Now().Format("20060102-150405")
	filename := fmt.Sprintf("ferret-scan-results-%s%s", timestamp, fileExtension)

	responseWriter.Header().Set("Content-Type", contentType)
	responseWriter.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
	responseWriter.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	responseWriter.Header().Set("Pragma", "no-cache")
	responseWriter.Header().Set("Expires", "0")

	responseWriter.WriteHeader(http.StatusOK)
	responseWriter.Write([]byte(output))
}

// Utility functions

// getFileExtension extracts file extension from filename with sanitization
func (ws *WebServer) getFileExtension(filename string) string {
	if ext := filepath.Ext(filename); ext != "" {
		// Sanitize extension to prevent directory traversal or injection
		safeExt := sanitizeUserInput(strings.TrimPrefix(ext, "."), 10)
		// Only allow alphanumeric extensions
		if safeExt != "" && isAlphanumeric(safeExt) {
			return safeExt
		}
	}
	return "tmp"
}

// isAlphanumeric checks if string contains only alphanumeric characters
func isAlphanumeric(s string) bool {
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// sendError sends an error response with enhanced error information
func (ws *WebServer) sendError(responseWriter http.ResponseWriter, message string) {
	ws.sendErrorWithStatus(responseWriter, message, http.StatusBadRequest)
}

// sendErrorWithStatus sends an error response with a specific HTTP status code
func (ws *WebServer) sendErrorWithStatus(responseWriter http.ResponseWriter, message string, statusCode int) {
	// Add troubleshooting information for common errors
	enhancedMessage := ws.enhanceErrorMessage(message, statusCode)

	responseWriter.Header().Set("Content-Type", "application/json")
	responseWriter.WriteHeader(statusCode)
	json.NewEncoder(responseWriter).Encode(ScanResponse{
		Success: false,
		Error:   enhancedMessage,
	})
}

// enhanceErrorMessage adds troubleshooting information to error messages
func (ws *WebServer) enhanceErrorMessage(message string, statusCode int) string {
	// Add context-specific troubleshooting tips
	switch {
	case strings.Contains(message, "Failed to parse form data"):
		return message + "\nTroubleshooting: Ensure you're uploading files using multipart/form-data with 'files' field name"
	case strings.Contains(message, "No files uploaded"):
		return message + "\nTroubleshooting: Select one or more files before clicking 'Scan Files'"
	case strings.Contains(message, "file type not supported"):
		return message + "\nTroubleshooting: Check the supported file types list in the web interface help section"
	case strings.Contains(message, "Failed to initialize suppression manager"):
		return message + "\nTroubleshooting: Check file permissions for .ferret-scan-suppressions.yaml"
	case strings.Contains(message, "scanning failed"):
		return message + "\nTroubleshooting: Ensure the uploaded file is not corrupted and is a supported format"
	case statusCode == http.StatusInternalServerError:
		return message + "\nTroubleshooting: Check server logs for detailed error information"
	case statusCode == http.StatusNotFound:
		return message + "\nTroubleshooting: Verify the requested resource path is correct"
	default:
		return message
	}
}

// sanitizeUserInput removes dangerous characters from user input for safe output
func sanitizeUserInput(input string, maxLength int) string {
	// Remove control characters, null bytes, and other dangerous characters
	sanitized := strings.Map(func(r rune) rune {
		// Remove control characters (0-31, 127)
		if r < 32 || r == 127 {
			return -1
		}
		// Remove other potentially dangerous characters
		switch r {
		case '<', '>', '"', '\'', '&':
			return -1 // Remove HTML/XML special characters
		}
		return r
	}, input)

	// Limit length to prevent response bloat
	if len(sanitized) > maxLength {
		sanitized = sanitized[:maxLength] + "..."
	}

	return sanitized
}

// sanitizeFilenameForDisplay sanitizes a filename for safe display in web UI with Windows path handling
func (ws *WebServer) sanitizeFilenameForDisplay(filename string) string {
	// First normalize the path for the current platform
	normalized := paths.NormalizePath(filename)

	// Handle Windows-specific path sanitization
	if platform.IsWindows() {
		// Convert backslashes to forward slashes for consistent web display
		normalized = strings.ReplaceAll(normalized, "\\", "/")

		// Handle Windows drive letters (C: -> C:/)
		if paths.HasDriveLetter(normalized) && len(normalized) >= 2 && normalized[1] == ':' {
			if len(normalized) == 2 || (len(normalized) > 2 && normalized[2] != '/') {
				normalized = normalized[:2] + "/" + normalized[2:]
			}
		}

		// Handle UNC paths (\\server\share -> //server/share)
		if strings.HasPrefix(filename, "\\\\") {
			normalized = "//" + strings.TrimPrefix(normalized, "//")
		}
	}

	// Apply general sanitization with increased length limit for paths
	return sanitizeUserInput(normalized, 500)
}

// loadConfiguration returns the config validated and cached at Start(). The
// configFile parameter is unused — kept for callsite compatibility — because
// the path is already resolved on the WebServer struct. Per-request reloads
// were intentionally removed: re-parsing YAML on every /scan request was
// both slow and reintroduced the silent-fallback bug class. To pick up a
// config change, restart the server.
func (ws *WebServer) loadConfiguration(_ string) *config.Config {
	if ws.cachedConfig != nil {
		return ws.cachedConfig
	}
	// Defensive fallback: if Start() was bypassed (e.g. tests that exercise
	// handlers directly), do a one-shot best-effort load. Production code
	// always goes through Start() and hits the cache.
	return config.LoadConfigOrDefault(ws.configPath)
}

// initializeSuppressionManager returns the cached suppression manager,
// reloading from disk only when the underlying file's mtime changes (or
// the file appears/disappears). Previously every HTTP handler built a
// fresh manager — re-parsing the YAML on every request, which dominated
// /scan and /suppressions latency for any non-trivial rules file.
//
// The suppressionFile parameter is preserved for compatibility but the
// cache always uses ws.suppressionsPath. Callers all pass that anyway.
func (ws *WebServer) initializeSuppressionManager(suppressionFile string) (*suppressions.SuppressionManager, error) {
	// Resolve the path the cache is keyed against. If a non-empty path was
	// passed and it differs from ws.suppressionsPath, build a one-off
	// manager rather than poisoning the cache. (No production caller does
	// this today, but it preserves the original API contract.)
	cachePath := ws.suppressionsPath
	if suppressionFile != "" && suppressionFile != cachePath {
		return suppressions.NewSuppressionManager(suppressionFile), nil
	}

	// Stat the file once to learn the current mtime / existence state.
	var (
		curMtime  time.Time
		curExists bool
	)
	if cachePath != "" {
		if info, err := os.Stat(cachePath); err == nil {
			curMtime = info.ModTime()
			curExists = true
		}
	}

	// Fast path: hold the read lock if the cached state matches what we
	// just observed on disk.
	ws.suppCacheMu.RLock()
	if ws.suppCacheMgr != nil &&
		ws.suppCacheExists == curExists &&
		ws.suppCacheMtime.Equal(curMtime) {
		mgr := ws.suppCacheMgr
		ws.suppCacheMu.RUnlock()
		return mgr, nil
	}
	ws.suppCacheMu.RUnlock()

	// Slow path: rebuild. Re-check under the write lock in case another
	// goroutine refreshed concurrently.
	ws.suppCacheMu.Lock()
	defer ws.suppCacheMu.Unlock()
	if ws.suppCacheMgr != nil &&
		ws.suppCacheExists == curExists &&
		ws.suppCacheMtime.Equal(curMtime) {
		return ws.suppCacheMgr, nil
	}
	ws.suppCacheMgr = suppressions.NewSuppressionManager(cachePath)
	ws.suppCacheExists = curExists
	ws.suppCacheMtime = curMtime
	return ws.suppCacheMgr, nil
}

// Suppression management endpoints — delegate to CLI suppression system.
//
// Each handler is a thin adapter on top of suppressionEndpoint, which
// handles method validation, JSON decoding into a typed request struct,
// suppression-manager acquisition, and JSON response encoding. Previously
// each of the 12 handlers re-implemented all of this inline (~25 lines
// each); now they're 5–10.

// suppressionRequest is the shape of every JSON body that reaches a
// suppression endpoint. Optional fields stay zero-valued for endpoints
// that don't need them — the alternative (a typed struct per endpoint)
// adds 11 small types for negligible safety improvement, since we
// already validate the required fields per-handler.
type suppressionRequest struct {
	ID          string           `json:"id"`
	Hash        string           `json:"hash"`
	Reason      string           `json:"reason"`
	CreatedBy   string           `json:"created_by"`
	Enabled     bool             `json:"enabled"`
	IDs         []string         `json:"ids"`
	Findings    []map[string]any `json:"findings"`
	FindingData map[string]any   `json:"finding_data"`
	// ExpiresAt is absent, null or an RFC 3339 time, and each endpoint says what absent means: edit
	// keeps the rule's expiry, create and bulk-update-expiration give none.
	ExpiresAt optionalTime `json:"expires_at"`
	// Rules are whole rules to put back, for the undo of a delete (bulk-create).
	Rules []restoredRule `json:"rules"`
}

// suppressionEndpoint wraps a handler with shared boilerplate: method
// check, optional JSON decode (only for POST), suppression manager
// resolution, and response encoding. The handler returns the response
// payload and an optional error; non-nil errors become 400 responses.
//
// `decode` controls whether the request body should be parsed into a
// suppressionRequest. GET endpoints that don't accept a body pass false.
func (ws *WebServer) suppressionEndpoint(method string, decode bool,
	fn func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req suppressionRequest
		if decode {
			// Bound the body. Decoding straight from r.Body reads as much as the client sends,
			// so a single POST could drive allocation without limit (#380). Every request this
			// endpoint family accepts is a small object — an id, a hash, a reason, one
			// finding's fields — so the cap is generous by orders of magnitude and only ever
			// rejects abuse. http.MaxBytesReader is the right tool rather than io.LimitReader:
			// it returns an ERROR at the limit instead of a silent short read, which is the
			// same distinction #415 turned on.
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONRequestBytes)).Decode(&req); err != nil {
				ws.sendError(w, "Invalid JSON in request body")
				return
			}
		}

		mgr, err := ws.initializeSuppressionManager(ws.suppressionsPath)
		if err != nil {
			ws.sendError(w, fmt.Sprintf("Failed to initialize suppression manager: %v", err))
			return
		}

		payload, err := fn(req, mgr)
		if err != nil {
			var se *statusError
			if errors.As(err, &se) {
				ws.sendErrorWithStatus(w, se.msg, se.status)
				return
			}
			ws.sendError(w, err.Error())
			return
		}
		ws.respondJSON(w, payload)
	}
}

// suppressionMutation is suppressionEndpoint for a POST that writes the suppression file. While the
// file exists but could not be read or parsed, the manager holds the empty fallback rather than the
// file, so the request is refused with 409 Conflict and the manager's refusal text, before the handler
// runs, and the file stays byte-identical. A create used to write the fallback plus the new rule over
// the operator's file, and an enable on the empty list reported success (#880).
func (ws *WebServer) suppressionMutation(
	fn func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error),
) http.HandlerFunc {
	return ws.suppressionEndpoint("POST", true, func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if err := mgr.LoadError(); err != nil {
			return nil, &statusError{status: http.StatusConflict, msg: err.Error()}
		}
		return fn(req, mgr)
	})
}

// respondJSON writes payload as the JSON response body with Content-Type set.
func (ws *WebServer) respondJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

// successMessage is a small helper for endpoints whose response body is
// just {"success": true, "message": "…"}.
func successMessage(msg string) map[string]any {
	return map[string]any{"success": true, "message": msg}
}

// handleSuppressions lists all suppression rules (GET /suppressions).
func (ws *WebServer) handleSuppressions(w http.ResponseWriter, r *http.Request) {
	ws.suppressionEndpoint("GET", false, func(_ suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		return map[string]any{"success": true, "rules": mgr.ListSuppressions()}, nil
	})(w, r)
}

// handleSuppressionsCreate creates a new suppression rule (POST /suppressions/create).
//
// expires_at is honoured: absent or null means the rule does not expire, an RFC 3339 time sets the
// expiry, anything else is a 400. It used to be ignored, so the add dialog's one-week default — which
// #696 had removed everywhere else — reached the request and was dropped on the floor.
func (ws *WebServer) handleSuppressionsCreate(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if req.ExpiresAt.Err != nil {
			return nil, badRequest(req.ExpiresAt.Err)
		}
		if err := mgr.CreateSuppressionFromFindingWithExpiration(req.Hash, req.Reason, req.FindingData, req.ExpiresAt.Value); err != nil {
			//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
			return nil, fmt.Errorf("Failed to create suppression rule: %v", err)
		}
		return successMessage("Suppression rule created successfully"), nil
	})(w, r)
}

// handleSuppressionsEdit edits an existing suppression rule (POST /suppressions/edit).
//
// expires_at is three-way: absent keeps the rule's expiry, null clears it, an RFC 3339 time sets it,
// and anything else is a 400 that leaves the file untouched. The handler used to pass nil whatever the
// request said, so every edit — including one that only changed the reason, and the undo of an edit —
// made the rule permanent (#866).
func (ws *WebServer) handleSuppressionsEdit(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if req.ExpiresAt.Err != nil {
			return nil, badRequest(req.ExpiresAt.Err)
		}
		if err := requireUniqueIDs(mgr, req.ID); err != nil {
			return nil, err
		}
		var expiry *time.Time
		if existing, ok := ruleWithID(mgr, req.ID); ok {
			expiry = existing.ExpiresAt
		}
		if req.ExpiresAt.Set {
			expiry = req.ExpiresAt.Value
		}
		if err := mgr.EditSuppression(req.ID, req.Reason, req.CreatedBy, req.Enabled, expiry); err != nil {
			//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
			return nil, fmt.Errorf("Failed to edit suppression rule: %v", err)
		}
		return successMessage("Suppression rule updated successfully"), nil
	})(w, r)
}

// handleSuppressionsRemove removes a suppression rule (POST /suppressions/remove).
func (ws *WebServer) handleSuppressionsRemove(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if err := requireUniqueIDs(mgr, req.ID); err != nil {
			return nil, err
		}
		if err := mgr.RemoveSuppression(req.ID); err != nil {
			//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
			return nil, fmt.Errorf("Failed to remove suppression rule: %v", err)
		}
		return successMessage("Suppression rule removed successfully"), nil
	})(w, r)
}

// handleSuppressionsEnable enables a suppression rule (POST /suppressions/enable).
func (ws *WebServer) handleSuppressionsEnable(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if err := requireUniqueIDs(mgr, req.ID); err != nil {
			return nil, err
		}
		// Look up the existing rule so we preserve its reason/createdBy/expiry
		// when flipping enabled→true.
		for _, rule := range mgr.ListSuppressions() {
			if rule.ID == req.ID {
				if err := mgr.EditSuppression(req.ID, rule.Reason, rule.CreatedBy, true, rule.ExpiresAt); err != nil {
					//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
					return nil, fmt.Errorf("Failed to enable suppression rule: %v", err)
				}
				break
			}
		}
		return successMessage("Suppression rule enabled successfully"), nil
	})(w, r)
}

// handleSuppressionsDisable disables a suppression rule (POST /suppressions/disable).
func (ws *WebServer) handleSuppressionsDisable(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if err := requireUniqueIDs(mgr, req.ID); err != nil {
			return nil, err
		}
		if err := mgr.DisableSuppressionByID(req.ID); err != nil {
			//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
			return nil, fmt.Errorf("Failed to disable suppression rule: %v", err)
		}
		return successMessage("Suppression rule disabled successfully"), nil
	})(w, r)
}

// handleSuppressionsBulkEnable enables multiple suppression rules (POST /suppressions/bulk-enable).
func (ws *WebServer) handleSuppressionsBulkEnable(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if err := requireUniqueIDs(mgr, req.IDs...); err != nil {
			return nil, err
		}
		rules := mgr.ListSuppressions()
		for _, id := range req.IDs {
			for _, rule := range rules {
				if rule.ID == id {
					if err := mgr.EditSuppression(id, rule.Reason, rule.CreatedBy, true, rule.ExpiresAt); err != nil {
						//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
						return nil, fmt.Errorf("Failed to enable suppression rule %s: %v", id, err)
					}
					break
				}
			}
		}
		return successMessage("Suppression rules enabled successfully"), nil
	})(w, r)
}

// handleSuppressionsBulkDisable disables multiple suppression rules (POST /suppressions/bulk-disable).
func (ws *WebServer) handleSuppressionsBulkDisable(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if err := requireUniqueIDs(mgr, req.IDs...); err != nil {
			return nil, err
		}
		for _, id := range req.IDs {
			if err := mgr.DisableSuppressionByID(id); err != nil {
				//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
				return nil, fmt.Errorf("Failed to disable suppression rule %s: %v", id, err)
			}
		}
		return successMessage("Suppression rules disabled successfully"), nil
	})(w, r)
}

// handleSuppressionsBulkDelete deletes multiple suppression rules (POST /suppressions/bulk-delete).
func (ws *WebServer) handleSuppressionsBulkDelete(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if err := requireUniqueIDs(mgr, req.IDs...); err != nil {
			return nil, err
		}
		for _, id := range req.IDs {
			if err := mgr.RemoveSuppression(id); err != nil {
				//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
				return nil, fmt.Errorf("Failed to delete suppression rule %s: %v", id, err)
			}
		}
		return successMessage("Suppression rules deleted successfully"), nil
	})(w, r)
}

// handleSuppressionsBulkUpdateExpiration updates the expiration on multiple
// suppression rules (POST /suppressions/bulk-update-expiration).
//
// Request body:
//
//	{ "ids": ["…"], "expires_at": "2026-06-01T00:00:00Z" }   // renew to date
//	{ "ids": ["…"], "expires_at": null }                     // make permanent
//	{ "ids": ["…"] }                                         // (omitted) same as null
//
// EditSuppression takes a *time.Time and writes whatever it receives, so
// nil clears ExpiresAt (permanent) and a concrete value renews it. We
// preserve each rule's Reason, CreatedBy, and Enabled state — only the
// expiration changes.
func (ws *WebServer) handleSuppressionsBulkUpdateExpiration(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		if len(req.IDs) == 0 {
			return nil, fmt.Errorf("no suppression IDs supplied")
		}
		if req.ExpiresAt.Err != nil {
			return nil, badRequest(req.ExpiresAt.Err)
		}
		if err := requireUniqueIDs(mgr, req.IDs...); err != nil {
			return nil, err
		}

		// Omitted and null both mean permanent here: that is this endpoint's documented contract.
		newExpiry := req.ExpiresAt.Value

		// Build a quick lookup so we preserve each rule's current fields.
		// ListSuppressions is cheap (already in memory) so one pass is fine
		// even for the bulk case.
		rules := mgr.ListSuppressions()
		byID := make(map[string]suppressions.SuppressionRule, len(rules))
		for _, rule := range rules {
			byID[rule.ID] = rule
		}

		for _, id := range req.IDs {
			rule, ok := byID[id]
			if !ok {
				return nil, fmt.Errorf("suppression rule not found: %s", id)
			}
			if err := mgr.EditSuppression(id, rule.Reason, rule.CreatedBy, rule.Enabled, newExpiry); err != nil {
				//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
				return nil, fmt.Errorf("Failed to update expiration for rule %s: %v", id, err)
			}
		}
		return successMessage("Suppression expirations updated successfully"), nil
	})(w, r)
}

// handleSuppressionsBulkCreate creates multiple suppression rules (POST /suppressions/bulk-create).
//
// Two bodies: {"rules": [...]} puts back whole rules (the undo of a delete, which must restore the
// rule as it was, not a new one), and {"findings": [...]} creates rules from findings. Either way the
// response counts what happened — {created, failed} — and success is false when nothing of a non-empty
// request was created. Failures used to be skipped silently and success reported regardless, so an
// undo-delete restored 0 rules while the UI said it had restored them (#866).
func (ws *WebServer) handleSuppressionsBulkCreate(w http.ResponseWriter, r *http.Request) {
	ws.suppressionMutation(func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		requested := len(req.Rules) + len(req.Findings)
		created := 0
		failed := []string{}

		if len(req.Rules) > 0 {
			items := make([]suppressions.RuleRestore, len(req.Rules))
			for i, rr := range req.Rules {
				items[i] = suppressions.RuleRestore{Rule: rr.SuppressionRule, Position: -1}
				if rr.Position != nil {
					items[i].Position = *rr.Position
				}
			}
			restored, refused, err := mgr.RestoreSuppressions(items)
			if err != nil {
				//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
				return nil, fmt.Errorf("Failed to restore suppression rules: %v", err)
			}
			created += restored
			failed = append(failed, refused...)
		}
		for _, finding := range req.Findings {
			hash, _ := finding["hash"].(string)
			if err := mgr.CreateSuppressionFromFinding(hash, req.Reason, finding); err != nil {
				failed = append(failed, err.Error())
				continue
			}
			created++
		}

		success := created > 0 || requested == 0
		message := fmt.Sprintf("Created %d of %d suppression rule(s)", created, requested)
		return map[string]any{"success": success, "message": message, "created": created, "failed": failed}, nil
	})(w, r)
}

// handleSuppressionsDownload downloads the suppression file (GET /suppressions/download).
// Doesn't use suppressionEndpoint because it returns the raw YAML, not JSON.
func (ws *WebServer) handleSuppressionsDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	mgr, err := ws.initializeSuppressionManager(ws.suppressionsPath)
	if err != nil {
		ws.sendError(w, fmt.Sprintf("Failed to initialize suppression manager: %v", err))
		return
	}

	cleanConfigPath := filepath.Clean(mgr.GetConfigPath())
	content, err := os.ReadFile(cleanConfigPath)
	if err != nil {
		ws.sendError(w, fmt.Sprintf("Failed to read suppression file: %v", err))
		return
	}

	w.Header().Set("Content-Type", "application/x-yaml")
	w.Header().Set("Content-Disposition", "attachment; filename=\".ferret-scan-suppressions.yaml\"")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

// handleSuppressionsCheckHash checks hash for a finding (POST /suppressions/check-hash).
func (ws *WebServer) handleSuppressionsCheckHash(w http.ResponseWriter, r *http.Request) {
	ws.suppressionEndpoint("POST", true, func(req suppressionRequest, mgr *suppressions.SuppressionManager) (any, error) {
		hash, err := mgr.GenerateFindingHashFromData(req.FindingData)
		if err != nil {
			//lint:ignore ST1005 the message is sent verbatim to the client in the HTTP error body (sendError); lowercasing it would change the response
			return nil, fmt.Errorf("Failed to generate hash: %v", err)
		}
		return map[string]any{"success": true, "hash": hash}, nil
	})(w, r)
}

// Static asset serving endpoints with security validation

// serveLogo serves the ferret-scan logo with path traversal protection
func (ws *WebServer) serveLogo(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != "GET" {
		http.Error(responseWriter, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Serve logo from docs/images/ferret-scan-logo.png with platform-aware path handling
	logoPath := paths.JoinPath("docs", "images", "ferret-scan-logo.png")

	// Validate path to prevent traversal attacks
	if !ws.isValidStaticPath(logoPath) {
		http.Error(responseWriter, "Invalid path", http.StatusBadRequest)
		return
	}

	// Normalize path for current platform
	normalizedPath := paths.NormalizePath(logoPath)

	// Check if file exists
	if _, err := os.Stat(normalizedPath); os.IsNotExist(err) {
		ws.sendErrorWithStatus(responseWriter, "Logo not found", http.StatusNotFound)
		return
	}

	// Read and serve the logo file
	cleanLogoPath := filepath.Clean(normalizedPath)
	logoData, err := os.ReadFile(cleanLogoPath)
	if err != nil {
		ws.sendErrorWithStatus(responseWriter, "Failed to read logo file", http.StatusInternalServerError)
		return
	}

	// Set appropriate headers
	responseWriter.Header().Set("Content-Type", "image/png")
	responseWriter.Header().Set("Cache-Control", "public, max-age=3600") // Cache for 1 hour
	responseWriter.WriteHeader(http.StatusOK)
	responseWriter.Write(logoData)
}

// isValidStaticPath validates static file paths to prevent path traversal attacks
func (ws *WebServer) isValidStaticPath(path string) bool {
	// Ensure the path doesn't contain any path traversal attempts
	if strings.Contains(path, "..") {
		return false
	}

	// Normalize path for current platform
	normalizedPath := paths.NormalizePath(path)

	// Clean the path to resolve any . components
	cleanPath := filepath.Clean(normalizedPath)

	// Get absolute path to ensure we're within allowed directories
	absPath, err := filepath.Abs(cleanPath)
	if err != nil {
		return false
	}

	// Get current working directory
	cwd, err := os.Getwd()
	if err != nil {
		return false
	}

	// Normalize both paths for comparison (important on Windows)
	normalizedAbsPath := paths.NormalizePath(absPath)
	normalizedCwd := paths.NormalizePath(cwd)

	// Ensure the absolute path is within the current working directory
	// On Windows, use case-insensitive comparison
	if platform.IsWindows() {
		normalizedAbsPath = strings.ToLower(normalizedAbsPath)
		normalizedCwd = strings.ToLower(normalizedCwd)
	}

	if !strings.HasPrefix(normalizedAbsPath, normalizedCwd) {
		return false
	}

	// Ensure the clean path starts with allowed directories (docs for logo)
	allowedPrefixes := []string{
		paths.JoinPath("docs") + string(filepath.Separator),
		"docs" + string(filepath.Separator), // Fallback for relative paths
	}

	for _, prefix := range allowedPrefixes {
		normalizedPrefix := paths.NormalizePath(prefix)
		if platform.IsWindows() {
			// Case-insensitive comparison on Windows
			if strings.HasPrefix(strings.ToLower(cleanPath), strings.ToLower(normalizedPrefix)) {
				return true
			}
		} else {
			if strings.HasPrefix(cleanPath, normalizedPrefix) {
				return true
			}
		}
	}

	return false
}

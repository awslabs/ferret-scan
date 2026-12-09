// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// routed returns the server's full handler chain (security headers, origin check, mux) for a
// loopback bind, so the handlers below are reached the way a browser reaches them.
func routed(t *testing.T, ws *WebServer) http.Handler {
	t.Helper()
	ws.setupRoutes()
	return ws.createSecureServer("8080").Handler
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ferret.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestServeHomeAndAppJSServeEmbeddedAssetsWithCSP(t *testing.T) {
	h := routed(t, NewWebServerWithOptions("0", "127.0.0.1", "", "", nil))

	home := get(h, "/")
	if home.Code != http.StatusOK || !strings.HasPrefix(home.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/ = %d %q", home.Code, home.Header().Get("Content-Type"))
	}
	if home.Body.String() != embeddedTemplate {
		t.Error("/ must serve the embedded template byte for byte")
	}
	js := get(h, "/app.js")
	if js.Code != http.StatusOK || !strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("/app.js = %d %q", js.Code, js.Header().Get("Content-Type"))
	}
	if js.Body.String() != embeddedAppJS || js.Body.Len() == 0 {
		t.Error("/app.js must serve the embedded script byte for byte and not be empty")
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{"/": home, "/app.js": js} {
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
			t.Errorf("%s CSP = %q, want a strict script-src 'self'", name, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s lacks the security headers: %v", name, rec.Header())
		}
	}
}

func TestStaticHandlersRefuseNonGET(t *testing.T) {
	ws := NewWebServerWithOptions("0", "127.0.0.1", "", "", nil)
	for name, fn := range map[string]http.HandlerFunc{
		"serveHome":        ws.serveHome,
		"serveAppJS":       ws.serveAppJS,
		"serveLogo":        ws.serveLogo,
		"handleConfigInfo": ws.handleConfigInfo,
		"handleHealth":     ws.handleHealth,
	} {
		rec := httptest.NewRecorder()
		fn(rec, httptest.NewRequest(http.MethodPost, "/x", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s POST = %d, want 405", name, rec.Code)
		}
	}
}

func TestHandleHealthReportsServiceAndVersion(t *testing.T) {
	rec := get(routed(t, NewWebServerWithOptions("0", "127.0.0.1", "", "", nil)), "/health")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("/health = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var body struct {
		Status    string            `json:"status"`
		Service   string            `json:"service"`
		Version   string            `json:"version"`
		Timestamp string            `json:"timestamp"`
		BuildInfo map[string]string `json:"build_info"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("not JSON: %v: %s", err, rec.Body.String())
	}
	if body.Status != "healthy" || body.Service != "ferret-scan-web" || body.Version == "" || body.Timestamp == "" {
		t.Errorf("body = %+v", body)
	}
	if body.BuildInfo["version"] != body.Version {
		t.Errorf("build_info.version %q != version %q", body.BuildInfo["version"], body.Version)
	}
	for _, k := range []string{"commit", "build_date", "go_version", "platform"} {
		if _, ok := body.BuildInfo[k]; !ok {
			t.Errorf("build_info lacks %q: %v", k, body.BuildInfo)
		}
	}
}

func TestResolveExcludePatternsAndConfigInfo(t *testing.T) {
	cfgWith := writeCfg(t, "defaults:\n  exclude_patterns:\n    - \"*.log\"\n    - vendor/\n")
	cfgWithout := writeCfg(t, "defaults:\n  checks: SSN\n")

	cases := []struct {
		name string
		ws   *WebServer
		want []string
	}{
		{"flag wins over config", NewWebServerWithOptions("0", "127.0.0.1", cfgWith, "", []string{"cli/"}), []string{"cli/"}},
		{"config used without a flag", NewWebServerWithOptions("0", "127.0.0.1", cfgWith, "", nil), []string{"*.log", "vendor/"}},
		{"neither set", NewWebServerWithOptions("0", "127.0.0.1", cfgWithout, "", nil), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.ws.resolveExcludePatterns()
			if strings.Join(got, "|") != strings.Join(tc.want, "|") || (tc.want == nil) != (got == nil) {
				t.Errorf("resolveExcludePatterns() = %#v, want %#v", got, tc.want)
			}

			rec := get(routed(t, tc.ws), "/config-info")
			if rec.Code != http.StatusOK {
				t.Fatalf("/config-info = %d", rec.Code)
			}
			var body struct {
				Patterns []string `json:"exclude_patterns"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Patterns == nil || strings.Join(body.Patterns, "|") != strings.Join(tc.want, "|") {
				// nil patterns must reach the front-end as [], never null.
				t.Errorf("exclude_patterns = %#v, want %#v as a non-null array", body.Patterns, tc.want)
			}
		})
	}
}

func TestServeLogoServesPNGFromDocsAndRefusesMissing(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		rec := get(routed(t, NewWebServerWithOptions("0", "127.0.0.1", "", "", nil)), "/logo")
		if rec.Code != http.StatusNotFound {
			t.Errorf("/logo without docs/images = %d, want 404", rec.Code)
		}
	})

	t.Run("present file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "docs", "images"), 0o755); err != nil {
			t.Fatal(err)
		}
		png := []byte("\x89PNG\r\n\x1a\nnot-a-real-image")
		if err := os.WriteFile(filepath.Join(dir, "docs", "images", "ferret-scan-logo.png"), png, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		rec := get(routed(t, NewWebServerWithOptions("0", "127.0.0.1", "", "", nil)), "/logo")
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" {
			t.Fatalf("/logo = %d %q", rec.Code, rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("Cache-Control") != "public, max-age=3600" || rec.Body.String() != string(png) {
			t.Errorf("cache-control %q, body %q", rec.Header().Get("Cache-Control"), rec.Body.String())
		}
	})
}

func TestIsValidStaticPath(t *testing.T) {
	ws := NewWebServerWithOptions("0", "127.0.0.1", "", "", nil)
	t.Chdir(t.TempDir())
	sep := string(filepath.Separator)
	abs, err := filepath.Abs(filepath.Join("docs", "images", "x.png"))
	if err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]bool{
		"docs" + sep + "images" + sep + "ferret-scan-logo.png": true,
		"docs" + sep + "a.txt":                                 true,
		abs:                                                    false, // only relative docs/ paths are served
		"docs" + sep + ".." + sep + "secret":                   false, // traversal
		".." + sep + "docs" + sep + "x":                        false,
		"other" + sep + "x.png":                                false, // outside docs/
		"README.md":                                            false,
		"":                                                     false,
	} {
		if got := ws.isValidStaticPath(path); got != want {
			t.Errorf("isValidStaticPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestStatusErrorAndDeadlineWriterUnwrap(t *testing.T) {
	var err error = &statusError{status: http.StatusConflict, msg: "two rules share the id"}
	var se *statusError
	if err.Error() != "two rules share the id" || !errors.As(err, &se) || se.status != http.StatusConflict {
		t.Errorf("statusError = %v / %+v", err, se)
	}

	rec := httptest.NewRecorder()
	d := &deadlineAtFirstWrite{ResponseWriter: rec}
	if d.Unwrap() != http.ResponseWriter(rec) {
		t.Error("Unwrap must return the wrapped writer, or http.ResponseController cannot reach the connection")
	}
}

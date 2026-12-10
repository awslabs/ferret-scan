// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/suppressions"
)

// actionsFixture holds three rules: SUP-00000010 is expired, SUP-00000011 is
// disabled and never expires, SUP-00000012 is enabled and never expires.
// Every test below builds its manager on a copy of this file under t.TempDir():
// a manager built with "" would read and rewrite the user's own suppressions file.
const actionsFixture = `version: "1.0"
rules:
  - id: SUP-00000010
    hash: expiredhash0001
    reason: old rule
    enabled: true
    created_at: 2020-01-01T00:00:00Z
    expires_at: 2020-06-01T00:00:00Z
  - id: SUP-00000011
    hash: disabledhash0002
    reason: switched off
    enabled: false
    created_at: 2026-01-01T00:00:00Z
  - id: SUP-00000012
    hash: activehash00003
    reason: keep me
    enabled: true
    created_at: 2026-01-01T00:00:00Z
`

// actionsEnv points every config-directory variable the code under test can read
// at a directory under t.TempDir(), and returns the fixture file's path.
func actionsEnv(t *testing.T) string {
	t.Helper()
	cfg := t.TempDir()
	t.Setenv("FERRET_CONFIG_DIR", cfg)
	t.Setenv("HOME", cfg)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("APPDATA", cfg)
	t.Setenv("USERPROFILE", cfg)
	t.Setenv("PROGRAMDATA", cfg)
	path := filepath.Join(t.TempDir(), "sup.yaml")
	if err := os.WriteFile(path, []byte(actionsFixture), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestRemoveSuppressionRemovesTheRuleAndSaysSo(t *testing.T) {
	path := actionsEnv(t)
	manager := suppressions.NewSuppressionManager(path)

	out := captureStdout(t, func() { removeSuppression(manager, "SUP-00000011") })

	if want := "Successfully removed suppression rule: SUP-00000011\n"; out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	saved := readFile(t, path)
	if strings.Contains(saved, "SUP-00000011") {
		t.Fatalf("removed rule is still in the file:\n%s", saved)
	}
	for _, keep := range []string{"SUP-00000010", "SUP-00000012"} {
		if !strings.Contains(saved, keep) {
			t.Fatalf("rule %s was removed too:\n%s", keep, saved)
		}
	}
}

func TestCleanupExpiredRemovesOnlyExpiredRules(t *testing.T) {
	path := actionsEnv(t)
	manager := suppressions.NewSuppressionManager(path)

	out := captureStdout(t, func() { cleanupExpired(manager) })
	if want := "Cleaned up 1 expired suppression rules\n"; out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	saved := readFile(t, path)
	if strings.Contains(saved, "SUP-00000010") {
		t.Fatalf("expired rule is still in the file:\n%s", saved)
	}
	for _, keep := range []string{"SUP-00000011", "SUP-00000012"} {
		if !strings.Contains(saved, keep) {
			t.Fatalf("unexpired rule %s was removed:\n%s", keep, saved)
		}
	}

	// A second pass has nothing left to remove, and says 0.
	again := suppressions.NewSuppressionManager(path)
	out = captureStdout(t, func() { cleanupExpired(again) })
	if want := "Cleaned up 0 expired suppression rules\n"; out != want {
		t.Fatalf("second pass stdout = %q, want %q", out, want)
	}
}

func TestEnableSuppressionEnablesTheRuleAndPrintsTheShortHash(t *testing.T) {
	path := actionsEnv(t)
	manager := suppressions.NewSuppressionManager(path)

	out := captureStdout(t, func() { enableSuppression(manager, "disabledhash0002", "re-enabled by test") })

	if want := "Successfully enabled suppression for hash: disabled\n"; out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	var enabled, reasoned bool
	for _, r := range suppressions.NewSuppressionManager(path).ListSuppressions() {
		if r.ID == "SUP-00000011" {
			enabled = r.Enabled
			reasoned = r.Reason == "re-enabled by test"
		}
	}
	if !enabled || !reasoned {
		t.Fatalf("rule SUP-00000011 after enable: enabled=%v reasonUpdated=%v\n%s", enabled, reasoned, readFile(t, path))
	}
}

func TestEnableSuppressionEmptyReasonKeepsTheOldReason(t *testing.T) {
	path := actionsEnv(t)
	manager := suppressions.NewSuppressionManager(path)

	captureStdout(t, func() { enableSuppression(manager, "disabledhash0002", "") })

	for _, r := range suppressions.NewSuppressionManager(path).ListSuppressions() {
		if r.ID == "SUP-00000011" {
			if !r.Enabled || r.Reason != "switched off" {
				t.Fatalf("rule = enabled %v, reason %q; want enabled with reason %q", r.Enabled, r.Reason, "switched off")
			}
			return
		}
	}
	t.Fatal("rule SUP-00000011 not found")
}

func TestShortHash(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"abc", "abc"},
		{"12345678", "12345678"},
		{"123456789", "12345678"},
		{"0123456789abcdef0123456789abcdef", "01234567"},
	}
	for _, c := range cases {
		if got := shortHash(c.in); got != c.want {
			t.Errorf("shortHash(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The two error branches call os.Exit(1), so they run in a child process: the
// test binary re-executes itself with FERRET_SUPPRESS_HELPER selecting the branch.
// The child gets the fixture path and a scratch FERRET_CONFIG_DIR, nothing else
// of the parent's configuration.
const helperEnv = "FERRET_SUPPRESS_HELPER"

func TestExitBranchesHelper(t *testing.T) {
	mode := os.Getenv(helperEnv)
	if mode == "" {
		t.Skip("helper for the subprocess tests below")
	}
	file := os.Getenv(helperEnv + "_FILE")
	if file == "" {
		// Never fall back to "": that names the user's own suppressions file.
		os.Stderr.WriteString(helperEnv + "_FILE is not set\n")
		os.Exit(2)
	}
	manager := suppressions.NewSuppressionManager(file)
	switch mode {
	case "remove":
		removeSuppression(manager, "SUP-99999999")
	case "enable":
		enableSuppression(manager, "nosuchhash", "x")
	}
	// Reaching here means the function returned instead of exiting.
	os.Exit(0)
}

func TestErrorBranchesExitWithStatusOne(t *testing.T) {
	cases := []struct {
		mode, wantOut string
	}{
		{"remove", "Error removing suppression: suppression rule with ID SUP-99999999 not found\n"},
		{"enable", "Error enabling suppression: suppression rule with hash nosuchhash not found\n"},
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			path := actionsEnv(t)
			before := readFile(t, path)

			cmd := exec.Command(os.Args[0], "-test.run=^TestExitBranchesHelper$")
			cmd.Env = []string{
				helperEnv + "=" + c.mode,
				helperEnv + "_FILE=" + path,
				"FERRET_CONFIG_DIR=" + os.Getenv("FERRET_CONFIG_DIR"),
				"HOME=" + os.Getenv("HOME"),
				"USERPROFILE=" + os.Getenv("USERPROFILE"),
				"APPDATA=" + os.Getenv("APPDATA"),
				"PATH=" + os.Getenv("PATH"),
				"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"),
			}
			out, err := cmd.Output()

			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("exit = %v, want exit status 1; stdout %q", err, out)
			}
			if got := string(out); got != c.wantOut {
				t.Fatalf("stdout = %q, want %q", got, c.wantOut)
			}
			if after := readFile(t, path); after != before {
				t.Fatalf("a failed %s changed the file:\n%s", c.mode, after)
			}
		})
	}
}

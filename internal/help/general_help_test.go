// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package help

import (
	"strings"
	"testing"
)

// TestShowGeneralHelpPromisesItsSectionsAndFlags runs the function cmd/main.go
// calls for `ferret-scan --help`, and asserts the headings and the flags a user
// is told about, not the whole text.
func TestShowGeneralHelpPromisesItsSectionsAndFlags(t *testing.T) {
	h := NewSystem(true)
	out := captureStdout(t, h.ShowGeneralHelp)

	for _, want := range []string{
		"Ferret Scan - Sensitive Data Detection Tool",
		"USAGE:",
		"OPTIONS:",
		"ferret-scan --file <path-to-file> [options]",
		"--file",
		"--stdin",
		"--config",
		"--profile",
		"--recursive",
		"--check-config",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("general help does not contain %q:\n%s", want, out)
		}
	}
	// Each flag has its own row in the option table, not only a mention in an example.
	for _, flag := range []string{"--file", "--stdin", "--config", "--profile", "--recursive", "--check-config"} {
		found := false
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "  "+flag+" ") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no option-table row for %s:\n%s", flag, out)
		}
	}
	// NewSystem(true) turns colour off, so the output carries no ANSI escapes.
	if strings.Contains(out, "\x1b[") {
		t.Errorf("colour escapes in no-colour help:\n%q", out)
	}
	// The usage block comes before the option table.
	if strings.Index(out, "USAGE:") > strings.Index(out, "OPTIONS:") {
		t.Errorf("USAGE: must precede OPTIONS:")
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"strings"
	"testing"
)

// withVersionVars sets the build-stamped variables for one test and restores them.
func withVersionVars(t *testing.T, v, commit, date string) {
	t.Helper()
	ov, oc, od := Version, GitCommit, BuildDate
	t.Cleanup(func() { Version, GitCommit, BuildDate = ov, oc, od })
	Version, GitCommit, BuildDate = v, commit, date
}

// Info is the line `ferret-scan --version` prints (cmd/main.go).
func TestInfoFormat(t *testing.T) {
	withVersionVars(t, "1.2.3", "abcdef0123456789", "2026-01-02")
	want := "ferret-scan 1.2.3 (commit: abcdef0123456789, built: 2026-01-02, go: " + GoVersion + ", platform: " + Platform + ")"
	if got := Info(); got != want {
		t.Fatalf("Info() = %q, want %q", got, want)
	}
}

func TestInfoKeepsTheFullCommit(t *testing.T) {
	// Unlike ReportCommit, --version prints GitCommit uncut.
	full := "0123456789abcdef0123456789abcdef01234567"
	withVersionVars(t, "1.0.0", full, "x")
	if got := Info(); !strings.Contains(got, "commit: "+full+",") {
		t.Fatalf("Info() = %q does not carry the 40-digit commit", got)
	}
}

func TestShortAndFull(t *testing.T) {
	withVersionVars(t, "9.8.7", "c0ffee", "2026-12-10")
	if got := Short(); got != "9.8.7" {
		t.Errorf("Short() = %q", got)
	}
	want := map[string]string{
		"version":   "9.8.7",
		"commit":    "c0ffee",
		"buildDate": "2026-12-10",
		"goVersion": GoVersion,
		"platform":  Platform,
	}
	got := Full()
	if len(got) != len(want) {
		t.Fatalf("Full() has %d keys, want %d: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("Full()[%q] = %q, want %q", k, got[k], v)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package precommit

import (
	"strings"
	"testing"
)

// ConfigError is read by cmd/main.go to refuse a bad FERRET_PRECOMMIT_EXIT_ON before
// scanning; GetSuggestedProfile by cmd/prepare_run.go to pick a profile.

func TestConfigErrorReportsAMistypedExitOn(t *testing.T) {
	clearAllTriggers(t)
	t.Setenv("FERRET_PRECOMMIT_EXIT_ON", "MEDIUM")

	pd := NewPrecommitDetectorWithFlag(true)
	err := pd.ConfigError()
	if err == nil {
		t.Fatal("ConfigError() = nil for FERRET_PRECOMMIT_EXIT_ON=MEDIUM")
	}
	for _, want := range []string{`FERRET_PRECOMMIT_EXIT_ON="MEDIUM"`, "is not one of high, medium, low, none", `did you mean "medium"?`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ConfigError() = %q, missing %q", err, want)
		}
	}
	// The gate stays at the fail-safe default.
	if got := pd.GetOptimizedConfig().ExitOnFindings; got != "high" {
		t.Errorf("ExitOnFindings = %q, want high", got)
	}
}

func TestConfigErrorHasNoHintWhenNoNameIsClose(t *testing.T) {
	clearAllTriggers(t)
	t.Setenv("FERRET_PRECOMMIT_EXIT_ON", "sometimes")
	err := NewPrecommitDetectorWithFlag(true).ConfigError()
	if err == nil || strings.Contains(err.Error(), "did you mean") {
		t.Fatalf("ConfigError() = %v, want an error without a hint", err)
	}
}

func TestConfigErrorIsNilForValidAndUnsetValues(t *testing.T) {
	clearAllTriggers(t)
	if err := NewPrecommitDetectorWithFlag(true).ConfigError(); err != nil {
		t.Fatalf("unset: ConfigError() = %v", err)
	}
	for _, v := range []string{"high", "medium", "low", "none"} {
		t.Setenv("FERRET_PRECOMMIT_EXIT_ON", v)
		pd := NewPrecommitDetectorWithFlag(true)
		if err := pd.ConfigError(); err != nil {
			t.Errorf("%s: ConfigError() = %v", v, err)
		}
		if got := pd.GetOptimizedConfig().ExitOnFindings; got != v {
			t.Errorf("%s: ExitOnFindings = %q", v, got)
		}
	}
}

func TestGetSuggestedProfile(t *testing.T) {
	clearAllTriggers(t)
	if got := NewPrecommitDetectorWithFlag(true).GetSuggestedProfile(); got != "precommit" {
		t.Errorf("GetSuggestedProfile() = %q, want precommit", got)
	}
	// A detector whose config was never generated suggests nothing.
	if got := (&PrecommitDetector{}).GetSuggestedProfile(); got != "" {
		t.Errorf("GetSuggestedProfile() with nil config = %q, want empty", got)
	}
}

// applyWindowsConfigOptimizations is called only when runtime.GOOS is "windows",
// but it is plain Go, so it is called directly here on every OS. Later checks
// override earlier ones: precommit 25, MSYSTEM 50, PowerShell 75, cmd.exe 20.
func TestApplyWindowsConfigOptimizationsBatchSizes(t *testing.T) {
	cases := []struct {
		name                           string
		precommit                      bool
		msystem, psModulePath, comspec string
		want                           int
	}{
		{"nothing set, not a hook", false, "", "", "", 50},
		{"pre-commit run", true, "", "", "", 25},
		{"git bash", false, "MINGW64", "", "", 50},
		{"powershell", false, "", `C:\Modules`, "", 75},
		{"cmd.exe", false, "", "", `C:\Windows\System32\CMD.EXE`, 20},
		{"COMSPEC that is not cmd.exe", false, "", "", `C:\tools\other.exe`, 50},
		{"powershell beats git bash", true, "MINGW64", `C:\Modules`, "", 75},
		{"cmd.exe beats powershell", true, "MINGW64", `C:\Modules`, `C:\Windows\System32\cmd.exe`, 20},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearAllTriggers(t)
			t.Setenv("MSYSTEM", c.msystem)
			t.Setenv("PSModulePath", c.psModulePath)
			t.Setenv("COMSPEC", c.comspec)
			cfg := &PrecommitConfig{BatchSize: 50}
			(&PrecommitDetector{isPrecommitEnv: c.precommit}).applyWindowsConfigOptimizations(cfg)
			if cfg.BatchSize != c.want {
				t.Fatalf("BatchSize = %d, want %d", cfg.BatchSize, c.want)
			}
		})
	}
}

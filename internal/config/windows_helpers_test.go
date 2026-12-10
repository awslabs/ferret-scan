// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The three functions here are reached in production only when runtime.GOOS is
// "windows" (findWindowsConfigFile from FindConfigFile, validateWindowsConfig from
// validatePlatformConfig). They are plain Go, so these tests call them directly
// on every OS; where the answer depends on the OS (paths.ValidatePath), both
// behaviours are asserted, each under its runtime.GOOS.

// isolateWindowsEnv points every variable findWindowsConfigFile reads at its own
// empty directory under t.TempDir() and returns them, so no test reads the
// developer's or the runner's real configuration.
func isolateWindowsEnv(t *testing.T) (cfgDir, appData, userProfile, programData string) {
	t.Helper()
	cfgDir = filepath.Join(t.TempDir(), "cfg")
	appData = filepath.Join(t.TempDir(), "appdata")
	userProfile = filepath.Join(t.TempDir(), "profile")
	programData = filepath.Join(t.TempDir(), "programdata")
	t.Setenv("FERRET_CONFIG_DIR", cfgDir)
	t.Setenv("APPDATA", appData)
	t.Setenv("USERPROFILE", userProfile)
	t.Setenv("PROGRAMDATA", programData)
	t.Setenv("HOME", userProfile)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))
	return cfgDir, appData, userProfile, programData
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestFindWindowsConfigFileLocationsInOrder(t *testing.T) {
	cfgDir, appData, userProfile, programData := isolateWindowsEnv(t)

	if got := findWindowsConfigFile(); got != "" {
		t.Fatalf("no config anywhere: got %q, want empty", got)
	}

	// Lowest priority first; each step adds a file that must lose to the next.
	steps := []struct {
		name string
		file string
	}{
		{"PROGRAMDATA config.yml", filepath.Join(programData, "ferret-scan", "config.yml")},
		{"PROGRAMDATA config.yaml", filepath.Join(programData, "ferret-scan", "config.yaml")},
		{"USERPROFILE .ferret.yml", filepath.Join(userProfile, ".ferret.yml")},
		{"USERPROFILE .ferret.yaml", filepath.Join(userProfile, ".ferret.yaml")},
		{"USERPROFILE .ferret-scan/config.yml", filepath.Join(userProfile, ".ferret-scan", "config.yml")},
		{"USERPROFILE .ferret-scan/config.yaml", filepath.Join(userProfile, ".ferret-scan", "config.yaml")},
		{"APPDATA config.yml", filepath.Join(appData, "ferret-scan", "config.yml")},
		{"APPDATA config.yaml", filepath.Join(appData, "ferret-scan", "config.yaml")},
		{"FERRET_CONFIG_DIR config.yaml", filepath.Join(cfgDir, "config.yaml")},
	}
	for _, s := range steps {
		touch(t, s.file)
		if got := findWindowsConfigFile(); got != filepath.Clean(s.file) {
			t.Fatalf("after adding %s: got %q, want %q", s.name, got, filepath.Clean(s.file))
		}
	}
}

func TestFindWindowsConfigFileIgnoresADirectoryNamedLikeAConfig(t *testing.T) {
	cfgDir, _, _, _ := isolateWindowsEnv(t)
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.yaml"), 0o750); err != nil {
		t.Fatal(err)
	}
	if got := findWindowsConfigFile(); got != "" {
		t.Fatalf("a directory is not a config file: got %q", got)
	}
}

func TestFindWindowsConfigFileUnsetVariablesAreSkipped(t *testing.T) {
	_, _, userProfile, _ := isolateWindowsEnv(t)
	t.Setenv("FERRET_CONFIG_DIR", "")
	t.Setenv("APPDATA", "")
	t.Setenv("PROGRAMDATA", "")
	want := filepath.Join(userProfile, ".ferret-scan", "config.yml")
	touch(t, want)
	if got := findWindowsConfigFile(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	t.Setenv("USERPROFILE", "")
	if got := findWindowsConfigFile(); got != "" {
		t.Fatalf("every variable unset: got %q, want empty", got)
	}
}

func TestResolveWindowsEnvVar(t *testing.T) {
	base := t.TempDir()
	t.Setenv("FERRET_TEST_RESOLVE_BASE", base)
	t.Setenv("FERRET_TEST_RESOLVE_PLAIN", base+string(filepath.Separator)+"a"+string(filepath.Separator)+".."+string(filepath.Separator)+"b")
	t.Setenv("FERRET_TEST_RESOLVE_EMBEDDED", "$FERRET_TEST_RESOLVE_BASE/sub")
	t.Setenv("FERRET_TEST_RESOLVE_EMPTY", "")

	cases := []struct{ name, variable, want string }{
		{"unset", "FERRET_TEST_RESOLVE_NEVER_SET", ""},
		{"empty", "FERRET_TEST_RESOLVE_EMPTY", ""},
		{"path is cleaned", "FERRET_TEST_RESOLVE_PLAIN", filepath.Join(base, "b")},
		{"embedded variable is expanded", "FERRET_TEST_RESOLVE_EMBEDDED", filepath.Join(base, "sub")},
	}
	for _, c := range cases {
		if got := resolveWindowsEnvVar(c.variable); got != c.want {
			t.Errorf("%s: resolveWindowsEnvVar(%s) = %q, want %q", c.name, c.variable, got, c.want)
		}
	}
}

func TestValidateWindowsConfig(t *testing.T) {
	// Empty temp dir and a plain absolute path are accepted on every OS.
	if err := validateWindowsConfig(&WindowsConfig{}); err != nil {
		t.Fatalf("empty config: %v", err)
	}
	if err := validateWindowsConfig(&WindowsConfig{TempDir: t.TempDir()}); err != nil {
		t.Fatalf("ordinary directory: %v", err)
	}

	// A NUL byte is rejected on every OS, wrapped with the Windows label.
	err := validateWindowsConfig(&WindowsConfig{TempDir: "bad\x00dir"})
	if err == nil {
		t.Fatal("NUL byte accepted")
	}
	if !strings.HasPrefix(err.Error(), "invalid Windows temp directory: ") || !strings.Contains(err.Error(), "contains null byte") {
		t.Fatalf("NUL error = %q", err)
	}

	// '<' is rejected only where paths.ValidatePath applies the Windows rules.
	err = validateWindowsConfig(&WindowsConfig{TempDir: "dir<x"})
	switch runtime.GOOS {
	case "windows":
		if err == nil || !strings.Contains(err.Error(), "contains invalid character: <") {
			t.Fatalf("windows: error = %v, want invalid character '<'", err)
		}
	default:
		if err != nil {
			t.Fatalf("%s: '<' is a legal file name character here, got %v", runtime.GOOS, err)
		}
	}
}

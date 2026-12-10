// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package paths

import (
	"path/filepath"
	"runtime"
	"testing"
)

// HasDriveLetter is false on every OS except Windows, so each behaviour is
// asserted under its own runtime.GOOS.
func TestHasDriveLetter(t *testing.T) {
	cases := []struct {
		path        string
		wantWindows bool
	}{
		{`C:\Users\x`, true},
		{`d:/data`, true},
		{`C:`, true},
		{`\\server\share`, false},
		{`relative/path`, false},
		{`/usr/local`, false},
		{`a`, false},
		{``, false},
	}
	for _, c := range cases {
		want := c.wantWindows && runtime.GOOS == "windows"
		if got := HasDriveLetter(c.path); got != want {
			t.Errorf("HasDriveLetter(%q) on %s = %v, want %v", c.path, runtime.GOOS, got, want)
		}
	}
}

func TestConfigPathsFollowTheOverrideDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FERRET_CONFIG_DIR", dir)

	if got := GetConfigDir(); got != dir {
		t.Errorf("GetConfigDir() = %q, want %q", got, dir)
	}
	if got, want := GetConfigFile(), filepath.Join(dir, "config.yaml"); got != want {
		t.Errorf("GetConfigFile() = %q, want %q", got, want)
	}
	if got, want := GetSuppressionsFile(), filepath.Join(dir, "suppressions.yaml"); got != want {
		t.Errorf("GetSuppressionsFile() = %q, want %q", got, want)
	}
}

func TestConfigDirWithoutOverrideComesFromThePlatformInsideScratch(t *testing.T) {
	scratch := t.TempDir()
	t.Setenv("FERRET_CONFIG_DIR", "")
	t.Setenv("HOME", scratch)
	t.Setenv("USERPROFILE", scratch)
	t.Setenv("APPDATA", scratch)
	t.Setenv("XDG_CONFIG_HOME", scratch)

	got := GetConfigDir()
	if got == "" {
		t.Fatal("GetConfigDir() is empty without an override")
	}
	if rel, err := filepath.Rel(scratch, got); err != nil || rel == ".." || len(rel) >= 3 && rel[:3] == ".."+string(filepath.Separator) {
		t.Fatalf("GetConfigDir() = %q is outside the scratch home %q", got, scratch)
	}
}

func TestNormalizePathAndJoinPath(t *testing.T) {
	base := t.TempDir()
	messy := base + string(filepath.Separator) + "a" + string(filepath.Separator) + ".." + string(filepath.Separator) + "b"
	if got, want := NormalizePath(messy), filepath.Join(base, "b"); got != want {
		t.Errorf("NormalizePath(%q) = %q, want %q", messy, got, want)
	}
	if got, want := JoinPath("x", "y", "z.txt"), filepath.Join("x", "y", "z.txt"); got != want {
		t.Errorf("JoinPath = %q, want %q", got, want)
	}
	if got := JoinPath(); got != "" {
		t.Errorf("JoinPath() = %q, want empty", got)
	}
}

func TestPathValidationErrorMessage(t *testing.T) {
	e := &PathValidationError{Path: "p", Reason: "because"}
	if got, want := e.Error(), "invalid path 'p': because"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

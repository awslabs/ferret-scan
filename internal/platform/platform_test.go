// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"path/filepath"
	"runtime"
	"testing"
)

// Both implementations are plain structs, so they are exercised on every host.
// Expectations that depend on the host's path syntax are built with
// filepath.Join, never typed with a literal separator.

func TestGetPlatformMatchesRuntime(t *testing.T) {
	p := GetPlatform()
	if runtime.GOOS == "windows" {
		if _, ok := p.(*WindowsPlatform); !ok {
			t.Fatalf("GetPlatform() = %T on windows, want *WindowsPlatform", p)
		}
	} else if _, ok := p.(*UnixPlatform); !ok {
		t.Fatalf("GetPlatform() = %T on %s, want *UnixPlatform", p, runtime.GOOS)
	}
	if got, want := IsWindows(), runtime.GOOS == "windows"; got != want {
		t.Errorf("IsWindows() = %v, want %v", got, want)
	}
}

func TestGetConfigFillsEveryFieldFromThePlatform(t *testing.T) {
	t.Setenv("FERRET_CONFIG_DIR", filepath.Join(t.TempDir(), "cfg"))
	p := GetPlatform()
	c := GetConfig()

	if c.OS != runtime.GOOS || c.Architecture != runtime.GOARCH {
		t.Errorf("OS/Architecture = %q/%q, want %q/%q", c.OS, c.Architecture, runtime.GOOS, runtime.GOARCH)
	}
	if c.ConfigDirectory != p.GetConfigDir() || c.ConfigDirectory == "" {
		t.Errorf("ConfigDirectory = %q, want %q", c.ConfigDirectory, p.GetConfigDir())
	}
	if c.TempDirectory != p.GetTempDir() {
		t.Errorf("TempDirectory = %q, want %q", c.TempDirectory, p.GetTempDir())
	}
	if c.ExecutableExtension != p.GetExecutableExtension() {
		t.Errorf("ExecutableExtension = %q, want %q", c.ExecutableExtension, p.GetExecutableExtension())
	}
	if c.PathSeparator != p.GetPathSeparator() || c.PathSeparator != string(filepath.Separator) {
		t.Errorf("PathSeparator = %q, want %q", c.PathSeparator, string(filepath.Separator))
	}
	if c.SupportsSymlinks != p.SupportsSymlinks() || c.CaseSensitivePaths != p.SupportsCaseSensitivePaths() {
		t.Errorf("symlink/case flags do not match the platform: %+v", c)
	}
	if c.SystemInstallDirectory != p.GetSystemInstallDir() || c.UserInstallDirectory != p.GetUserInstallDir() {
		t.Errorf("install dirs do not match the platform: %+v", c)
	}
}

func TestUnixPlatform(t *testing.T) {
	u := &UnixPlatform{}

	t.Run("config dir precedence", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("FERRET_CONFIG_DIR", "")
		t.Setenv("XDG_CONFIG_HOME", "")
		if got, want := u.GetConfigDir(), filepath.Join(home, ".ferret-scan"); got != want {
			t.Errorf("home default = %q, want %q", got, want)
		}
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		if got, want := u.GetConfigDir(), filepath.Join(xdg, "ferret-scan"); got != want {
			t.Errorf("XDG = %q, want %q", got, want)
		}
		t.Setenv("FERRET_CONFIG_DIR", "/explicit/dir")
		if got := u.GetConfigDir(); got != "/explicit/dir" {
			t.Errorf("explicit override = %q, want /explicit/dir", got)
		}
	})

	t.Run("temp dir precedence", func(t *testing.T) {
		t.Setenv("TMPDIR", "")
		t.Setenv("TMP", "")
		if got := u.GetTempDir(); got != "/tmp" {
			t.Errorf("default = %q, want /tmp", got)
		}
		t.Setenv("TMP", "/from/tmp")
		if got := u.GetTempDir(); got != "/from/tmp" {
			t.Errorf("TMP = %q, want /from/tmp", got)
		}
		t.Setenv("TMPDIR", "/from/tmpdir")
		if got := u.GetTempDir(); got != "/from/tmpdir" {
			t.Errorf("TMPDIR must win over TMP: got %q", got)
		}
	})

	t.Run("constants and install dirs", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		if u.GetExecutableExtension() != "" || u.GetPathSeparator() != "/" {
			t.Errorf("extension %q, separator %q", u.GetExecutableExtension(), u.GetPathSeparator())
		}
		if !u.SupportsCaseSensitivePaths() || !u.SupportsSymlinks() {
			t.Error("unix must report case-sensitive paths and symlink support")
		}
		if got := u.GetSystemInstallDir(); got != "/usr/local/bin" {
			t.Errorf("system install dir = %q", got)
		}
		if got, want := u.GetUserInstallDir(), filepath.Join(home, ".local", "bin"); got != want {
			t.Errorf("user install dir = %q, want %q", got, want)
		}
	})

	t.Run("path helpers", func(t *testing.T) {
		if got, want := u.NormalizePath("a//b/../c/"), filepath.Clean("a//b/../c/"); got != want {
			t.Errorf("NormalizePath = %q, want %q", got, want)
		}
		abs := t.TempDir()
		if !u.IsAbsolutePath(abs) {
			t.Errorf("%q should be absolute", abs)
		}
		if u.IsAbsolutePath(filepath.Join("rel", "x")) {
			t.Error("a relative path must not be absolute")
		}
	})
}

func TestWindowsPlatform(t *testing.T) {
	w := &WindowsPlatform{}

	t.Run("config dir precedence", func(t *testing.T) {
		t.Setenv("FERRET_CONFIG_DIR", "")
		t.Setenv("APPDATA", "")
		t.Setenv("USERPROFILE", "")
		if got := w.GetConfigDir(); got != ".ferret-scan" {
			t.Errorf("last resort = %q, want .ferret-scan", got)
		}
		t.Setenv("USERPROFILE", filepath.Join("u", "profile"))
		if got, want := w.GetConfigDir(), filepath.Join("u", "profile", ".ferret-scan"); got != want {
			t.Errorf("USERPROFILE = %q, want %q", got, want)
		}
		t.Setenv("APPDATA", filepath.Join("a", "roaming"))
		if got, want := w.GetConfigDir(), filepath.Join("a", "roaming", "ferret-scan"); got != want {
			t.Errorf("APPDATA must win over USERPROFILE: got %q, want %q", got, want)
		}
		t.Setenv("FERRET_CONFIG_DIR", "explicit")
		if got := w.GetConfigDir(); got != "explicit" {
			t.Errorf("explicit override = %q, want explicit", got)
		}
	})

	t.Run("temp dir precedence", func(t *testing.T) {
		t.Setenv("TEMP", "")
		t.Setenv("TMP", "")
		t.Setenv("USERPROFILE", "prof")
		if got, want := w.GetTempDir(), filepath.Join("prof", "AppData", "Local", "Temp"); got != want {
			t.Errorf("fallback = %q, want %q", got, want)
		}
		t.Setenv("TMP", "from-tmp")
		if got := w.GetTempDir(); got != "from-tmp" {
			t.Errorf("TMP = %q", got)
		}
		t.Setenv("TEMP", "from-temp")
		if got := w.GetTempDir(); got != "from-temp" {
			t.Errorf("TEMP must win over TMP: got %q", got)
		}
	})

	t.Run("constants and install dirs", func(t *testing.T) {
		if w.GetExecutableExtension() != ".exe" || w.GetPathSeparator() != `\` {
			t.Errorf("extension %q, separator %q", w.GetExecutableExtension(), w.GetPathSeparator())
		}
		if w.SupportsCaseSensitivePaths() || !w.SupportsSymlinks() {
			t.Error("windows must report case-insensitive paths and symlink support")
		}

		t.Setenv("PROGRAMFILES", "pf")
		if got, want := w.GetSystemInstallDir(), filepath.Join("pf", "ferret-scan"); got != want {
			t.Errorf("system dir = %q, want %q", got, want)
		}
		t.Setenv("PROGRAMFILES", "")
		if got, want := w.GetSystemInstallDir(), filepath.Join("C:", "Program Files", "ferret-scan"); got != want {
			t.Errorf("system dir default = %q, want %q", got, want)
		}

		t.Setenv("LOCALAPPDATA", "lad")
		if got, want := w.GetUserInstallDir(), filepath.Join("lad", "Programs", "ferret-scan"); got != want {
			t.Errorf("user dir = %q, want %q", got, want)
		}
		t.Setenv("LOCALAPPDATA", "")
		t.Setenv("USERPROFILE", "up")
		if got, want := w.GetUserInstallDir(), filepath.Join("up", "AppData", "Local", "Programs", "ferret-scan"); got != want {
			t.Errorf("user dir from USERPROFILE = %q, want %q", got, want)
		}
		t.Setenv("USERPROFILE", "")
		if got, want := w.GetUserInstallDir(), filepath.Join(".", "ferret-scan"); got != want {
			t.Errorf("user dir default = %q, want %q", got, want)
		}
	})

	t.Run("path helpers", func(t *testing.T) {
		if got, want := w.NormalizePath("a//b/../c"), filepath.Clean("a//b/../c"); got != want {
			t.Errorf("NormalizePath = %q, want %q", got, want)
		}
		// A UNC prefix must survive normalisation. On non-windows hosts
		// filepath.Clean keeps both leading backslashes, so the guarded branch
		// only has to leave the prefix intact there as well.
		unc := `\\server\share\dir`
		if got := w.NormalizePath(unc); len(got) < 2 || got[:2] != `\\` {
			t.Errorf("NormalizePath(%q) = %q lost its UNC prefix", unc, got)
		}
		if runtime.GOOS == "windows" && !w.IsAbsolutePath(`C:\x`) {
			t.Error(`C:\x should be absolute on windows`)
		}
		if w.IsAbsolutePath(filepath.Join("rel", "x")) {
			t.Error("a relative path must not be absolute")
		}
	})
}

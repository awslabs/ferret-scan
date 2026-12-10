// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestMain keeps this package's tests away from the developer's own files (#1187, #1194).
//
// The default suppression file is <config dir>/suppressions.yaml, and on every OS the config
// directory is FERRET_CONFIG_DIR when that is set, before XDG_CONFIG_HOME, APPDATA, USERPROFILE
// and the home directory (internal/paths.GetConfigDir, internal/platform). A test that builds a
// manager or a server with an empty path therefore reads, and on a save writes, that file. The
// config file is found the same way, and also as ~/.ferret.yaml, ~/.ferret.yml or
// <config home>/ferret-scan/config.yaml through the home directory whatever FERRET_CONFIG_DIR says.
//
// So for the whole run HOME, USERPROFILE, XDG_CONFIG_HOME, APPDATA and FERRET_CONFIG_DIR name fresh,
// empty directories, in this process and in every child it starts. hostEnv keeps the environment the
// run started with, for the two tests that run `go build`, which needs the real home directory (its
// caches, a version-manager shim). The run fails when anything has been written into the
// redirected directories: a test that needs a file names it under t.TempDir(), and a test of the
// default path sets its own variables to directories under t.TempDir().
func TestMain(m *testing.M) {
	os.Exit(runIsolated(m))
}

// hostEnv is the environment the run started with; only a `go build` takes it.
var hostEnv []string

func runIsolated(m *testing.M) int {
	hostEnv = slices.Clip(os.Environ()) // full slice: an append by a test copies
	root, err := os.MkdirTemp("", "ferret-default-config-guard-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: cannot create the scratch config directory:", err)
		return 1
	}
	defer os.RemoveAll(root)

	var dirs []string
	for _, v := range []struct{ name, sub string }{
		{"HOME", "home"}, {"USERPROFILE", "home"},
		{"XDG_CONFIG_HOME", "xdg"}, {"APPDATA", "appdata"},
		{"FERRET_CONFIG_DIR", "config"},
	} {
		dir := filepath.Join(root, v.sub)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "TestMain:", err)
			return 1
		}
		if err := os.Setenv(v.name, dir); err != nil {
			fmt.Fprintln(os.Stderr, "TestMain:", err)
			return 1
		}
		if v.name != "USERPROFILE" {
			dirs = append(dirs, dir)
		}
	}

	code := m.Run()

	var written []string
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				written = append(written, path)
			}
			return nil
		})
	}
	if len(written) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests wrote into the redirected home and config directories (#1187, #1194); name a file under t.TempDir() instead:\n")
		for _, p := range written {
			fmt.Fprintln(os.Stderr, "  ", p)
		}
		if code == 0 {
			code = 1
		}
	}
	return code
}

// rulesFileInTempDir names a suppression file that does not exist yet, under the test's own
// temporary directory, for a manager that would otherwise load the default file.
func rulesFileInTempDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "suppressions.yaml")
}

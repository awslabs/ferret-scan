// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestMain keeps this package's tests away from the developer's own suppression file (#1187).
//
// The default suppression file is <config dir>/suppressions.yaml, and on every OS the config
// directory is FERRET_CONFIG_DIR when that is set, before XDG_CONFIG_HOME, APPDATA, USERPROFILE
// and the home directory (internal/paths.GetConfigDir, internal/platform). A test that builds a
// manager or a server with an empty path therefore reads, and on a save writes, that file. So
// FERRET_CONFIG_DIR points at a fresh temporary directory for the whole run, and the run fails when
// anything has been written there: a test that needs a file names it under t.TempDir(), and a test
// of the default path sets its own FERRET_CONFIG_DIR to a directory under t.TempDir(). A test that
// clears the variable instead falls back to the developer's real directories, named next, where
// this guard cannot see it.
//
// HOME, XDG_CONFIG_HOME, APPDATA and USERPROFILE are left alone on purpose: tests in this package
// start the go toolchain, which keeps its caches under them.
func TestMain(m *testing.M) {
	os.Exit(runIsolated(m))
}

func runIsolated(m *testing.M) int {
	root, err := os.MkdirTemp("", "ferret-default-config-guard-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: cannot create the scratch config directory:", err)
		return 1
	}
	defer os.RemoveAll(root)

	dir := filepath.Join(root, "config")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "TestMain:", err)
		return 1
	}
	if err := os.Setenv("FERRET_CONFIG_DIR", dir); err != nil {
		fmt.Fprintln(os.Stderr, "TestMain:", err)
		return 1
	}

	code := m.Run()

	var written []string
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			written = append(written, path)
		}
		return nil
	})
	if len(written) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests wrote to the default config directory (#1187); name a file under t.TempDir() instead:\n")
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

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
)

// The tests of this package start the built CLI and read configuration in-process, and the CLI looks
// for the developer's own files: the suppression file and config.yaml under FERRET_CONFIG_DIR, then
// XDG_CONFIG_HOME, APPDATA, USERPROFILE and the home directory, and a project config named
// ~/.ferret.yaml, ~/.ferret.yml or <config home>/ferret-scan/config.yaml found through the home
// directory whatever FERRET_CONFIG_DIR says (#1194). A rule or a narrowing config in any of them
// changes what a test sees, so for the whole run:
//
//   - HOME, USERPROFILE, XDG_CONFIG_HOME, APPDATA and FERRET_CONFIG_DIR name fresh, empty
//     directories. Every child that inherits the environment, and every in-process read, sees them.
//   - hostEnv keeps the environment the run started with. The one thing that needs the real home
//     directory is the toolchain (`go build` and its caches, a version-manager shim), so a build
//     takes cmd.Env = hostEnv and nothing else does.
//   - the run fails when anything has been written into those directories: a test that needs a
//     file names it under t.TempDir() (it may still set the variables itself with t.Setenv).
var hostEnv []string

// isolatedDirs are the directories isolateDeveloperFiles created, for the guard to inspect.
var isolatedDirs []string

// isolateDeveloperFiles redirects the variables above and returns the directory that holds them
// all, to be removed by the caller.
func isolateDeveloperFiles() (string, error) {
	hostEnv = slices.Clip(os.Environ()) // full slice: an append by a test copies
	root, err := os.MkdirTemp("", "ferret-developer-files-guard-")
	if err != nil {
		return "", err
	}
	vars := []struct{ name, sub string }{
		{"HOME", "home"}, {"USERPROFILE", "home"},
		{"XDG_CONFIG_HOME", "xdg"}, {"APPDATA", "appdata"},
		{"FERRET_CONFIG_DIR", "config"},
	}
	made := map[string]bool{}
	for _, v := range vars {
		dir := filepath.Join(root, v.sub)
		if !made[dir] {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return root, err
			}
			made[dir] = true
			isolatedDirs = append(isolatedDirs, dir)
		}
		if err := os.Setenv(v.name, dir); err != nil {
			return root, err
		}
	}
	return root, nil
}

// filesLeftInIsolatedDirs lists every file the run left in the redirected directories.
func filesLeftInIsolatedDirs() []string {
	var left []string
	for _, dir := range isolatedDirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				left = append(left, path)
			}
			return nil
		})
	}
	sort.Strings(left)
	return left
}

// reportFilesLeft prints the guard's failure and returns the exit code to use.
func reportFilesLeft(code int) int {
	left := filesLeftInIsolatedDirs()
	if len(left) == 0 {
		return code
	}
	fmt.Fprintln(os.Stderr, "FAIL: tests wrote into the redirected home and config directories (#1194); name a file under t.TempDir() instead:")
	for _, p := range left {
		fmt.Fprintln(os.Stderr, "  ", p)
	}
	if code == 0 {
		return 1
	}
	return code
}

// TestTheRunIsIsolatedFromTheDevelopersFiles pins the redirect itself: a test that reads the
// variables must see directories that are empty and not the ones the run started with.
func TestTheRunIsIsolatedFromTheDevelopersFiles(t *testing.T) {
	if len(isolatedDirs) == 0 {
		t.Fatal("TestMain did not isolate the run")
	}
	for _, name := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "FERRET_CONFIG_DIR"} {
		got := os.Getenv(name)
		if got == "" || filepath.Dir(got) != filepath.Dir(isolatedDirs[0]) {
			t.Errorf("%s = %q, want a directory made by the guard", name, got)
		}
	}
}

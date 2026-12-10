// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package testisolation keeps a package's tests off the developer's own ferret-scan files
// (#1194, #1205). Import it from _test.go files only.
//
// The engine looks for those files in-process. The suppression file and config.yaml live in the
// config directory: FERRET_CONFIG_DIR, else ferret-scan under XDG_CONFIG_HOME (Unix) or APPDATA
// (Windows), else .ferret-scan in the home directory (internal/paths, internal/platform). A config
// named ~/.ferret.yaml, ~/.ferret.yml or <config home>/ferret-scan/config.yaml is also found
// through the home directory, whatever FERRET_CONFIG_DIR says (internal/config.FindConfigFile).
// A rule or a narrowing config in any of them changes what a test sees. So a package's TestMain
// calls Run, which for the whole run:
//
//   - points HOME, USERPROFILE, XDG_CONFIG_HOME, APPDATA and FERRET_CONFIG_DIR at fresh, empty
//     directories. Every in-process read, and every child that inherits the environment, sees them.
//   - keeps the environment the run started with, for HostEnv. The one child that needs the real
//     home directory is the go toolchain (its caches, a version-manager shim), so a `go build`
//     takes cmd.Env = testisolation.HostEnv() and nothing else does.
//   - fails the run when a file has been left in those directories: a test that needs one names it
//     under t.TempDir() (it may still set the variables itself with t.Setenv).
//
// PROGRAMDATA, the machine-wide location FindConfigFile tries last on Windows, is not redirected,
// as in #1204. This package imports nothing from the module, so internal/config's own tests can
// use it. cmd, tests/integration and internal/web carry their own copy of the guard (#1204).
package testisolation

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

// redirected are the variables Run points at its own directories, with the subdirectory of the
// run's root each one names. USERPROFILE is the home directory on Windows, so it shares HOME's.
var redirected = []struct{ name, sub string }{
	{"HOME", "home"}, {"USERPROFILE", "home"},
	{"XDG_CONFIG_HOME", "xdg"}, {"APPDATA", "appdata"},
	{"FERRET_CONFIG_DIR", "config"},
}

// guard is one isolated run: the directory that holds the redirected ones, those directories, and
// the environment from before the redirect.
type guard struct {
	root    string
	dirs    []string
	hostEnv []string
}

// current is the guard Run installed, read by HostEnv and Check.
var current *guard

// stderr is where Run reports; a test of Run itself replaces it.
var stderr io.Writer = os.Stderr

// M is the part of *testing.M that Run calls.
type M interface{ Run() int }

// Run isolates the run, runs m, removes the redirected directories and returns the exit code for
// os.Exit: m's code, or 1 when m passed and a file was left behind.
func Run(m M) int {
	g, err := isolate()
	if err != nil {
		fmt.Fprintln(stderr, "testisolation: cannot isolate the developer's files:", err)
		g.remove()
		return 1
	}
	current = g
	code := g.report(stderr, m.Run())
	g.remove()
	return code
}

// isolate makes the directories and sets the variables. On error it returns what it made so far,
// for the caller to remove.
func isolate() (*guard, error) {
	g := &guard{hostEnv: os.Environ()}
	root, err := os.MkdirTemp("", "ferret-developer-files-guard-")
	if err != nil {
		return g, err
	}
	g.root = root
	for _, v := range redirected {
		dir := filepath.Join(root, v.sub)
		if !slices.Contains(g.dirs, dir) {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return g, err
			}
			g.dirs = append(g.dirs, dir)
		}
		if err := os.Setenv(v.name, dir); err != nil {
			return g, err
		}
	}
	return g, nil
}

// filesLeft lists every file left in the redirected directories, sorted.
func (g *guard) filesLeft() []string {
	var left []string
	for _, dir := range g.dirs {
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

// report names on w every file left behind and returns the exit code to use: code, or 1 in place
// of a passing code when a file was left.
func (g *guard) report(w io.Writer, code int) int {
	left := g.filesLeft()
	if len(left) == 0 {
		return code
	}
	fmt.Fprintln(w, "FAIL: tests wrote into the redirected home and config directories (#1194, #1205); name a file under t.TempDir() instead:")
	for _, p := range left {
		fmt.Fprintln(w, "  ", p)
	}
	if code == 0 {
		return 1
	}
	return code
}

// remove deletes the run's directories.
func (g *guard) remove() {
	if g.root != "" {
		_ = os.RemoveAll(g.root)
	}
}

// HostEnv returns a copy of the environment from before Run redirected anything, for the one child
// that needs the real home directory: the go toolchain. Without Run nothing was redirected, so it
// returns the current environment.
func HostEnv() []string {
	if current == nil {
		return os.Environ()
	}
	return slices.Clone(current.hostEnv)
}

// Check returns an error naming each variable in names that does not name one of the directories
// Run made. A package's own test passes the variables it expects to be redirected, so dropping one
// from Run's list fails that test.
func Check(names ...string) error {
	if current == nil {
		return errors.New("testisolation.Run did not run: the package's TestMain does not isolate it")
	}
	var errs []error
	for _, name := range names {
		got := os.Getenv(name)
		switch info, err := os.Stat(got); {
		case got == "":
			errs = append(errs, fmt.Errorf("%s is not set, want a directory Run made under %s", name, current.root))
		case !slices.Contains(current.dirs, got):
			errs = append(errs, fmt.Errorf("%s = %q, want a directory Run made under %s", name, got, current.root))
		case err != nil || !info.IsDir():
			errs = append(errs, fmt.Errorf("%s = %q is not a directory (%v)", name, got, err))
		}
	}
	return errors.Join(errs...)
}

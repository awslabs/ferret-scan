// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package apisnapshot records the exported API of a Go package as text, one sorted line per
// feature, and checks a package against that record. pkg/scan and pkg/redact promise that a
// breaking change comes with a major version, and before this package nothing compared their API
// with an earlier one: patch v2.4.5 made scan.Finding non-comparable and no check saw it (#1127).
// docs/development/API_COMPATIBILITY.md is the user's guide; this comment is the format.
//
// The lines are read from the compiler's export data (go list -export, then go/importer), never
// from source with stubbed imports: a stub hides every change to the types it replaces. Every line
// starts with the import path of its package, so two packages that declare the same name never mask
// each other. A type from another package is written with that package's import path.
//
//	pkg P, const N T = V             a constant: its type ("untyped int" when untyped) and exact value
//	pkg P, var N T                   a variable and its type
//	pkg P, func N(T1, ...T2) (R1, R2) a function; parameter names are not part of the API
//	pkg P, type N struct             a struct type, then one line per exported field:
//	pkg P, type N struct, F T        a field and its type
//	pkg P, type N struct, embedded F T an exported embedded field
//	pkg P, type N struct, comparable present only while == compiles for N, so losing it is a removed line
//	pkg P, type N interface { M1, M2 } the method names (a new method breaks every implementation),
//	pkg P, type N interface, M1(T) R and one line per method
//	pkg P, type N U                  any other defined type and its underlying type
//	pkg P, type N [K]E, comparable   an array type, while it is comparable
//	pkg P, type N = T                an alias and the type it names
//	pkg P, method (N) M(T) R         the method sets of N and of *N, promoted methods included, so a
//	pkg P, method (*N) M(T) R        value method is listed twice and a pointer method once
//	pkg P, checkname C               a check name the package lists (CheckNameLines)
//
// A change that only adds lines is compatible. A removed line is a feature that was removed or
// changed: a changed feature is the old line removed and the new one added.
//
// The rendering is this package's own, not go/types' String methods: the empty interface is "any"
// whatever the source says, byte is uint8 and rune is int32, so a new Go release cannot turn an
// unchanged API into a removed line.
//
// Generate refuses what it cannot render faithfully: type parameters and type-set interfaces, an
// invalid type, an exported field promoted through an unexported embedded struct, a package that
// yields no line, a non-test file with a build constraint or a GOOS or GOARCH file name (the
// snapshot must be the same API on every platform the tests run on), and a go command or export
// data it cannot get.
package apisnapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/build/constraint"
	"go/importer"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// hostEnv is the environment this process started with, taken when the package is initialized.
// Package initialization finishes before any TestMain runs, and a TestMain may point HOME and the
// config directories at empty directories for the whole run (#1204, #1205). The go command finds
// its build and module caches through those variables: under an empty HOME it would rebuild every
// dependency, try to download every module, and leave both caches in a directory the run requires to
// stay empty. So the go command always gets the environment the run started with.
var hostEnv = slices.Clip(os.Environ())

// Options says which package Generate renders and how it runs the go command.
type Options struct {
	// Dir is the directory the go command runs in. Empty means the current directory, which under
	// go test is the directory of the package being tested.
	Dir string
	// Pattern names the one package to render, in any form go list accepts. Empty means ".".
	Pattern string
	// GoCommand is the go command to run. Empty means "go", found on PATH; go test puts the bin
	// directory of its own GOROOT first on that PATH.
	GoCommand string
	// Env is appended to the environment the process started with.
	Env []string
}

// Snapshot is the exported API of one package.
type Snapshot struct {
	// ImportPath is the package's import path, the key of every line.
	ImportPath string
	// Lines are the features, sorted, each once.
	Lines []string
}

// listedPackage is the part of go list's JSON this package reads.
type listedPackage struct {
	ImportPath     string
	Name           string
	Dir            string
	Export         string
	GoFiles        []string
	CgoFiles       []string
	IgnoredGoFiles []string
	DepOnly        bool
	Error          *struct{ Err string }
}

// Generate renders the exported API of the package opts names.
func Generate(opts Options) (*Snapshot, error) {
	pattern := opts.Pattern
	if pattern == "" {
		pattern = "."
	}
	goCmd := opts.GoCommand
	if goCmd == "" {
		goCmd = "go"
	}
	pkgs, err := goList(goCmd, opts.Dir, pattern, opts.Env)
	if err != nil {
		return nil, err
	}
	var target *listedPackage
	exports := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		if p.Error != nil {
			return nil, fmt.Errorf("apisnapshot: go list %s: %s: %s", pattern, p.ImportPath, p.Error.Err)
		}
		if p.Export != "" {
			exports[p.ImportPath] = p.Export
		}
		if p.DepOnly {
			continue
		}
		if target != nil {
			return nil, fmt.Errorf("apisnapshot: %s matches more than one package (%s, %s); name one", pattern, target.ImportPath, p.ImportPath)
		}
		target = p
	}
	if target == nil {
		return nil, fmt.Errorf("apisnapshot: %s matches no package", pattern)
	}
	if target.Export == "" {
		return nil, fmt.Errorf("apisnapshot: go list gave no export data for %s", target.ImportPath)
	}
	if err := checkPlatformIndependent(target); err != nil {
		return nil, err
	}

	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})
	pkg, err := imp.Import(target.ImportPath)
	if err != nil {
		return nil, fmt.Errorf("apisnapshot: reading the export data of %s: %w", target.ImportPath, err)
	}
	lines, err := render(pkg)
	if err != nil {
		return nil, err
	}
	return &Snapshot{ImportPath: target.ImportPath, Lines: lines}, nil
}

// goList runs go list -deps -export over one pattern and decodes every package it prints.
func goList(goCmd, dir, pattern string, env []string) ([]*listedPackage, error) {
	cmd := exec.Command(goCmd, "list", "-deps", "-export",
		"-json=ImportPath,Name,Dir,Export,GoFiles,CgoFiles,IgnoredGoFiles,DepOnly,Error", "--", pattern)
	cmd.Dir = dir
	cmd.Env = append(slices.Clip(hostEnv), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("apisnapshot: go list %s (in %q): %w\n%s", pattern, dir, err, strings.TrimSpace(stderr.String()))
	}
	var pkgs []*listedPackage
	dec := json.NewDecoder(&stdout)
	for {
		p := new(listedPackage)
		if err := dec.Decode(p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("apisnapshot: decoding go list output: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

// checkPlatformIndependent refuses a package whose files depend on the build context. The snapshot
// is checked on Linux, macOS and Windows, and must be one API on all three: a file that only some
// platforms compile would make it differ.
func checkPlatformIndependent(p *listedPackage) error {
	if len(p.CgoFiles) > 0 {
		return fmt.Errorf("apisnapshot: %s has cgo files (%s); their API depends on CGO_ENABLED", p.ImportPath, strings.Join(p.CgoFiles, ", "))
	}
	for _, name := range p.IgnoredGoFiles {
		if !strings.HasSuffix(name, "_test.go") {
			return fmt.Errorf("apisnapshot: %s: %s is excluded from this build; a snapshotted package must compile the same files on every platform", p.ImportPath, name)
		}
	}
	for _, name := range p.GoFiles {
		if platformFileName(name) {
			return fmt.Errorf("apisnapshot: %s: %s is named for a GOOS or GOARCH; a snapshotted package must compile the same files on every platform", p.ImportPath, name)
		}
		constrained, err := hasBuildConstraint(filepath.Join(p.Dir, name))
		if err != nil {
			return fmt.Errorf("apisnapshot: %s: %w", p.ImportPath, err)
		}
		if constrained {
			return fmt.Errorf("apisnapshot: %s: %s has a build constraint; a snapshotted package must compile the same files on every platform", p.ImportPath, name)
		}
	}
	return nil
}

// hasBuildConstraint reports whether a //go:build or // +build line precedes the package clause.
func hasBuildConstraint(path string) (bool, error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return false, err
	}
	for _, group := range f.Comments {
		if group.Pos() > f.Package {
			break
		}
		for _, c := range group.List {
			if constraint.IsGoBuild(c.Text) || constraint.IsPlusBuild(c.Text) {
				return true, nil
			}
		}
	}
	return false, nil
}

// platformFileName reports whether go/build would compile the file only for some GOOS or GOARCH
// (name_linux.go, name_amd64.go, name_windows_arm64.go), by the rule of go/build's goodOSArchFile.
func platformFileName(name string) bool {
	name, _, _ = strings.Cut(name, ".")
	i := strings.Index(name, "_")
	if i < 0 {
		return false
	}
	parts := strings.Split(name[i:], "_")
	if n := len(parts); n > 0 && parts[n-1] == "test" {
		parts = parts[:n-1]
	}
	n := len(parts)
	if n >= 2 && knownOS[parts[n-2]] && knownArch[parts[n-1]] {
		return true
	}
	return n >= 1 && (knownOS[parts[n-1]] || knownArch[parts[n-1]])
}

// knownOS and knownArch are go/build's lists of the GOOS and GOARCH values a file name can carry
// (go/build/syslist.go), including the ones it reserves.
var knownOS = setOf("aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js",
	"linux", "nacl", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos")

var knownArch = setOf("386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips",
	"mipsle", "mips64", "mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64", "ppc64le", "riscv",
	"riscv64", "s390", "s390x", "sparc", "sparc64", "wasm")

func setOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// CheckNameLines renders a package's check-name list, which is API too: a caller validates its
// configured checks against it, and a name that disappears turns that caller's config into an error
// (#211 removed SOCIAL_MEDIA from redact.ValidCheckNames in v2.2.0).
func CheckNameLines(importPath string, names []string) []string {
	lines := make([]string, 0, len(names))
	for _, n := range names {
		lines = append(lines, "pkg "+importPath+", checkname "+n)
	}
	slices.Sort(lines)
	return slices.Compact(lines)
}

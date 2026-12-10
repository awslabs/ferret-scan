// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package apisnapshot

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	// SnapshotFile is the record of a package's API, in the package directory.
	SnapshotFile = "api.txt"
	// ExceptionsFile holds the recorded lines a package may no longer provide, each with a reason.
	ExceptionsFile = "api_exceptions.txt"
	// UpdateEnv set to 1 makes CheckPackage add the lines the snapshot does not record yet.
	UpdateEnv = "UPDATE_API"
)

// Package is a package whose own test checks its API.
type Package struct {
	// Dir is the package directory, which holds api.txt and api_exceptions.txt. Empty means the
	// current directory, where go test runs a package's tests.
	Dir string
	// CheckNames is the package's list of check names, when it has one; each name is a line.
	CheckNames []string
	// Generate configures the generator; its Dir is ignored, Dir above is used.
	Generate Options
}

// Outcome is what one check of a package found.
type Outcome struct {
	// Failures fail the test.
	Failures []string
	// Notes are printed on every run: the exceptions in effect and what UPDATE_API=1 recorded.
	Notes []string
}

// CheckPackage is the body of a package's TestExportedAPISnapshot; see Check. Nothing skips it.
func CheckPackage(t testing.TB, p Package) {
	t.Helper()
	update, err := updateMode(os.Getenv(UpdateEnv))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Check(p, update)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range out.Notes {
		t.Log(n)
	}
	for _, f := range out.Failures {
		t.Error(f)
	}
}

// updateMode reads UPDATE_API: unset or empty checks, 1 records, anything else is a mistake that
// must not silently check instead of recording.
func updateMode(v string) (bool, error) {
	switch v {
	case "":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("%s=%q: set it to 1 to record new lines, or unset it", UpdateEnv, v)
	}
}

// Check compares the package's API with its api.txt. It fails when the package no longer provides
// a recorded line that no exception allows, when it provides a line api.txt does not record yet,
// when an exception allows nothing, and when api.txt is not in the generator's format. With update
// set (UPDATE_API=1) it writes the new lines into api.txt instead of failing on them, and it still
// refuses to drop or change a recorded line: then the file is left as it was and the check fails.
// The error is for a check that could not run.
func Check(p Package, update bool) (Outcome, error) {
	var out Outcome
	dir := p.Dir
	if dir == "" {
		dir = "."
	}
	opts := p.Generate
	opts.Dir = dir
	snap, err := Generate(opts)
	if err != nil {
		return out, err
	}
	produced := append(slices.Clip(snap.Lines), CheckNameLines(snap.ImportPath, p.CheckNames)...)
	snapshotPath := filepath.Join(dir, SnapshotFile)
	exceptionsPath := filepath.Join(dir, ExceptionsFile)
	rerun := UpdateEnv + "=1 go test -run '^TestExportedAPISnapshot$' " + snap.ImportPath

	data, err := os.ReadFile(snapshotPath)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return out, err
	}
	recorded, problems := ParseSnapshot(data, snap.ImportPath)

	excData, err := os.ReadFile(exceptionsPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return out, err
	}
	exceptions, err := ParseExceptions(excData)
	if err != nil {
		out.Failures = append(out.Failures, fmt.Sprintf("%s: %v", exceptionsPath, err))
	}

	c := Compare(recorded, produced, exceptions)
	for _, e := range c.Excepted {
		out.Notes = append(out.Notes, fmt.Sprintf("exception in effect: %s\n\treason: %s", e.Line, e.Reason))
	}
	for _, e := range c.Stale {
		out.Failures = append(out.Failures, fmt.Sprintf("stale exception in %s: the package provides the line, or %s does not record it, so it allows nothing; delete it:\n\t%s",
			exceptionsPath, SnapshotFile, e.Line))
	}

	if update {
		updated, refused := Update(recorded, produced, exceptions)
		if len(refused) > 0 {
			out.Failures = append(out.Failures, fmt.Sprintf("%s=1 left %s unchanged: it does not remove or change a recorded line, and the package no longer provides these:\n\t%s\n%s",
				UpdateEnv, snapshotPath, strings.Join(refused, "\n\t"), howToExcept(exceptionsPath)))
			return out, nil
		}
		if formatted := FormatSnapshot(updated); !bytes.Equal(formatted, data) {
			if err := os.WriteFile(snapshotPath, formatted, 0o644); err != nil {
				return out, err
			}
			out.Notes = append(out.Notes, fmt.Sprintf("recorded %s in %s", countLines(len(c.Added), "new line"), snapshotPath))
		}
		return out, nil
	}

	if missing {
		out.Failures = append(out.Failures, fmt.Sprintf("%s is missing; create it with: %s", snapshotPath, rerun))
		return out, nil
	}
	for _, problem := range problems {
		out.Failures = append(out.Failures, fmt.Sprintf("%s was edited by hand: %s; the generator writes one sorted line per feature (%s rewrites it in order)",
			snapshotPath, problem, rerun))
	}
	if len(c.Removed) > 0 {
		out.Failures = append(out.Failures, fmt.Sprintf("the package no longer provides %s of %s. Each is a removed or changed feature, which breaks a caller (docs/development/API_COMPATIBILITY.md):\n\t%s\n%s",
			countLines(len(c.Removed), "line"), snapshotPath, strings.Join(c.Removed, "\n\t"), howToExcept(exceptionsPath)))
	}
	if len(c.Added) > 0 {
		out.Failures = append(out.Failures, fmt.Sprintf("the package provides %s %s does not record yet:\n\t%s\nrecord them with: %s",
			countLines(len(c.Added), "line"), snapshotPath, strings.Join(c.Added, "\n\t"), rerun))
	}
	return out, nil
}

// countLines writes "1 line" or "3 lines".
func countLines(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func howToExcept(exceptionsPath string) string {
	return "Restore each feature. A break decided in an issue is recorded instead in " + exceptionsPath +
		", as\n\tline: <the line, exactly>\n\treason: <why, naming the issue or pull request: #NNN>"
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bigFileWithNUL writes a sparse file over the size limit whose first 1,240 bytes are text and
// whose byte at nulAt (when it is not negative) is a NUL byte.
func bigFileWithNUL(t *testing.T, path string, nulAt int) {
	t.Helper()
	head := []byte(strings.Repeat("Quarterly report text content.\n", 40))
	if nulAt >= 0 {
		head[nulAt] = 0
	}
	if err := os.WriteFile(path, head, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 101*1024*1024); err != nil {
		t.Fatal(err)
	}
}

// A text file over the limit with a NUL byte in its first 512 bytes was recorded as a silent skip,
// so a run over a tree holding it reported full coverage and exited 0 under --fail-on-incomplete.
// The same file with the NUL byte later, or without it, was listed as too large (#1273). All three
// discovery routes (a named file, a glob, a directory walk) decide through the router, so each is
// checked, for the three names the issue measured.
func TestOversizeTextWithNULIsUnexaminedNotSkipped(t *testing.T) {
	routes := []struct {
		name  string
		input func(dir, file string) string
		rec   bool
	}{
		{"named file", func(dir, file string) string { return filepath.Join(dir, file) }, false},
		{"glob", func(dir, _ string) string { return filepath.Join(dir, "*") }, false},
		{"directory walk", func(dir, _ string) string { return dir }, true},
	}
	// Files that must be listed as too large: NUL at byte 40, at 511, at 600, none.
	listed := []struct {
		file  string
		nulAt int
	}{
		{"big-nul.txt", 40},
		{"big-nul.log", 40},
		{"big-nul", 40},
		{"big-nul-511.txt", 511},
		{"big-nul-late.txt", 600},
		{"big.txt", -1},
	}
	for _, route := range routes {
		for _, f := range listed {
			t.Run(route.name+"/"+f.file, func(t *testing.T) {
				dir := t.TempDir()
				bigFileWithNUL(t, filepath.Join(dir, f.file), f.nulAt)
				res, err := getFilesToProcess(route.input(dir, f.file), route.rec, nil, nil, true)
				if err != nil {
					t.Fatalf("getFilesToProcess: %v", err)
				}
				if len(res.FilesToProcess) != 0 {
					t.Errorf("FilesToProcess = %v, want none", res.FilesToProcess)
				}
				if len(res.SkippedFiles) != 0 {
					t.Errorf("SkippedFiles = %v, want none: a text file refused for size is not an unsupported type", pathsOf(res.SkippedFiles))
				}
				if len(res.UnexaminedFiles) != 1 {
					t.Fatalf("UnexaminedFiles = %v, want exactly %s", pathsOf(res.UnexaminedFiles), f.file)
				}
				u := res.UnexaminedFiles[0]
				if filepath.Base(u.Path) != f.file || u.Cause != causeTooLarge || !strings.Contains(u.Reason, "too large") {
					t.Errorf("unexamined entry = %+v (cause %q), want %s with causeTooLarge and a reason naming the size", u, u.Cause.String(), f.file)
				}
				if got := resolveIncompleteExitCode(0, true, len(res.UnexaminedFiles)); got != 3 {
					t.Errorf("exit code under --fail-on-incomplete = %d, want 3", got)
				}
			})
		}
	}
}

// Decoys: an over-limit file that is not text stays a silent skip, with or without a NUL byte in
// its first 512 bytes, so the fix does not turn every big binary into an exit 3.
func TestOversizeNonTextWithNULStaysASilentSkip(t *testing.T) {
	dir := t.TempDir()
	elf := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(elf, append([]byte("\x7fELF\x02\x01\x01\x00"), make([]byte, 600)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(elf, 101*1024*1024); err != nil {
		t.Fatal(err)
	}
	zeros := filepath.Join(dir, ".com.brave.Browser.ABCdef")
	if err := os.WriteFile(zeros, make([]byte, 600), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(zeros, 101*1024*1024); err != nil {
		t.Fatal(err)
	}
	res, err := getFilesToProcess(dir, true, nil, nil, true)
	if err != nil {
		t.Fatalf("getFilesToProcess: %v", err)
	}
	if len(res.UnexaminedFiles) != 0 {
		t.Errorf("UnexaminedFiles = %v, want none: nothing would have read these at any size", pathsOf(res.UnexaminedFiles))
	}
	if len(res.SkippedFiles) != 2 {
		t.Fatalf("SkippedFiles = %v, want both files", pathsOf(res.SkippedFiles))
	}
	for _, s := range res.SkippedFiles {
		if !s.Silent {
			t.Errorf("%s was skipped with a visible warning, want silent", s.Path)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redactors

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newTestOSM(t *testing.T) (*OutputStructureManager, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	osm, err := NewOutputStructureManager(out, nil)
	if err != nil {
		t.Fatal(err)
	}
	return osm, out
}

func TestOutputManagerAccessorsAndSetters(t *testing.T) {
	osm, out := newTestOSM(t)
	if osm.GetBaseOutputDir() != out {
		t.Errorf("GetBaseOutputDir() = %q, want %q", osm.GetBaseOutputDir(), out)
	}
	if osm.GetComponentName() != "output_structure_manager" {
		t.Errorf("GetComponentName() = %q", osm.GetComponentName())
	}
	if !osm.preservePermissions || !osm.preserveTimestamps {
		t.Fatal("both attributes must be preserved by default")
	}
	osm.SetPreservePermissions(false)
	osm.SetPreserveTimestamps(false)
	if osm.preservePermissions || osm.preserveTimestamps {
		t.Error("setters did not clear the flags")
	}
}

func TestOutputManagerCopyFileStructurePreservesBytesModeAndTime(t *testing.T) {
	osm, out := newTestOSM(t)
	src := filepath.Join(t.TempDir(), "src.txt")
	body := []byte("line one\nline two\n")
	if err := os.WriteFile(src, body, 0o640); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(src, when, when); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(out, "deep", "er", "copy.txt")
	if err := osm.CopyFileStructure(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != string(body) {
		t.Fatalf("copy = %q, %v; want %q", got, err, body)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(when) {
		t.Errorf("mtime = %v, want %v", info.ModTime(), when)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", info.Mode().Perm())
	}

	// With both preserve flags off the copy keeps its bytes but gets a fresh mtime.
	osm.SetPreserveTimestamps(false)
	osm.SetPreservePermissions(false)
	dst2 := filepath.Join(out, "copy2.txt")
	if err := osm.CopyFileStructure(src, dst2); err != nil {
		t.Fatal(err)
	}
	info2, err := os.Stat(dst2)
	if err != nil {
		t.Fatal(err)
	}
	if info2.ModTime().Equal(when) {
		t.Error("timestamps were preserved although SetPreserveTimestamps(false)")
	}
}

func TestOutputManagerCopyFileStructureErrors(t *testing.T) {
	osm, out := newTestOSM(t)
	if err := osm.CopyFileStructure("", filepath.Join(out, "x")); err == nil || !strings.Contains(err.Error(), "cannot be empty") {
		t.Errorf("empty source: %v", err)
	}
	if err := osm.CopyFileStructure(filepath.Join(out, "x"), ""); err == nil || !strings.Contains(err.Error(), "cannot be empty") {
		t.Errorf("empty dest: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "nope.txt")
	if err := osm.CopyFileStructure(missing, filepath.Join(out, "x")); err == nil || !strings.Contains(err.Error(), "failed to stat source file") {
		t.Errorf("missing source: %v", err)
	}

	// A destination whose parent is a regular file cannot be created.
	src := filepath.Join(t.TempDir(), "s.txt")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := osm.CopyFileStructure(src, filepath.Join(blocker, "child", "d.txt")); err == nil {
		t.Error("copy under a regular file must fail")
	}
}

func TestOutputManagerValidateAndSanitizePath(t *testing.T) {
	osm, _ := newTestOSM(t)

	for _, bad := range []string{"", "a/../../b", ".."} {
		if err := osm.ValidatePath(bad); err == nil {
			t.Errorf("ValidatePath(%q) = nil, want an error", bad)
		}
	}
	if err := osm.ValidatePath(filepath.Join("docs", "a.txt")); err != nil {
		t.Errorf("ValidatePath(relative) = %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, sys := range []string{"/etc/passwd", "/proc/self/mem", "/dev/null", "/sys/kernel"} {
			if err := osm.ValidatePath(sys); err == nil || !strings.Contains(err.Error(), "system directory") {
				t.Errorf("ValidatePath(%q) = %v, want a system-directory error", sys, err)
			}
		}
		if err := osm.ValidatePath("/home/user/doc.txt"); err != nil {
			t.Errorf("ValidatePath(/home/user/doc.txt) = %v", err)
		}
	}

	got := osm.SanitizePath(`a/../b<c>d:e"f|g?h*i`)
	if want := "a/parent/bltcgtdcolonequotefpipegquestionhstari"; got != want {
		t.Errorf("SanitizePath = %q, want %q", got, want)
	}
	if got := osm.SanitizePath("plain/path.txt"); got != "plain/path.txt" {
		t.Errorf("SanitizePath changed a clean path: %q", got)
	}
}

func TestOutputManagerGetFileInfoAndCreateDirectoryStructure(t *testing.T) {
	osm, out := newTestOSM(t)

	// EnsureDirectoryExists creates the PARENT of the path it is given (the path names a file).
	files := []string{filepath.Join(out, "a", "b", "x.txt"), filepath.Join(out, "c", "y.txt")}
	if err := osm.CreateDirectoryStructure(files); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{filepath.Join(out, "a", "b"), filepath.Join(out, "c")} {
		fi, err := osm.GetFileInfo(want)
		if err != nil || !fi.IsDirectory || fi.Path != want {
			t.Fatalf("GetFileInfo(%q) = %+v, %v", want, fi, err)
		}
	}
	if _, err := os.Stat(files[0]); !os.IsNotExist(err) {
		t.Errorf("the file itself must not be created, stat err = %v", err)
	}
	fi, err := osm.GetFileInfo(out)
	if err != nil || !fi.IsDirectory {
		t.Fatalf("GetFileInfo(out) = %+v, %v", fi, err)
	}

	f := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(f, []byte("12345678"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err = osm.GetFileInfo(f)
	if err != nil || fi.IsDirectory || fi.Size != 8 || fi.Path != f || fi.ModTime.IsZero() {
		t.Fatalf("GetFileInfo(file) = %+v, %v", fi, err)
	}
	if _, err := osm.GetFileInfo(filepath.Join(t.TempDir(), "gone")); err == nil || !strings.Contains(err.Error(), "failed to get file info") {
		t.Errorf("missing file: %v", err)
	}

	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := osm.CreateDirectoryStructure([]string{filepath.Join(blocker, "x", "y.txt")}); err == nil ||
		!strings.Contains(err.Error(), "failed to create directory structure") {
		t.Errorf("directory under a file: %v", err)
	}
}

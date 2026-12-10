// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

// The end-to-end tests in this package run the real CLI binary. Linking it takes about 0.75 s, and
// it used to be linked once per test (131 times per run, #1177). The binary is now built once per
// test binary into a directory that TestMain removes, and every build helper returns that path.
//
// Sharing one file is safe because the tests only execute the binary; none writes to it, and none
// depends on its file name.

var (
	sharedCLIOnce   sync.Once
	sharedCLIDir    string
	sharedCLIPath   string
	sharedCLIErr    error
	sharedCLIBuilds int // number of `go build` invocations; guarded by sharedCLIOnce
)

// sharedCLIBinary returns the path of the CLI binary built from this package's source, building it
// on first use. It is safe for concurrent use.
func sharedCLIBinary(t *testing.T) string {
	t.Helper()
	sharedCLIOnce.Do(func() {
		dir, err := os.MkdirTemp("", "ferret-scan-cmd-test-")
		if err != nil {
			sharedCLIErr = err
			return
		}
		sharedCLIDir = dir
		name := "ferret-scan-shared"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		bin := filepath.Join(dir, name)
		sharedCLIBuilds++
		build := exec.Command("go", "build", "-o", bin, ".")
		build.Env = hostEnv // the toolchain needs the real home directory (developer_files_isolation_test.go)
		if out, err := build.CombinedOutput(); err != nil {
			sharedCLIErr = fmt.Errorf("go build: %w\n%s", err, out)
			return
		}
		sharedCLIPath = bin
	})
	if sharedCLIErr != nil {
		t.Fatalf("building the shared CLI binary: %v", sharedCLIErr)
	}
	return sharedCLIPath
}

func TestMain(m *testing.M) {
	root, err := isolateDeveloperFiles()
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: cannot isolate the developer's files:", err)
		os.Exit(1)
	}
	code := m.Run()
	if sharedCLIDir != "" {
		_ = os.RemoveAll(sharedCLIDir)
	}
	code = reportFilesLeft(code)
	_ = os.RemoveAll(root)
	os.Exit(code)
}

// TestSharedCLIBinaryIsBuiltOnce pins #1177: every helper returns the same file and the package
// runs `go build` once however many tests ask for the binary.
func TestSharedCLIBinaryIsBuiltOnce(t *testing.T) {
	paths := map[string]bool{
		buildScanner(t):          true,
		buildForExitTest(t):      true,
		buildForCLIContract(t):   true,
		buildForRedactionTest(t): true,
		sharedCLIBinary(t):       true,
		buildScanner(t):          true,
		buildForRedactionTest(t): true,
	}
	if len(paths) != 1 {
		t.Errorf("the build helpers returned %d different paths, want 1: %v", len(paths), paths)
	}
	if sharedCLIBuilds != 1 {
		t.Errorf("go build ran %d times, want 1", sharedCLIBuilds)
	}
}

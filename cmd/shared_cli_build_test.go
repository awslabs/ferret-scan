// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The end-to-end tests in this package run the real CLI binary. Linking it takes about 0.75 s, and
// it used to be linked once per test (131 times per run, #1177). The binary is now built once per
// test binary into a directory that TestMain removes, and every build helper returns that path.
//
// Sharing one file is safe because the tests only execute the binary; none writes to it, and none
// depends on its file name.
//
// Coverage (#1092). The tests run the binary as a child process, so `go test -cover` counted none
// of the code it executes. When the test binary is built with coverage (testing.CoverMode is not
// empty), the CLI is built with -cover in the same counter mode, and every run of it writes its
// counters into the directory the test binary writes its own coverage data to (cliCoverDir). Many
// tests start the binary with an environment of their own (PATH and HOME only), and a -cover
// binary started without GOCOVERDIR writes nothing and prints a warning on stderr, so the path the
// helpers return is then a small launcher that sets GOCOVERDIR and runs the instrumented binary
// (launcherSource). `make coverage-report` names one directory for every test binary and merges
// what they and their children wrote. Without coverage the build is `go build -o <bin> .`, as before.

var (
	sharedCLIOnce     sync.Once
	sharedCLIDir      string
	sharedCLIPath     string
	sharedCLIErr      error
	sharedCLIBuilds   int    // number of times the CLI was built; guarded by sharedCLIOnce
	sharedCLICoverDir string // where each run of a -cover binary writes its counters; "" without coverage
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
		cli := bin
		mode := testing.CoverMode()
		if mode != "" {
			cli = filepath.Join(dir, "ferret-scan-cover"+filepath.Ext(name))
			coverDir, err := cliCoverDir(dir)
			if err == nil {
				err = buildCoverLauncher(dir, bin, cli, coverDir)
			}
			if err != nil {
				sharedCLIErr = fmt.Errorf("preparing the -cover build: %w", err)
				return
			}
			sharedCLICoverDir = coverDir
		}
		sharedCLIBuilds++
		build := exec.Command("go", sharedCLIBuildArgs(cli, mode)...)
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

// sharedCLIBuildArgs returns the arguments of the `go build` that makes the CLI binary at bin.
// Without coverage (coverMode "") they are the ones used before #1092.
func sharedCLIBuildArgs(bin, coverMode string) []string {
	if coverMode == "" {
		return []string{"build", "-o", bin, "."}
	}
	return []string{"build", "-cover", "-covermode=" + coverMode, "-o", bin, "."}
}

// cliCoverDir returns the directory each run of the -cover binary writes its counters to: the one
// the test binary writes its own coverage data to (-test.gocoverdir, which `go test -cover` always
// passes), made absolute because the tests run the binary from other directories. When the test
// binary reports its own coverage it reads only the files of its own build, so the children's files
// change nothing in what `go test -cover` prints. A run that names no directory gets one under dir,
// removed with the binary.
func cliCoverDir(dir string) (string, error) {
	if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
		return filepath.Abs(f.Value.String())
	}
	d := filepath.Join(dir, "covdata")
	return d, os.Mkdir(d, 0o700)
}

// launcherSource is the program that stands at the binary's path in a -cover build. It runs the
// instrumented CLI with GOCOVERDIR set to the counter directory and the rest of its environment
// unchanged: through exec on Unix, so the process, its arguments, its file descriptors and its exit
// status are the ones the test started, and on Windows, which has no exec, as a child with the same
// arguments and standard streams whose exit code it returns. buildCoverLauncher appends the two
// constants.
const launcherSource = `// Written by cmd/shared_cli_build_test.go for a -cover run of the cmd tests (#1092).
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
)

func main() {
	env := []string{"GOCOVERDIR=" + coverDir}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !strings.EqualFold(k, "GOCOVERDIR") {
			env = append(env, kv)
		}
	}
	if runtime.GOOS != "windows" {
		err := syscall.Exec(cli, os.Args, env)
		fmt.Fprintln(os.Stderr, "cover launcher:", err)
		os.Exit(127)
	}
	c := exec.Command(cli)
	c.Args, c.Env = os.Args, env
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := c.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cover launcher:", err)
		os.Exit(127)
	}
}
`

// buildCoverLauncher builds launcherSource at bin, to run the instrumented binary cli with its
// counters in coverDir.
func buildCoverLauncher(dir, bin, cli, coverDir string) error {
	src := filepath.Join(dir, "cover_launcher.go")
	code := launcherSource + "\nconst (\n\tcli      = " + strconv.Quote(cli) + "\n\tcoverDir = " + strconv.Quote(coverDir) + "\n)\n"
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		return err
	}
	build := exec.Command("go", "build", "-o", bin, src)
	build.Env = hostEnv
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s: %w\n%s", src, err, out)
	}
	return nil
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

// TestSharedCLIBuildArgs pins the two builds of #1092: without coverage the binary is built exactly
// as before, and with coverage it is instrumented in the test binary's counter mode.
func TestSharedCLIBuildArgs(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "ferret-scan-shared")
	if got, want := sharedCLIBuildArgs(bin, ""), []string{"build", "-o", bin, "."}; !slices.Equal(got, want) {
		t.Errorf("without coverage: go %q, want go %q", got, want)
	}
	if got, want := sharedCLIBuildArgs(bin, "atomic"), []string{"build", "-cover", "-covermode=atomic", "-o", bin, "."}; !slices.Equal(got, want) {
		t.Errorf("with coverage: go %q, want go %q", got, want)
	}
}

// TestSharedCLIBinaryCountsARunWithItsOwnEnvironment shows, when coverage is requested, that a run
// of the binary whose environment has no GOCOVERDIR prints nothing on stderr (a -cover binary
// without it prints "warning: GOCOVERDIR not set, no coverage data emitted", which every test that
// reads stderr would see) and, on Unix, where the launcher keeps the process ID, that the run's
// counters are in the directory this test binary writes its own coverage data to.
func TestSharedCLIBinaryCountsARunWithItsOwnEnvironment(t *testing.T) {
	if testing.CoverMode() == "" {
		t.Skip("coverage is not requested, so the binary is built without -cover")
	}
	bin := sharedCLIBinary(t)
	c := exec.Command(bin, "--version")
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	var stdout, stderr strings.Builder
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		t.Fatalf("--version: %v; stderr: %s", err, stderr.String())
	}
	if stderr.Len() != 0 || !strings.HasPrefix(stdout.String(), "ferret-scan ") {
		t.Errorf("stdout = %q, stderr = %q, want the version line and nothing on stderr", stdout.String(), stderr.String())
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := sharedCLICoverDir
	if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
		dir = f.Value.String() // the directory `make coverage-report` merges
	}
	pattern := filepath.Join(dir, "covcounters.*."+strconv.Itoa(c.Process.Pid)+".*")
	if files, err := filepath.Glob(pattern); err != nil || len(files) != 1 {
		t.Errorf("counter files of the run: %v (%v), want one matching %s", files, err, pattern)
	}
}

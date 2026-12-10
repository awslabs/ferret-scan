// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package apisnapshot

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// scopeExclusions are the importable packages outside internal/ that have no snapshot, each with
// the reason. A package that is not a command, has non-test Go files and is not under internal/
// can be imported by another module, so it needs a snapshot or an entry here.
var scopeExclusions = map[string]string{
	"github.com/awslabs/ferret-scan/v2/tests/helpers": "test support that only tests/integration imports, not an API for other " +
		"modules; #1127 proposes moving it under tests/internal, which needs no entry",
}

// TestEveryImportablePackageHasASnapshot is the scope check of #1127: every importable package has
// an api.txt and a test that checks it, or a reasoned entry in scopeExclusions, and no entry is
// left over.
func TestEveryImportablePackageHasASnapshot(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root: %v", err)
	}
	const sep = "\x1f"
	cmd := exec.Command("go", "list", "-f", strings.Join([]string{
		"{{.ImportPath}}", "{{.Name}}", "{{.Dir}}", "{{len .GoFiles}}", "{{len .CgoFiles}}",
		`{{join .TestGoFiles ","}}`, `{{join .XTestGoFiles ","}}`}, sep), "./...")
	cmd.Dir = root
	cmd.Env = slices.Clip(hostEnv)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list ./...: %v\n%s", err, stderr.String())
	}
	inScope := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, sep)
		if len(f) != 7 {
			t.Fatalf("go list line %q", line)
		}
		path, name, dir := f[0], f[1], f[2]
		goFiles, _ := strconv.Atoi(f[3])
		cgoFiles, _ := strconv.Atoi(f[4])
		if name == "main" || goFiles+cgoFiles == 0 || isInternal(path) {
			continue
		}
		inScope[path] = true
		if reason, ok := scopeExclusions[path]; ok {
			if strings.TrimSpace(reason) == "" {
				t.Errorf("%s is excluded with no reason", path)
			}
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, SnapshotFile)); err != nil {
			t.Errorf("%s can be imported by other modules and has no %s: add a TestExportedAPISnapshot that calls apisnapshot.CheckPackage (docs/development/API_COMPATIBILITY.md), or an entry with a reason in scopeExclusions", path, SnapshotFile)
			continue
		}
		if !callsCheckPackage(t, dir, append(splitList(f[5]), splitList(f[6])...)) {
			t.Errorf("%s has an %s and no test that calls apisnapshot.CheckPackage, so nothing checks it", path, SnapshotFile)
		}
	}
	for path := range scopeExclusions {
		if !inScope[path] {
			t.Errorf("scopeExclusions names %s, which is no longer an importable package with Go files; delete the entry", path)
		}
	}
	if !inScope["github.com/awslabs/ferret-scan/v2/pkg/scan"] || !inScope["github.com/awslabs/ferret-scan/v2/pkg/redact"] {
		t.Fatalf("the scope does not hold pkg/scan and pkg/redact: %v", inScope)
	}
}

func isInternal(path string) bool {
	return strings.Contains(path+"/", "/internal/")
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func callsCheckPackage(t *testing.T, dir string, files []string) bool {
	t.Helper()
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("apisnapshot.CheckPackage(")) {
			return true
		}
	}
	return false
}

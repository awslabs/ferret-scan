// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// #1150 step 2: a rejected `custom_types:` declaration is exit 1 naming the type and the field, in
// every way a config reaches the CLI. These tests run the built binary, because the exit code is the
// contract. Nothing here reads the developer's own configuration: the child gets a scratch home, a
// scratch config directory, and a working directory that holds only what the test wrote.

const customTypesBadConfig = `custom_types:
  - name: ACME_EMPLOYEE_ID
    description: Acme employee number
    patterns: ['\bEMP-[0-9]{6}\b']
    keywords: [employee id]
    keyword_mode: boost
    confidence: 95
    confidence_unlabelled: 95
    examples: {match: ['Employee ID: EMP-000001'], no_match: ['Order number ORD-000001']}
`

const customTypesGoodConfig = `custom_types:
  - name: ACME_EMPLOYEE_ID
    description: Acme employee number
    patterns: ['\bEMP-[0-9]{6}\b']
    keywords: [employee id]
    keyword_mode: boost
    confidence: 95
    confidence_unlabelled: 70
    examples: {match: ['Employee ID: EMP-000001'], no_match: ['Order number ORD-000001']}
`

// customTypesRun runs the shared binary in a scratch directory holding the files given, with a
// scratch home. It returns the exit code and the two streams.
func customTypesRun(t *testing.T, files map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	bin := sharedCLIBinary(t)
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	home := t.TempDir()
	env := []string{
		"HOME=" + home, "USERPROFILE=" + home, "APPDATA=" + home, "XDG_CONFIG_HOME=" + home,
		"FERRET_CONFIG_DIR=" + home, "TMPDIR=" + home, "TEMP=" + home, "TMP=" + home, "NO_COLOR=1",
	}
	if root := os.Getenv("SystemRoot"); root != "" { // Windows needs it to start any process
		env = append(env, "SystemRoot="+root)
	}
	cmd := exec.Command(bin, args...) // #nosec G204 -- bin is built by the test
	cmd.Dir = dir
	cmd.Env = env
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatalf("running %s: %v", bin, err)
	}
	return code, so.String(), se.String()
}

func TestRejectedCustomTypeExitsOne(t *testing.T) {
	files := map[string]string{"input.txt": "nothing to see here\n", "types.yaml": customTypesBadConfig}
	cases := []struct {
		name  string
		files map[string]string
		args  []string
	}{
		{"explicit --config", files, []string{"--config", "types.yaml", "--file", "input.txt"}},
		{"explicit --config in pre-commit mode", files, []string{"--config", "types.yaml", "--pre-commit-mode", "--file", "input.txt"}},
		{"discovered config", map[string]string{"input.txt": "nothing to see here\n", ".ferret-scan.yaml": customTypesBadConfig},
			[]string{"--file", "input.txt"}},
		{"discovered config in pre-commit mode", map[string]string{"input.txt": "nothing to see here\n", ".ferret-scan.yaml": customTypesBadConfig},
			[]string{"--pre-commit-mode", "--allow-project-config", "--file", "input.txt"}},
		{"discovered config on stdin", map[string]string{".ferret-scan.yaml": customTypesBadConfig},
			[]string{"--stdin"}},
		{"--list-profiles", files, []string{"--config", "types.yaml", "--list-profiles"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := customTypesRun(t, tc.files, tc.args...)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}
			for _, want := range []string{"ACME_EMPLOYEE_ID", `"confidence_unlabelled"`, "below confidence"} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr does not contain %q:\n%s", want, stderr)
				}
			}
			if strings.Contains(stderr, "using built-in defaults") || strings.Contains(stderr, "using defaults") {
				t.Errorf("a rejected custom type must not fall back to the defaults:\n%s", stderr)
			}
			if strings.Contains(stderr, "regex values in YAML") {
				t.Errorf("the quoting hint is for YAML escape mistakes, not for this error:\n%s", stderr)
			}
			if strings.TrimSpace(stdout) != "" {
				t.Errorf("nothing may be scanned or printed on stdout, got:\n%s", stdout)
			}
		})
	}
}

// The error class is only custom_types. A config that does not parse still falls back to the
// defaults with a warning when it was discovered, and a valid section loads and scans.
func TestCustomTypesErrorClassIsOnlyCustomTypes(t *testing.T) {
	t.Run("a valid section loads", func(t *testing.T) {
		for _, args := range [][]string{
			{"--config", "types.yaml", "--file", "input.txt", "--no-color"},
			{"--file", "input.txt", "--no-color"},
		} {
			files := map[string]string{"input.txt": "nothing to see here\n", "types.yaml": customTypesGoodConfig}
			if len(args) == 3 {
				files = map[string]string{"input.txt": "nothing to see here\n", ".ferret-scan.yaml": customTypesGoodConfig}
			}
			if code, stdout, stderr := customTypesRun(t, files, args...); code != 0 {
				t.Errorf("%v: exit code = %d, want 0\nstdout: %s\nstderr: %s", args, code, stdout, stderr)
			}
		}
	})
	t.Run("a discovered config that does not parse still falls back", func(t *testing.T) {
		code, _, stderr := customTypesRun(t,
			map[string]string{"input.txt": "nothing to see here\n", ".ferret-scan.yaml": "defaults: [unclosed\n"},
			"--file", "input.txt", "--no-color")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (warning and defaults)\nstderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "failed to load config") {
			t.Errorf("the fallback warning is missing:\n%s", stderr)
		}
	})
}

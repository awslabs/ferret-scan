// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// #1124 part E: the end-to-end gate. Run the built binary in the modes an operator uses to
// debug a scan, and assert that no planted value reaches stderr, the redaction audit log, the
// generated rules file or a report's stdout, unless the run asked for it with --show-match.
// The package-level tests police each type; this one polices the binary.

// sentinels are built at run time so the source holds no whole value. Each line of a fixture
// carries a marker and a bystander word so leaked context shows too.
func payloadSentinels() (values, extras []string) {
	values = []string{
		"123-45-" + "0101",                   // SSN
		"4000-1234-" + "5678-9017",           // card, Luhn-valid
		"qzvorrin.sentinel@" + "example.com", // email
		"203.0.113." + "77",                  // RFC 5737 address
	}
	extras = []string{"ZQXMARK" + "01", "zqxbystander" + "word", "qzvorrin"}
	return
}

func writePayloadFixtures(t *testing.T, dir string, values []string) {
	t.Helper()
	line := func(v string) string {
		return fmt.Sprintf("ZQXMARK01 zqxbystanderword note: %s\nssn is %s here\n", v, v)
	}
	body := ""
	for _, v := range values {
		body += line(v)
	}
	for _, name := range []string{"a.txt", "b.md", "c.log", "d.env", "e.csv", "f.json", "g.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNoPayloadInCLIOutput(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	// Not on Windows for now (#1177). What this asserts is the same Go code on every platform, and
	// the linux and macOS runners assert it. On windows-latest this package under -race already
	// takes 465 to 492 s of go test's 600 s default, because its tests link the CLI 131 times; this
	// test's extra link and dozen process launches took the first run of #1175 past the limit
	// ("panic: test timed out after 10m0s"). Remove this skip once the package builds the binary once.
	if runtime.GOOS == "windows" {
		t.Skip("cmd under -race is at about 80% of the 10m test timeout on windows-latest (#1177); linux and macOS assert this")
	}
	bin := buildForCLIContract(t)
	values, extras := payloadSentinels()
	forms := func(s string) []string {
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, s)
		out := []string{s, hex.EncodeToString([]byte(s))}
		if len(digits) >= 9 {
			out = append(out, digits)
		}
		return out
	}
	var needles []string
	for _, s := range append(append([]string{}, values...), extras...) {
		needles = append(needles, forms(s)...)
	}

	work := t.TempDir()
	in := filepath.Join(work, "in")
	if err := os.Mkdir(in, 0o700); err != nil {
		t.Fatal(err)
	}
	writePayloadFixtures(t, in, values)

	run := func(stdin string, args ...string) (stdout, stderr string) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + work, "FERRET_DEBUG=1", "FERRET_PRECOMMIT=0"}
		if runtime.GOOS == "windows" {
			cmd.Env = append(cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
		}
		cmd.Dir = work
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		_ = cmd.Run()
		return o.String(), e.String()
	}
	count := func(s string) (n int) {
		for _, nd := range needles {
			if strings.Contains(s, nd) {
				n++
			}
		}
		return
	}
	base := func(extra ...string) []string {
		return append([]string{"--file", in, "--recursive", "--confidence", "all", "--limit", "0", "--checks", "all",
			"--config", os.DevNull, "--no-color", "--suppression-file", filepath.Join(work, "rules.yaml")}, extra...)
	}

	// Non-vacuity control: --show-match must print the raw values, else the fixtures prove nothing.
	ctlOut, _ := run("", base("--format", "json", "--show-match", "--verbose")...)
	held := 0
	for _, v := range values {
		if strings.Contains(ctlOut, v) {
			held++
		}
	}
	if held < 3 {
		t.Fatalf("control: --show-match output holds %d of %d planted values; fixtures are vacuous\n%.600s", held, len(values), ctlOut)
	}
	if !strings.Contains(ctlOut, `"files_processed"`) && !strings.Contains(ctlOut, "files_processed") {
		t.Logf("note: control report has no files_processed field")
	}

	hidden, debugLines := 0, 0
	for _, format := range []string{"text", "json", "csv", "yaml", "junit", "sarif", "gitlab-sast"} {
		out, errOut := run("", base("--format", format, "--debug", "--verbose")...)
		if n := count(out); n > 0 {
			t.Errorf("--format %s: stdout holds %d planted forms", format, n)
		}
		if n := count(errOut); n > 0 {
			t.Errorf("--format %s --debug: stderr holds %d planted forms", format, n)
		}
		hidden += strings.Count(out, "[HIDDEN]")
		debugLines += strings.Count(errOut, "\n")
	}
	// The masked paths ran: values are [HIDDEN] in the reports, and --debug wrote a real trace
	// to stderr (so a silent stderr cannot pass as clean).
	if hidden == 0 {
		t.Errorf("control: no [HIDDEN] in any report; the masked paths did not run")
	}
	if debugLines < 7*20 {
		t.Errorf("control: --debug wrote only %d stderr lines over 7 formats; the trace did not run", debugLines)
	}

	// Redaction with an audit log.
	audit := filepath.Join(work, "audit.json")
	outDir := filepath.Join(work, "redacted")
	out, errOut := run("", base("--format", "json", "--enable-redaction", "--redaction-output-dir", outDir,
		"--redaction-audit-log", audit, "--debug", "--verbose")...)
	if n := count(out) + count(errOut); n > 0 {
		t.Errorf("--enable-redaction: stdout/stderr hold %d planted forms", n)
	}
	if b, err := os.ReadFile(audit); err != nil {
		t.Errorf("audit log not written: %v", err)
	} else if n := count(string(b)); n > 0 {
		t.Errorf("audit log holds %d planted forms", n)
	}

	// Stdin, plain and with redaction (the redacted stream is the requested output, so only
	// stderr is checked there).
	var sin strings.Builder
	for _, v := range values {
		fmt.Fprintf(&sin, "ZQXMARK01 zqxbystanderword %s\n", v)
	}
	out, errOut = run(sin.String(), "--stdin", "--config", os.DevNull, "--format", "json", "--debug", "--verbose", "--checks", "all", "--no-color")
	if n := count(out) + count(errOut); n > 0 {
		t.Errorf("--stdin: output holds %d planted forms", n)
	}
	_, errOut = run(sin.String(), "--stdin", "--config", os.DevNull, "--enable-redaction", "--debug", "--verbose", "--checks", "all", "--no-color")
	if n := count(errOut); n > 0 {
		t.Errorf("--stdin --enable-redaction: stderr holds %d planted forms", n)
	}

	// Generated suppression rules.
	rules := filepath.Join(work, "gen-rules.yaml")
	out, errOut = run("", "--file", in, "--recursive", "--confidence", "all", "--limit", "0", "--checks", "all", "--config", os.DevNull,
		"--no-color", "--suppression-file", rules, "--generate-suppressions", "--debug", "--verbose", "--format", "json")
	if n := count(out) + count(errOut); n > 0 {
		t.Errorf("--generate-suppressions: output holds %d planted forms", n)
	}
	if b, err := os.ReadFile(rules); err != nil {
		t.Errorf("rules file not written: %v", err)
	} else if n := count(string(b)); n > 0 {
		t.Errorf("generated rules file holds %d planted forms", n)
	}
}

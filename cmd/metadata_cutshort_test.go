// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// #771, end to end. With METADATA not selected, any coverage cut-short on a metadata-capable file
// (office, PDF, image, audio, video) discarded EVERY finding for the file and the disclosure with
// it: exit 0 under --fail-on-incomplete, an empty stderr, no SARIF notification, no redacted copy.
// The same text as .txt kept its findings and exited 3. These runs are the issue's acceptance
// criteria on the real binary, over containers built in the test.

// cutShortDocx is a minimal .docx: one paragraph per element of paras, plus docProps/core.xml with
// an author, so the file takes the dual-extractor arm a real Word file takes.
func cutShortDocx(t *testing.T, paras []string) []byte {
	t.Helper()
	const w = "http://schemas.openxmlformats.org/"
	var body strings.Builder
	for _, p := range paras {
		body.WriteString(`<w:p><w:r><w:t xml:space="preserve">` + p + `</w:t></w:r></w:p>`)
	}
	parts := [][2]string{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="` + w + `package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
			`<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="` + w + `package/2006/relationships">` +
			`<Relationship Id="rId1" Type="` + w + `officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
			`<Relationship Id="rId2" Type="` + w + `package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`},
		{"word/document.xml", `<w:document xmlns:w="` + w + `wordprocessingml/2006/main"><w:body>` + body.String() + `</w:body></w:document>`},
		{"docProps/core.xml", `<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="` + w +
			`package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Sample Author</dc:creator></cp:coreProperties>`},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		f, err := zw.Create(p[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(p[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// cutShortEmails is the issue's small fixture: ten addresses under the reserved example.com.
func cutShortEmails() []string {
	paras := make([]string, 0, 10)
	for i := 1; i <= 10; i++ {
		paras = append(paras, fmt.Sprintf("Contact user%05d@example.com for the record.", i))
	}
	return paras
}

// cutShortFiller is the neutral 1,150-byte paragraph the issue's generator uses: plain
// English, nothing any validator reports.
func cutShortFiller() string {
	return strings.Repeat("the quarterly report covers routine operational matters for the period under review ", 14)[:1150]
}

// cutShortBudgetFiller is cutShortFiller with one digit in every phrase: the same 1,150 bytes,
// and as neutral. PHONE skips a line that holds no ASCII digit (#1114), and the budget runs need
// PHONE to read every line: see cutShortBudgetParas.
func cutShortBudgetFiller() string {
	return strings.Repeat("the quarterly report covers routine operational matters for the period under review in section 4 ", 14)[:1150]
}

// cutShortBudgetParas is the small fixture's ten addresses followed by about 1 MB of
// filler. The size is for the time-budget runs, not the findings: a 1ns budget is a
// timer, not an already-expired deadline, on a clock as coarse as Windows's (ticks of
// 0.5-15.6 ms), and a validator over ten short lines finishes before the timer fires,
// so the budget never shows. The budgeted validator must still be polling its context
// (once per 256 lines) well after the timer fires, with a margin over the tick plus the
// runtime's timer dispatch. That is a property of the validator as much as of the size:
// over this filler PHONE's pass takes 400-600 ms (measured, dev host), SSN's about
// 35 ms, because the filler holds no digit run for SSN to examine. Every budget run
// here therefore budgets PHONE. The digit in the filler is what keeps PHONE reading: over
// the digit-free cutShortFiller its pass takes about 5 ms since #1114, and the 1ns runs
// then passed on Linux and macOS, where 1ns has expired before the validator starts, and
// failed on windows-latest. TestCutShortBudgetFixtureOutlastsACoarseClock holds the premise
// on every platform. Well under CLOUD_RESOURCES's 5 MB cap, so the only
// cut-short in these runs is the budget. The deflated .docx is a few KB.
func cutShortBudgetParas() []string {
	paras := cutShortEmails()
	filler := cutShortBudgetFiller()
	for i := 0; i < 900; i++ {
		paras = append(paras, filler)
	}
	return paras
}

// cutShortCapParas is the issue's cap fixture: one address, then 4,560 copies of a neutral
// 1,150-byte filler, which puts the body at 5,248,606 bytes, just over CLOUD_RESOURCES's
// 5,242,880-byte cap. The deflated .docx is about 28 KB.
func cutShortCapParas() []string {
	filler := cutShortFiller()
	paras := []string{"Contact user00001@example.com for the record."}
	for i := 0; i < 4560; i++ {
		paras = append(paras, filler)
	}
	return paras
}

type cutShortRun struct {
	rc     int
	stdout string
	stderr string
	report struct {
		Stats struct {
			FilesNotExamined int `json:"files_not_examined"`
		} `json:"stats"`
		Results []struct {
			Filename string `json:"filename"`
		} `json:"results"`
	}
}

func runCutShort(t *testing.T, bin, dir string, args ...string) cutShortRun {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = isolatedEnv(t, dir)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	r := cutShortRun{stdout: so.String(), stderr: se.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		r.rc = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	if strings.HasPrefix(strings.TrimSpace(r.stdout), "{") {
		if jerr := json.Unmarshal([]byte(r.stdout), &r.report); jerr != nil {
			t.Fatalf("parse JSON report: %v\nstdout: %.400s", jerr, r.stdout)
		}
	}
	return r
}

func writeCutShortFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestCutShortBudgetFixtureOutlastsACoarseClock holds the premise of every PHONE=1ns run in this
// package where it can be seen on any platform. Those runs need PHONE to be still reading the
// budget fixture when the 1ns budget fires. On Windows that is up to one clock tick (15.6 ms)
// after the validator starts; on Linux and macOS it is before it starts, so there a fixture PHONE
// finishes in 5 ms passes every one of those runs, and fails only on windows-latest (#1114's line
// gate over the digit-free filler did exactly that). A 100 ms budget is a timer on every
// platform, about six ticks: if PHONE finishes the fixture inside it, this fails here too and
// says why. Measured on the dev host, PHONE reads the fixture for about 440 ms.
func TestCutShortBudgetFixtureOutlastsACoarseClock(t *testing.T) {
	bin := buildForExitTest(t)
	dir := t.TempDir()
	txt := writeCutShortFile(t, dir, "budget.txt", []byte(strings.Join(cutShortBudgetParas(), "\n")+"\n"))
	run := runCutShort(t, bin, dir, "--file", txt, "--checks", "EMAIL,PHONE", "--validator-budget", "PHONE=100ms",
		"--fail-on-incomplete", "--format", "json", "--confidence", "all", "--limit", "0", "--config", os.DevNull)
	if run.rc != 3 {
		t.Fatalf("PHONE finished the budget fixture inside a 100 ms budget: rc %d, want 3. The PHONE=1ns runs "+
			"of this package then pass where 1ns has expired before the validator starts (Linux, macOS) and fail "+
			"where it is a timer (Windows). Give cutShortBudgetFiller text that PHONE has to read.\nstderr: %s",
			run.rc, run.stderr)
	}
}

func TestMetadataCapableFileKeepsFindingsOnACutShort(t *testing.T) {
	bin := buildForExitTest(t)
	jsonArgs := []string{"--fail-on-incomplete", "--format", "json", "--confidence", "all", "--limit", "0", "--config", os.DevNull}

	t.Run("budget docx", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		docx := writeCutShortFile(t, dir, "small.docx", cutShortDocx(t, cutShortBudgetParas()))

		control := runCutShort(t, bin, dir, append([]string{"--file", docx, "--checks", "EMAIL,PHONE"}, jsonArgs...)...)
		if control.rc != 0 || len(control.report.Results) != 10 {
			t.Fatalf("control (no budget): rc %d, %d findings; want rc 0, 10\nstderr: %s", control.rc, len(control.report.Results), control.stderr)
		}

		run := runCutShort(t, bin, dir, append([]string{"--file", docx, "--checks", "EMAIL,PHONE",
			"--validator-budget", "PHONE=1ns"}, jsonArgs...)...)
		if run.rc != 3 || len(run.report.Results) != 10 || run.report.Stats.FilesNotExamined != 1 {
			t.Errorf("PHONE=1ns on a .docx without METADATA: rc %d, %d findings, files_not_examined %d; "+
				"want rc 3, 10, 1. PHONE's budget never touched EMAIL, so losing its findings, or exiting 0, "+
				"reports a partly scanned file as clean.\nstderr: %s",
				run.rc, len(run.report.Results), run.report.Stats.FilesNotExamined, run.stderr)
		}
	})

	t.Run("cap docx", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		docx := writeCutShortFile(t, dir, "cap.docx", cutShortDocx(t, cutShortCapParas()))

		control := runCutShort(t, bin, dir, append([]string{"--file", docx, "--checks", "EMAIL"}, jsonArgs...)...)
		if control.rc != 0 || len(control.report.Results) != 1 {
			t.Fatalf("control (EMAIL only): rc %d, %d findings; want rc 0, 1", control.rc, len(control.report.Results))
		}

		// No budget at all: CLOUD_RESOURCES declines the oversize body, which is the #414 disclosure
		// that #424 turned into a total loss on metadata-capable files.
		run := runCutShort(t, bin, dir, append([]string{"--file", docx, "--checks", "EMAIL,CLOUD_RESOURCES"}, jsonArgs...)...)
		if run.rc != 3 || len(run.report.Results) != 1 {
			t.Errorf("EMAIL,CLOUD_RESOURCES on a .docx over the size cap: rc %d, %d findings; want rc 3, 1\nstderr: %s",
				run.rc, len(run.report.Results), run.stderr)
		}
		if !strings.Contains(run.stderr, "byte cap") {
			t.Errorf("stderr does not name the cap that fired:\n%s", run.stderr)
		}
	})

	t.Run("docx and txt directory", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		scanDir := filepath.Join(dir, "in")
		if err := os.Mkdir(scanDir, 0o750); err != nil {
			t.Fatal(err)
		}
		writeCutShortFile(t, scanDir, "small.docx", cutShortDocx(t, cutShortBudgetParas()))
		writeCutShortFile(t, scanDir, "small.txt", []byte(strings.Join(cutShortBudgetParas(), "\n")+"\n"))

		run := runCutShort(t, bin, dir, append([]string{"--file", scanDir, "--recursive", "--checks", "EMAIL,PHONE",
			"--validator-budget", "PHONE=1ns"}, jsonArgs...)...)
		files := map[string]int{}
		for _, r := range run.report.Results {
			files[r.Filename]++
		}
		if run.rc != 3 || files["small.docx"] != 10 || files["small.txt"] != 10 {
			t.Errorf("rc %d, findings per file %v; want rc 3 and 10 in each: the .docx was reported "+
				"clean while its .txt twin was disclosed\nstderr: %s", run.rc, files, run.stderr)
		}
		if !strings.Contains(run.stderr, "2 of 2 files") {
			t.Errorf("stderr does not count both files as not fully examined:\n%s", run.stderr)
		}
	})

	t.Run("precommit profile", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		docx := writeCutShortFile(t, dir, "small.docx", cutShortDocx(t, cutShortBudgetParas()))

		// The built-in precommit profile's checks omit METADATA (internal/config), as does the
		// examples/ferret.yaml one.
		//
		// The budget is on PHONE, as in every other budget run here, not on SSN as in the issue's
		// acceptance row. Both are in the profile's list and neither reports anything on this
		// fixture, so the outcome is the same ten EMAIL findings either way; what differs is how
		// long each validator keeps polling its context (every 256 lines, see
		// execguard.LineLoopCancelled). SSN's pass over the fixture takes about 35 ms on the dev
		// host (the filler has no digit runs for it to work on): the largest budget it still
		// observes under this profile is 30 ms. PHONE's pass takes 400-600 ms and it observes a
		// 400 ms budget. On the Windows CI runner the 1ns timer fired after SSN's last poll, so
		// the run returned rc 0 with the findings intact, while the PHONE runs were cut every time.
		run := runCutShort(t, bin, dir, append([]string{"--file", docx, "--profile", "precommit",
			"--validator-budget", "PHONE=1ns"}, jsonArgs...)...)
		if run.rc != 3 || len(run.report.Results) != 10 {
			t.Errorf("--profile precommit with PHONE=1ns: rc %d, %d findings; want rc 3, 10\nstderr: %s",
				run.rc, len(run.report.Results), run.stderr)
		}
	})

	t.Run("redaction", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		docx := writeCutShortFile(t, dir, "small.docx", cutShortDocx(t, cutShortBudgetParas()))
		out := filepath.Join(dir, "redacted")

		run := runCutShort(t, bin, dir, append([]string{"--file", docx, "--checks", "EMAIL,PHONE",
			"--validator-budget", "PHONE=1ns", "--enable-redaction", "--redaction-output-dir", out,
			"--redaction-strategy", "simple"}, jsonArgs...)...)
		if run.rc != 3 {
			t.Errorf("rc %d, want 3\nstderr: %s", run.rc, run.stderr)
		}
		var copies []string
		_ = filepath.Walk(out, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.HasSuffix(p, ".docx") {
				copies = append(copies, p)
			}
			return nil
		})
		if len(copies) != 1 {
			t.Fatalf("redacted copies: %v, want exactly one. A scan that reports nothing writes no copy, "+
				"so the operator is left holding the original.", copies)
		}
		zr, err := zip.OpenReader(copies[0])
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		address := regexp.MustCompile(`user\d{5}@example\.com`)
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			_, _ = b.ReadFrom(rc)
			rc.Close()
			if n := len(address.FindAll(b.Bytes(), -1)); n != 0 {
				t.Errorf("%s in the redacted copy still holds %d cleartext addresses", f.Name, n)
			}
		}
	})

	t.Run("sarif", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		docx := writeCutShortFile(t, dir, "small.docx", cutShortDocx(t, cutShortBudgetParas()))
		sarif := filepath.Join(dir, "out.sarif")

		run := runCutShort(t, bin, dir, "--file", docx, "--checks", "EMAIL,PHONE", "--validator-budget", "PHONE=1ns",
			"--fail-on-incomplete", "--format", "sarif", "--output", sarif, "--confidence", "all", "--limit", "0",
			"--config", os.DevNull)
		raw, err := os.ReadFile(sarif) // #nosec G304 -- test temp dir
		if err != nil {
			t.Fatalf("no SARIF written: %v\nstderr: %s", err, run.stderr)
		}
		var doc struct {
			Runs []struct {
				Results     []json.RawMessage `json:"results"`
				Invocations []struct {
					Notifications []json.RawMessage `json:"toolExecutionNotifications"`
				} `json:"invocations"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Runs) != 1 {
			t.Fatalf("parse SARIF: %v (runs %d)", err, len(doc.Runs))
		}
		notes := 0
		for _, inv := range doc.Runs[0].Invocations {
			notes += len(inv.Notifications)
		}
		if len(doc.Runs[0].Results) != 10 || notes == 0 {
			t.Errorf("SARIF has %d results and %d toolExecutionNotifications; want 10 and at least 1, "+
				"or a code-scanning consumer sees a clean, complete run", len(doc.Runs[0].Results), notes)
		}
	})

	t.Run("METADATA budget", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		docx := writeCutShortFile(t, dir, "small.docx", cutShortDocx(t, cutShortEmails()))

		control := runCutShort(t, bin, dir, append([]string{"--file", docx, "--checks", "METADATA"}, jsonArgs...)...)
		if control.rc != 0 || len(control.report.Results) != 1 {
			t.Fatalf("control: rc %d, %d findings; want rc 0, 1", control.rc, len(control.report.Results))
		}
		// Accepted and ignored before #771: the same one finding at rc 0.
		for _, spec := range []string{"METADATA=1ns", "all=1ns"} {
			run := runCutShort(t, bin, dir, append([]string{"--file", docx, "--checks", "METADATA",
				"--validator-budget", spec}, jsonArgs...)...)
			if run.rc == 0 && runtime.GOOS == "windows" {
				// The one metadata item of a .docx takes microseconds, and a 1ns budget is a
				// timer, not an already-expired deadline, on Windows's 0.5-15.6 ms clock; no
				// fixture can make that item outlast the tick. The deterministic proof that
				// the budget is read under METADATA and reported after the last item is
				// TestMetadataBudgetIsHonoured (internal/validators), which uses a sleeping
				// item against a 50 ms budget.
				t.Skipf("--validator-budget %s did not expire within one clock tick on %s", spec, runtime.GOOS)
			}
			if run.rc != 3 {
				t.Errorf("--validator-budget %s with --checks METADATA: rc %d with %d findings; want rc 3. "+
					"An accepted budget that does nothing is the silently ignored budget the flag promises "+
					"not to have.", spec, run.rc, len(run.report.Results))
			}
		}
	})

	t.Run("help", func(t *testing.T) {
		t.Parallel()
		run := runCutShort(t, bin, t.TempDir(), "--help")
		var line string
		for _, l := range strings.Split(run.stdout+run.stderr, "\n") {
			if strings.Contains(l, "--validator-budget") && strings.Contains(l, "NAME=DURATION") {
				line = l
			}
		}
		if !strings.Contains(line, "METADATA") || !strings.Contains(line, "between metadata items") {
			t.Errorf("--help does not say how a METADATA budget applies:\n%s", line)
		}
	})
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The two input channels read one input the same way and write it back the same way (#1254, #1255).
//
// Each input goes through --file with redaction, which writes a copy, and through --stdin with
// redaction, which writes the redacted stream. Both must report the same findings, and the copy and
// the stream must be the same bytes: the original with the SSN masked and every other byte as it was,
// a byte that is not valid UTF-8 and a single-byte letter included. A writer that decided the encoding
// again, on bytes of its own choosing, fails it: the copy of the Latin-1 file whose first 512 bytes
// are ASCII came back as UTF-8, and the UTF-8 file with one bad byte after them came back encoded
// twice, at exit 0 (#1254); and a scan that read the UTF-8 files with a stray byte as single-byte
// reported no SSN on the en-dash row (#1255).
//
// Inputs with a byte order mark (standard input drops it, as documented) or NUL bytes (standard input
// refuses them) are left to the redactor's own test. Every value is synthetic.
func TestStdinAndTheFilePathReadAndWriteOneInputTheSameWay(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	bin := buildScanner(t)

	names := "Employee record for Zo\u00eb Br\u00fcckner, caf\u00e9 account\n"
	latin1 := []byte("Employee record for Zo\xeb Br\xfcckner, caf\xe9 account\n")
	ssn := "SSN 130-07-5728 on file\n"
	dashSSN := "SSN 130\u201307\u20135728 on file\n"
	fill := strings.Repeat("plain filler line with nothing to report in it\n", 14) // 658 bytes of ASCII
	cases := map[string][]byte{
		"latin1-early.txt":    append(append([]byte{}, latin1...), ssn+fill...),
		"latin1-late.txt":     append([]byte(ssn+fill), latin1...),
		"utf8-control.txt":    []byte(names + ssn + fill),
		"utf8-late-byte.txt":  []byte(names + ssn + fill + "ref \xff\n"),
		"utf8-early-byte.txt": []byte("note \xff for the file\n" + dashSSN + names),
		"utf8-cut-end.txt":    []byte(names + dashSSN + "end \xf0\x9f\x98"),
	}
	const token = "[SSN-REDACTED]"

	type report struct {
		Results []struct {
			Type       string `json:"type"`
			LineNumber int    `json:"line_number"`
		} `json:"results"`
	}
	summary := func(t *testing.T, out []byte) string {
		t.Helper()
		var r report
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatalf("parsing findings: %v\n%s", err, out)
		}
		var s []string
		for _, f := range r.Results {
			s = append(s, f.Type+"@"+strconv.Itoa(f.LineNumber))
		}
		return strings.Join(s, ",")
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			emptyCfg := filepath.Join(dir, "emptycfg")
			if err := os.MkdirAll(emptyCfg, 0o750); err != nil {
				t.Fatal(err)
			}
			env := append(os.Environ(), "FERRET_CONFIG_DIR="+emptyCfg)
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}

			byFile := exec.Command(bin, "--file", name, "--config", os.DevNull, "--checks", "SSN",
				"--enable-redaction", "--redaction-strategy", "simple", "--redaction-output-dir", "out",
				"--format", "json", "--limit", "0")
			byFile.Dir, byFile.Env = dir, env
			fileOut, _ := byFile.Output() // the report is what is read; the exit code is not asserted
			copied := findOnlyFile(t, filepath.Join(dir, "out"))

			byStdin := exec.Command(bin, "--stdin", "--config", os.DevNull, "--checks", "SSN",
				"--enable-redaction", "--redaction-strategy", "simple", "--format", "json", "--limit", "0")
			byStdin.Dir, byStdin.Env = dir, env
			byStdin.Stdin = bytes.NewReader(raw)
			var stream, findings bytes.Buffer
			byStdin.Stdout, byStdin.Stderr = &stream, &findings
			_ = byStdin.Run()

			if got, want := summary(t, findings.Bytes()), summary(t, fileOut); got != want || want == "" {
				t.Errorf("stdin reported [%s], the file path [%s]: the channel changed what the scan read", got, want)
			}
			want := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("130-07-5728"), []byte(token)),
				[]byte("130\u201307\u20135728"), []byte(token))
			if !bytes.Equal(copied, want) {
				t.Errorf("the redacted copy differs from the original outside the SSN:\n got %q\nwant %q", copied, want)
			}
			if !bytes.Equal(stream.Bytes(), want) {
				t.Errorf("the redacted stream differs from the original outside the SSN:\n got %q\nwant %q", stream.Bytes(), want)
			}
		})
	}
}

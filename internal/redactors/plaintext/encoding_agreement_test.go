// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package plaintext_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
)

// The redacted copy of a text file is written in the encoding the scan read it in, and differs from
// the original in the masked value only (#1254, #1255). Driven through core.RedactFile, which is the
// CLI's file path: the file router, the plaintext preprocessor's decision carried on the extracted
// content, the validators, RedactContent and the read-back floor. The SSN and the names are made up.

const (
	agreementSSN   = "130-07-5728"
	agreementToken = "[SSN-REDACTED]" // the simple strategy's rendering of an SSN
)

// encodingFiles are the inputs whose copy the redactor used to write in a different encoding than
// the scan read: the four files of #1254 (a byte above 127 inside or after the first 512 bytes, in
// Latin-1 and in UTF-8 with one bad byte), and the other readings DecodeText makes.
func encodingFiles() map[string][]byte {
	names := "Employee record for Zo\u00eb Br\u00fcckner, caf\u00e9 account, na\u00efve r\u00e9sum\u00e9\n"
	ssn := []byte("SSN " + agreementSSN + " on file\n")
	fill := bytes.Repeat([]byte("plain filler line with nothing to report in it\n"), 14) // 658 bytes of ASCII
	end := []byte("end of the record\n")
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	latin1 := func(s string) []byte {
		b, ok := []byte(nil), true
		for _, r := range s {
			if r > 0xFF {
				ok = false
			}
			b = append(b, byte(r))
		}
		if !ok {
			panic("not Latin-1")
		}
		return b
	}
	return map[string][]byte{
		"latin1-early.txt":   cat(latin1(names), ssn, fill, end),
		"latin1-late.txt":    cat(ssn, fill, latin1(names), end), // #1254: first 512 bytes ASCII
		"utf8-control.txt":   cat([]byte(names), ssn, fill, end),
		"utf8-late-byte.txt": cat([]byte(names), ssn, fill, []byte("ref \xff\n"), end), // #1254 and #1255
		"utf8-early-byte.txt": cat([]byte("note \xff for the file\n"),
			[]byte("SSN 130\u201307\u20135728 on file\n"), []byte(names), ssn, end), // #1255's row
		"utf8-bom-byte.txt": cat([]byte{0xEF, 0xBB, 0xBF}, []byte("note \xff\n"), []byte(names), ssn),
		"utf8-cut-end.txt":  cat([]byte(names), ssn, []byte("end \xf0\x9f\x98")),
		"utf16le-bom.txt":   preprocessors.EncodeFromUTF8(names+string(ssn), preprocessors.EncodingUTF16LE),
	}
}

// expectedCopy is the original with each copy of the SSN, in ASCII and with en dashes, replaced by
// the token, spelled in the file's own encoding: what a copy that changes the masked value only must
// be.
func expectedCopy(raw []byte, enc preprocessors.TextEncoding) []byte {
	if enc == preprocessors.EncodingUTF16LE {
		return bytes.ReplaceAll(raw,
			preprocessors.EncodeFromUTF8(agreementSSN, preprocessors.EncodingUTF16LENoBOM),
			preprocessors.EncodeFromUTF8(agreementToken, preprocessors.EncodingUTF16LENoBOM))
	}
	out := bytes.ReplaceAll(raw, []byte(agreementSSN), []byte(agreementToken))
	return bytes.ReplaceAll(out, []byte(strings.ReplaceAll(agreementSSN, "-", "\u2013")), []byte(agreementToken))
}

func TestTheCopyIsWrittenInTheEncodingTheScanRead(t *testing.T) {
	for name, raw := range encodingFiles() {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := core.RedactFile(core.RedactConfig{
				FilePath:  path,
				OutputDir: filepath.Join(dir, "out"),
				Strategy:  "simple",
				Checks:    []string{"SSN"},
				Config:    config.LoadConfigOrDefault(""),
				LogWriter: io.Discard,
			})
			if err != nil {
				t.Fatalf("RedactFile: %v", err)
			}
			if len(res.Matches) == 0 || res.RedactedFilePath == "" {
				t.Fatalf("no SSN reported or no copy written (%d matches), so the copy cannot be judged", len(res.Matches))
			}
			copied, err := os.ReadFile(res.RedactedFilePath)
			if err != nil {
				t.Fatal(err)
			}

			_, scan := preprocessors.DecodeText(raw)
			_, written := preprocessors.DecodeText(copied)
			if written.Encoding != scan.Encoding {
				t.Errorf("the scan read the file as %v and the copy is %v: the writer decided the encoding "+
					"again, on other bytes than the scan (#1254)", scan.Encoding, written.Encoding)
			}
			if want := expectedCopy(raw, scan.Encoding); !bytes.Equal(copied, want) {
				t.Errorf("the copy differs from the original outside the masked value\n got % x\nwant % x",
					firstDifference(copied, want), firstDifference(want, copied))
			}
			if bytes.Contains(copied, []byte(agreementSSN)) {
				t.Error("the SSN survived")
			}
		})
	}
}

// firstDifference returns a window of a around the first byte where a and b differ.
func firstDifference(a, b []byte) []byte {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	start, end := i-8, i+24
	if start < 0 {
		start = 0
	}
	if end > len(a) {
		end = len(a)
	}
	if start > end {
		return nil
	}
	return a[start:end]
}

// TestAValueHoldingAByteIsMaskedAndEveryOtherByteWrittenBack: the reported value holds a byte that is
// not valid UTF-8, so the redactor locates it by a text holding U+FFFD; every other such byte of the
// file is still written back where it was, under each strategy.
func TestAValueHoldingAByteIsMaskedAndEveryOtherByteWrittenBack(t *testing.T) {
	// The documentation's example key with one byte changed, after a label with a no-break space: the
	// issue's library case. The line with an en dash is the issue's too; without a second character
	// the normalized pass folds, the key is not reported at all, on main as here.
	key := "wJalrXUtnFEMI/K7MDENG/bPxRfi\xffCYEXAMPLEKEY"
	raw := []byte("note \xfe for the file\n" +
		"aws_secret_access_key\u00a0= " + key + "\n" +
		"See pages 10\u201312.\n" +
		"the same key again: " + key + "\n" +
		"caf\u00e9 cr\u00e8me br\u00fbl\u00e9e and \xff once more\n")
	for _, strategy := range []string{"simple", "format_preserving", "synthetic"} {
		t.Run(strategy, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "key.txt")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := core.RedactFile(core.RedactConfig{
				FilePath: path, OutputDir: filepath.Join(dir, "out"), Strategy: strategy,
				Checks: []string{"SECRETS"}, Config: config.LoadConfigOrDefault(""), LogWriter: io.Discard,
			})
			if err != nil {
				t.Fatalf("RedactFile: %v", err)
			}
			var held int
			for _, m := range res.Matches {
				if strings.Contains(m.Text, "\uFFFD") {
					held++
				}
			}
			if held == 0 {
				t.Fatalf("no finding holds the replaced byte (%d findings), so this case tests nothing", len(res.Matches))
			}
			copied, err := os.ReadFile(res.RedactedFilePath)
			if err != nil {
				t.Fatal(err)
			}
			lines := bytes.Split(copied, []byte("\n"))
			if len(lines) != 6 {
				t.Fatalf("the copy has %d lines, want 6: %q", len(lines), copied)
			}
			for _, k := range []int{0, 2, 4} {
				if want := bytes.Split(raw, []byte("\n"))[k]; !bytes.Equal(lines[k], want) {
					t.Errorf("line %d holds no finding and changed:\n got %q\nwant %q", k+1, lines[k], want)
				}
			}
			for _, part := range []string{"wJalrXUtnFEMI", "CYEXAMPLEKEY"} {
				if bytes.Contains(copied, []byte(part)) {
					t.Errorf("part of the key survived: %q", copied)
				}
			}
		})
	}
}

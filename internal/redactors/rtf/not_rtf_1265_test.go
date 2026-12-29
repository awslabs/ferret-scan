// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package rtf

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1265, point 2: a file named .rtf that never was RTF gets the copy the same bytes named .txt get,
// in the file's own encoding. Before, the copy was written and then refused for "no longer RTF", which
// the original was not either, so no copy remained.

func le16(s string, bom bool) []byte {
	var out []byte
	if bom {
		out = append(out, 0xFF, 0xFE)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func TestACopyOfATextFileNamedRTFIsWritten(t *testing.T) {
	text := "Prepared by Zo\u00eb.\r\nSocial Security Number " + ssn + " is on file.\r\n"
	latin1 := make([]byte, 0, len(text))
	for _, r := range text {
		latin1 = append(latin1, byte(r))
	}
	for _, tc := range []struct {
		name string
		data []byte
		head []byte // the first bytes the copy must keep: the byte order mark of the original
	}{
		{"utf8", []byte(text), nil},
		{"utf8-bom", append([]byte("\xef\xbb\xbf"), text...), []byte("\xef\xbb\xbf")},
		{"utf16le-bom", le16(text, true), []byte{0xFF, 0xFE}},
		{"utf16le-nobom", le16(text, false), nil},
		{"cp1252", latin1, nil},
	} {
		for _, strategy := range []redactors.RedactionStrategy{
			redactors.RedactionSimple, redactors.RedactionFormatPreserving, redactors.RedactionSynthetic,
		} {
			t.Run(fmt.Sprintf("%s/%v", tc.name, strategy), func(t *testing.T) {
				r, dir := newRedactor(t)
				if strategy == redactors.RedactionSynthetic {
					r.SetSyntheticScope(redactors.NewSyntheticScope())
				}
				in := filepath.Join(dir, "note.rtf")
				if err := os.WriteFile(in, tc.data, 0o600); err != nil {
					t.Fatal(err)
				}
				out := filepath.Join(dir, "out", "note.rtf")
				res, err := r.RedactDocument(in, out, []detector.Match{
					{Text: ssn, Type: "SSN", Confidence: 100, Validator: "ssn"},
				}, strategy)
				if err != nil {
					t.Fatalf("RedactDocument: %v", err)
				}
				written := res.RedactedFilePath
				if written == "" {
					written = out
				}
				got, err := os.ReadFile(written) // #nosec G304 -- test-local path
				if err != nil {
					t.Fatalf("no copy: %v", err)
				}
				// The value is gone in the file's own encoding, and the rest of the file is as it was.
				if bytes.Contains(got, []byte(ssn)) || bytes.Contains(got, le16(ssn, false)) {
					t.Errorf("the value is still in the copy: %q", got)
				}
				if !bytes.HasPrefix(got, tc.head) {
					t.Errorf("the copy lost the original's first bytes %x: starts %x", tc.head, got[:min(4, len(got))])
				}
				if !strings.HasPrefix(tc.name, "utf16") && !bytes.Contains(got, []byte("Social Security Number ")) {
					t.Errorf("the rest of the text was changed: %q", got)
				}
				if bytes.Contains(tc.data, []byte{0}) != bytes.Contains(got, []byte{0}) {
					t.Errorf("the copy is not in the original's encoding: %q", got)
				}
			})
		}
	}
}

// Decoys: a document behind a UTF-8 byte order mark is still RTF, a file that cannot be read is treated
// as RTF (so every check below stays in force for it), and a real RTF document is redacted as RTF.
func TestARealRTFDocumentKeepsTheSignatureCheck(t *testing.T) {
	dir := t.TempDir()
	for name, want := range map[string]bool{
		"a.rtf":   true,
		"bom.rtf": true,
		"txt.rtf": false,
		"u16.rtf": false,
		"nl.rtf":  false, // a line break before the signature: #1265 point 3, left for a decision
		"":        true,  // not readable
	} {
		p := filepath.Join(dir, name)
		switch name {
		case "a.rtf":
			if err := os.WriteFile(p, []byte(verbatimRTF), 0o600); err != nil {
				t.Fatal(err)
			}
		case "bom.rtf":
			if err := os.WriteFile(p, []byte("\xef\xbb\xbf"+verbatimRTF), 0o600); err != nil {
				t.Fatal(err)
			}
		case "txt.rtf":
			if err := os.WriteFile(p, []byte("Employee SSN: "+ssn), 0o600); err != nil {
				t.Fatal(err)
			}
		case "u16.rtf":
			if err := os.WriteFile(p, le16(verbatimRTF, true), 0o600); err != nil {
				t.Fatal(err)
			}
		case "nl.rtf":
			if err := os.WriteFile(p, []byte("\r\n"+verbatimRTF), 0o600); err != nil {
				t.Fatal(err)
			}
		default:
			p = filepath.Join(dir, "missing.rtf")
		}
		if got := startsLikeRTF(p); got != want {
			t.Errorf("startsLikeRTF(%q) = %v, want %v", name, got, want)
		}
	}

	r, d := newRedactor(t)
	in := write(t, d, "doc.rtf", verbatimRTF)
	out := filepath.Join(d, "out", "doc.rtf")
	_, err := r.RedactDocument(in, out, []detector.Match{
		{Text: ssn, Type: "SSN", Confidence: 100, Validator: "ssn"},
	}, redactors.RedactionSimple)
	if err != nil {
		t.Fatalf("RTF redaction: %v", err)
	}
	b, _ := os.ReadFile(out)
	if !bytes.HasPrefix(b, []byte(`{\rtf`)) || bytes.Contains(b, []byte(ssn)) {
		t.Errorf("RTF copy: %q", b)
	}
}

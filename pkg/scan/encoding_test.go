// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

// ScanText reads text that is not valid UTF-8 the way the CLI reads a file holding the same bytes,
// and RedactText reads it the same way to mask what ScanText found (#1255). Values are synthetic; the
// key is the example key of the AWS documentation with one byte changed.

const strayByte = "\xff"

var libraryTexts = map[string]string{
	"an SSN with en dashes, the byte before it on its line": "note " + strayByte + " SSN 130\u201307\u20135728 on file\n",
	"a key that holds the byte, after a label with a no-break space": "aws_secret_access_key\u00a0= wJalrXUtnFEMI/K7MDENG/bPxRfi" +
		strayByte + "CYEXAMPLEKEY\nSee pages 10\u201312.\n",
	"a resource name with the byte right after it": "role arn:aws:iam::123456789012:role/Admin" + strayByte + " on file\n",
	"a Latin-1 name": "Attending physician: Dr. Jos\xe9 Garc\xeda signed the form\nSSN 130-07-5728 on file\n",
}

type findingKey struct {
	Type string
	Line int
	Text string
}

func keys(fs []Finding) []findingKey {
	out := make([]findingKey, 0, len(fs))
	for _, f := range fs {
		out = append(out, findingKey{f.Type, f.LineNumber, f.Text})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Text < out[j].Text
	})
	return out
}

func TestScanTextReadsTextAsTheFilePathDoes(t *testing.T) {
	want := map[string]string{
		"an SSN with en dashes, the byte before it on its line":          "SSN",
		"a key that holds the byte, after a label with a no-break space": "API_KEY_OR_SECRET",
		"a resource name with the byte right after it":                   "AWS_ARN",
		"a Latin-1 name": "PERSON_NAME",
	}
	for name, text := range libraryTexts {
		t.Run(name, func(t *testing.T) {
			res, err := ScanText(context.Background(), text, TextOptions{DisableConfigDiscovery: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range res.Findings {
				for field, s := range map[string]string{"Text": f.Text, "ContextBefore": f.ContextBefore,
					"ContextAfter": f.ContextAfter, "FullLine": f.FullLine} {
					if !utf8.ValidString(s) {
						t.Errorf("%s finding's %s holds a byte that is not valid UTF-8: %q", f.Type, field, s)
					}
				}
				found = found || f.Type == want[name]
			}
			if !found {
				t.Errorf("no %s finding: %+v", want[name], keys(res.Findings))
			}

			// The same bytes as a file: the same findings.
			path := filepath.Join(t.TempDir(), "in.txt")
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			fileRes, err := ScanFile(context.Background(), path, FileOptions{DisableConfigDiscovery: true})
			if err != nil {
				t.Fatal(err)
			}
			got, wantKeys := keys(res.Findings), keys(fileRes.Findings)
			if len(got) != len(wantKeys) {
				t.Fatalf("ScanText %+v, the file %+v", got, wantKeys)
			}
			for i := range got {
				if got[i] != wantKeys[i] {
					t.Errorf("finding %d: ScanText %+v, the file %+v", i, got[i], wantKeys[i])
				}
			}
		})
	}
}

func TestRedactTextReadsTextAsScanTextDoes(t *testing.T) {
	// A second byte that is not valid UTF-8 on a line of its own, with two accented letters beside it
	// so a UTF-8 text stays mostly UTF-8 (two more characters for one more byte) and a single-byte one
	// stays single-byte. Either way the line comes back as ScanText read it, valid UTF-8: U+FFFD for the
	// byte in a UTF-8 text, the letter of the same number in a single-byte one.
	const trailing = "trailing \xfe stays, caf\u00e9 cr\u00e8me\n"
	for name, text := range libraryTexts {
		wantTrailing := "trailing \uFFFD stays, caf\u00e9 cr\u00e8me\n"
		if name == "a Latin-1 name" {
			wantTrailing = "trailing \u00fe stays, caf\u00c3\u00a9 cr\u00c3\u00a8me\n" // the UTF-8 letters after Latin-1 text are read byte for byte, as the CLI reads the file
		}
		text := text + trailing
		t.Run(name, func(t *testing.T) {
			res, err := ScanText(context.Background(), text, TextOptions{DisableConfigDiscovery: true})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) == 0 {
				t.Fatal("no findings to redact")
			}
			for _, strategy := range []RedactStrategy{StrategySimple, StrategyFormatPreserving, StrategySynthetic} {
				red, err := RedactText(text, res.Findings, strategy)
				if err != nil {
					t.Fatalf("%v: %v", strategy, err)
				}
				if red.Count == 0 {
					t.Errorf("%v: nothing was replaced", strategy)
				}
				if !utf8.ValidString(red.Text) {
					t.Errorf("%v: the redacted text is not valid UTF-8: %q", strategy, red.Text)
				}
				if !strings.HasSuffix(red.Text, wantTrailing) {
					t.Errorf("%v: the line with no finding is not the text as read: %q", strategy, red.Text)
				}
				if strategy != StrategySimple {
					continue // format_preserving keeps an SSN's last four, by design
				}
				for _, part := range []string{"5728", "CYEXAMPLEKEY", "Garc"} {
					if strings.Contains(text, part) && strings.Contains(red.Text, part) {
						t.Errorf("%q survived: %q", part, red.Text)
					}
				}
			}
		})
	}

	// A finding a caller took from the raw text, before ScanText read it this way, is still found.
	latin := "Employee Jos\xe9 Garc\xeda on file\n"
	red, err := RedactText(latin, []Finding{{Type: "PERSON_NAME", LineNumber: 1, Text: "Jos\xe9 Garc\xeda"}}, StrategySimple)
	if err != nil {
		t.Fatal(err)
	}
	if red.Count != 1 || strings.Contains(red.Text, "Garc") || red.Text != "Employee [PERSON-NAME-REDACTED] on file\n" {
		t.Errorf("a raw-byte finding of a single-byte text: Count %d, %q", red.Count, red.Text)
	}
}

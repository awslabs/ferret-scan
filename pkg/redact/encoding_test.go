// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Engine.Redact reads text that is not valid UTF-8 as the CLI reads standard input holding the same
// bytes, and Redacted is that text with its values masked: valid UTF-8, one U+FFFD for each byte that
// is not valid UTF-8 and a single-byte text as its letters (#1255). It used to replace each run of
// such bytes with one U+FFFD. Values are synthetic.
func TestRedactReadsTextAsStdinDoesAndReturnsValidUTF8(t *testing.T) {
	eng, err := NewEngine(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	cases := []struct {
		name, in, want, found string
	}{
		{"one stray byte before an SSN with en dashes",
			"a\xffb SSN 130\u201307\u20135728 on file\n", "a\uFFFDb SSN [SSN-REDACTED] on file\n", "SSN"},
		{"a run of five bytes, five U+FFFD",
			"a\xff\xfe\xff\xfe\xffb SSN 130\u201307\u20135728 on file, caf\u00e9 cr\u00e8me br\u00fbl\u00e9e na\u00efve\n",
			"a\uFFFD\uFFFD\uFFFD\uFFFD\uFFFDb SSN [SSN-REDACTED] on file, caf\u00e9 cr\u00e8me br\u00fbl\u00e9e na\u00efve\n", "SSN"},
		{"a cut character, then a letter",
			"a\xe2\x80b SSN 130\u201307\u20135728 on file\n", "a\uFFFD\uFFFDb SSN [SSN-REDACTED] on file\n", "SSN"},
		{"Latin-1 text: the name is found and its letters kept outside it",
			"Attending physician: Dr. Jos\xe9 Garc\xeda signed\ncaf\xe9 \xa350\n",
			"Attending physician: [PERSON-NAME-REDACTED] signed\ncaf\u00e9 \u00a350\n", "PERSON_NAME"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := eng.Redact(context.Background(), Request{Text: c.in, Strategy: Simple, OverrideStrategy: true})
			if err != nil {
				t.Fatal(err)
			}
			if res.Redacted != c.want {
				t.Errorf("Redacted = %q, want %q", res.Redacted, c.want)
			}
			found := false
			for _, f := range res.FindingsWithMatchText() {
				found = found || f.Type == c.found
				if strings.ContainsRune(f.MatchText, '\uFFFD') && !strings.ContainsRune(c.in, '\uFFFD') && !bytes.ContainsAny([]byte(c.in), "\xff\xfe\x80") {
					t.Errorf("MatchText %q holds U+FFFD for an input with no replaced byte", f.MatchText)
				}
			}
			if !found {
				t.Errorf("no %s finding: %+v", c.found, res.Findings())
			}
		})
	}
}

func TestRedactOnADoneContextReturnsTheTextAsRead(t *testing.T) {
	eng, err := NewEngine(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	in := "a\xffb SSN 130\u201307\u20135728 on file\n"
	res, err := eng.Redact(ctx, Request{Text: in})
	if err == nil || res == nil || !res.Incomplete {
		t.Fatalf("want an incomplete result and an error, got %v, %v", res, err)
	}
	if want := "a\uFFFDb SSN 130\u201307\u20135728 on file\n"; res.Redacted != want {
		t.Errorf("Redacted = %q, want %q", res.Redacted, want)
	}
}

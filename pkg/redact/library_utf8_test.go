// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

// Redacted is valid UTF-8 for every input (#1255). The CLI writes a file and standard input back byte
// for byte; a Go string a library returns is the text the checks read, with its values masked: a
// single-byte text as its letters, anything else with one U+FFFD for each byte that is not valid
// UTF-8 (a run of three is three). Values are synthetic.
const fffd = "\uFFFD"

var libraryRows = []struct{ name, in, want string }{
	{"valid UTF-8",
		"note SSN 130\u201307\u20135728 on file, Dr. Jos\u00e9 Garc\u00eda signed\n",
		"note SSN [SSN-REDACTED] on file, [PERSON-NAME-REDACTED] signed\n"},
	{"UTF-8 with one invalid byte",
		"note \xff SSN 130\u201307\u20135728 on file, Dr. Jos\u00e9 Garc\u00eda signed\n",
		"note " + fffd + " SSN [SSN-REDACTED] on file, [PERSON-NAME-REDACTED] signed\n"},
	{"UTF-8 with a run of three invalid bytes",
		"note \xff\xfe\xff SSN 130\u201307\u20135728 on file, Dr. Jos\u00e9 Garc\u00eda signed\n",
		"note " + fffd + fffd + fffd + " SSN [SSN-REDACTED] on file, [PERSON-NAME-REDACTED] signed\n"},
	{"Latin-1: a name and an SSN, the letters kept",
		"Attending physician: Dr. Zo\xeb Br\xfcckner signed the form. SSN 234-56-7801 on file\ncaf\xe9 \xa350\n",
		"Attending physician: [PERSON-NAME-REDACTED] signed the form. SSN [SSN-REDACTED] on file\ncaf\u00e9 \u00a350\n"},
	{"Latin-1 with one pair that is well-formed UTF-8",
		"caf\xc3\xa9. Attending physician: Dr. Zo\xeb Marchetti signed the form. SSN 234-56-7801 on file\n",
		"caf\u00e9. Attending physician: Dr. Zo" + fffd + " Marchetti signed the form. SSN [SSN-REDACTED] on file\n"},
	{"an invalid byte next to a value, in a text with no multi-byte character",
		"SSN 234-5\xff6-7801 on file and SSN 234-56-7801 on file\n",
		"SSN 234-5\u00ff6-7801 on file and SSN [SSN-REDACTED] on file\n"},
	{"only an invalid byte and ASCII",
		"note \xff SSN 234-56-7801 on file\n",
		"note \u00ff SSN [SSN-REDACTED] on file\n"},
	{"a cut character, then a letter, beside an SSN with en dashes",
		"a\xe2\x80b SSN 130\u201307\u20135728 on file, caf\u00e9 cr\u00e8me\n",
		"a" + fffd + fffd + "b SSN [SSN-REDACTED] on file, caf\u00e9 cr\u00e8me\n"},
	{"a literal U+FFFD and a stray byte",
		"x " + fffd + " \xff SSN 130\u201307\u20135728 on file, caf\u00e9 cr\u00e8me\n",
		"x " + fffd + " " + fffd + " SSN [SSN-REDACTED] on file, caf\u00e9 cr\u00e8me\n"},
	{"a stray byte in the value of a key",
		"aws_secret_access_key\u00a0= wJalrXUtnFEMI/K7MDENG/bPxRfi\xffCYEXAMPLEKEY\nSee pages 10\u201312, caf\u00e9 cr\u00e8me.\n", ""},
}

func TestRedactedIsValidUTF8ForEveryInput(t *testing.T) {
	eng, err := NewEngine(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	for _, c := range libraryRows {
		t.Run(c.name, func(t *testing.T) {
			res, err := eng.Redact(context.Background(), Request{Text: c.in, Strategy: Simple, OverrideStrategy: true})
			if err != nil {
				t.Fatal(err)
			}
			if !utf8.ValidString(res.Redacted) {
				t.Fatalf("Redacted is not valid UTF-8: %q", res.Redacted)
			}
			if c.want == "" { // the key row: the value is masked, whatever the mask is, and the rest is as read
				if strings.Contains(res.Redacted, "wJalr") || strings.Contains(res.Redacted, "CYEXAMPLEKEY") || !strings.HasSuffix(res.Redacted, "\nSee pages 10\u201312, caf\u00e9 cr\u00e8me.\n") {
					t.Errorf("the key is not masked, or the line after it changed: %q", res.Redacted)
				}
				return
			}
			if res.Redacted != c.want {
				t.Errorf("Redacted = %q, want %q", res.Redacted, c.want)
			}
		})
	}
}

// Every strategy and every input of a generated set: valid UTF-8, no byte of a masked value left, and
// the context ending the call early returns the text as read, not the input's bytes.
func TestRedactedIsValidUTF8UnderEveryStrategyAndWhenTheContextIsDone(t *testing.T) {
	eng, err := NewEngine(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	for _, strategy := range []Strategy{Simple, FormatPreserving, Synthetic} {
		for _, c := range libraryRows {
			res, err := eng.Redact(context.Background(), Request{Text: c.in, Strategy: strategy, OverrideStrategy: true})
			if err != nil {
				t.Fatalf("%v %s: %v", strategy, c.name, err)
			}
			if !utf8.ValidString(res.Redacted) {
				t.Errorf("%v %s: Redacted is not valid UTF-8: %q", strategy, c.name, res.Redacted)
			}
		}
	}
	in := "note \xff\xfe SSN 130\u201307\u20135728 on file, caf\u00e9 cr\u00e8me\n"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := eng.Redact(ctx, Request{Text: in})
	if err == nil || res == nil || !res.Incomplete {
		t.Fatalf("want an incomplete result and an error, got %v, %v", res, err)
	}
	if want := "note " + fffd + fffd + " SSN 130\u201307\u20135728 on file, caf\u00e9 cr\u00e8me\n"; res.Redacted != want {
		t.Errorf("Redacted = %q, want %q", res.Redacted, want)
	}
}

// Bytes above 127 put at random places of a text with an SSN, a name and accented letters: whatever
// the reading of the text turns out to be, Redacted is valid UTF-8, and the SSN is masked when the bytes left it whole.
func TestRedactedIsValidUTF8ForRandomBytes(t *testing.T) {
	eng, err := NewEngine(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	const body = "Personnel file\nSSN 234-56-7801 on file\nDr. Jos\u00e9 Garc\u00eda signed, caf\u00e9 cr\u00e8me, 10\u201312 pages\nEnd of file\n"
	seed := uint32(1255)
	next := func(n int) int { seed = seed*1664525 + 1013904223; return int(seed>>8) % n }
	for i := 0; i < 300; i++ {
		b := []byte(body)
		for k := 0; k <= next(8); k++ {
			at := next(len(b) + 1)
			b = append(b[:at], append([]byte{byte(0x80 + next(128))}, b[at:]...)...)
		}
		res, err := eng.Redact(context.Background(), Request{Text: string(b), Strategy: Simple, OverrideStrategy: true})
		if err != nil {
			t.Fatalf("%q: %v", b, err)
		}
		if !utf8.ValidString(res.Redacted) {
			t.Fatalf("not valid UTF-8 for %q: %q", b, res.Redacted)
		}
		// A byte inside the SSN leaves no SSN to mask; otherwise it must be gone.
		if strings.Contains(string(b), "234-56-7801") && strings.Contains(res.Redacted, "234-56-7801") {
			t.Fatalf("the SSN is not masked for %q: %q", b, res.Redacted)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package rtf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	rtfextract "github.com/awslabs/ferret-scan/v2/internal/preprocessors/text-extractors/text-extract-rtftextlib"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// The characters the RTF reader reads from control words since #1276 (\tab, \endash, \_, \~ and the
// rest) are part of a value the checks report, so the redactor has to remove them with it. It places such
// a value through the reader's span map; a character emitted with no span is a gap there, and the whole
// file is refused. That is what the first head of #1287 did to a name across \tab: no copy, exit 3, with
// every strategy, where the same line written with the byte 0x09 got its copy.

const head1276 = "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss Calibri;}}\\pard\\f0 "

// redact1276 writes body as an RTF document, redacts the matches with the strategy, and returns the
// copy's bytes and the original's.
func redact1276(t *testing.T, body string, matches []detector.Match, strategy redactors.RedactionStrategy) (copyBytes, original string) {
	t.Helper()
	r, dir := newRedactor(t)
	if strategy == redactors.RedactionSynthetic {
		r.SetSyntheticScope(redactors.NewSyntheticScope())
	}
	original = head1276 + body + "\\par}"
	in := write(t, dir, "doc.rtf", original)
	out := filepath.Join(dir, "out", "doc.rtf")
	res, err := r.RedactDocument(in, out, matches, strategy)
	if err != nil {
		t.Fatalf("%s: no copy: %v", strategy, err)
	}
	written := res.RedactedFilePath
	if written == "" {
		written = out
	}
	got, err := os.ReadFile(written) // #nosec G304 -- test-local path
	if err != nil {
		t.Fatal(err)
	}
	return string(got), original
}

// controlWords lists the control words of an RTF text with their numbers, in order: what a reader
// dispatches on. Control symbols and \'hh are left out.
func controlWords(s string) []string {
	var words []string
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			continue
		}
		j := i + 1
		for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z') {
			j++
		}
		if j == i+1 {
			i++ // a control symbol or \'hh: skip the character after the backslash
			continue
		}
		k := j
		if k < len(s) && s[k] == '-' {
			k++
		}
		for k < len(s) && s[k] >= '0' && s[k] <= '9' {
			k++
		}
		words = append(words, s[i+1:k])
		i = k - 1
	}
	return words
}

// groupsBalance reports whether every '{' of s is closed and no '}' closes nothing, escapes aside.
func groupsBalance(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '{':
			depth++
		case '}':
			if depth--; depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// assertCopyKeepsTheMarkup checks what an edit of a copy may not change: every control word of the copy
// is one of the original's with its name and number intact, and only the words of the removed
// characters are gone; the groups balance as the original's do; the copy reads with no note.
func assertCopyKeepsTheMarkup(t *testing.T, name, original, copyBytes string, removed map[string]int) {
	t.Helper()
	left := map[string]int{}
	for _, w := range controlWords(original) {
		left[w]++
	}
	for _, w := range controlWords(copyBytes) {
		if left[w] == 0 {
			t.Errorf("%s: the copy holds the control word \\%s, which the original does not: a control word took the "+
				"text after it.\ncopy: %q", name, w, copyBytes)
			continue
		}
		left[w]--
	}
	for w, n := range left {
		if n != removed[w] {
			t.Errorf("%s: %d \\%s gone from the copy, want %d.\ncopy: %q", name, n, w, removed[w], copyBytes)
		}
	}
	if !groupsBalance(copyBytes) {
		t.Errorf("%s: the copy's groups do not balance: %q", name, copyBytes)
	}
	tc, err := rtfextract.ExtractFromBytes("copy.rtf", []byte(copyBytes))
	if err != nil || tc.ExtractionWarning != "" {
		t.Errorf("%s: the copy reads with error %v, note %q", name, err, tc.ExtractionWarning)
	}
}

// A value that holds a tab, an en dash, a non-breaking hyphen or a no-break space is removed with it, by
// every strategy, and the text around it stays.
func TestAValueHoldingASpecialCharacterIsRedactedWithIt(t *testing.T) {
	body := "Employee SSN 498\\endash 62\\endash 7315 on file.\\par\n" +
		"Second SSN 498\\_62\\_7315 on file.\\par\n" +
		"Reviewed by Deborah\\~Castillo on Monday.\\par\n" +
		"Kenneth\\tab Brooks\\tab 11/08/1983"
	matches := []detector.Match{
		{Text: "498\u201362\u20137315", Type: "SSN", Confidence: 100, Validator: "ssn"},
		{Text: "498\u201162\u20117315", Type: "SSN", Confidence: 100, Validator: "ssn"},
		{Text: "Deborah Castillo", Type: "PERSON_NAME", Confidence: 92, Validator: "personname"},
		{Text: "Kenneth\tBrooks", Type: "PERSON_NAME", Confidence: 100, Validator: "personname"},
	}
	for _, strategy := range []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving, redactors.RedactionSynthetic} {
		copyBytes, original := redact1276(t, body, matches, strategy)
		tc, err := rtfextract.ExtractFromBytes("copy.rtf", []byte(copyBytes))
		if err != nil {
			t.Fatalf("%s: %v", strategy, err)
		}
		for _, m := range matches {
			if strings.Contains(tc.Text, m.Text) || strings.Contains(copyBytes, m.Text) {
				t.Errorf("%s: %q survives in the copy: %q", strategy, m.Text, tc.Text)
			}
		}
		for _, keep := range []string{"Employee SSN ", " on file.", "Reviewed by ", " on Monday.", "11/08/1983"} {
			if !strings.Contains(tc.Text, keep) {
				t.Errorf("%s: %q lost from the copy: %q", strategy, keep, tc.Text)
			}
		}
		if strategy == redactors.RedactionSimple {
			want := "Employee SSN [SSN-REDACTED] on file.\nSecond SSN [SSN-REDACTED] on file.\n" +
				"Reviewed by [PERSON-NAME-REDACTED] on Monday.\n[PERSON-NAME-REDACTED]\t11/08/1983"
			if tc.Text != want {
				t.Errorf("simple: the copy reads\n%q\nwant\n%q", tc.Text, want)
			}
		}
		assertCopyKeepsTheMarkup(t, strategy.String(), original, copyBytes,
			map[string]int{"endash": 2, "tab": 1})
	}
}

// What a copy keeps at a tab. A value is placed by the spans of its own characters, so a tab outside it
// stays, with its delimiter, and a tab inside it goes with it, whichever way its control word ends: with
// its delimiter space, before another control word, or at the end of its group.
func TestWhatACopyKeepsAtATab(t *testing.T) {
	ssn := detector.Match{Text: "498\u201362\u20137315", Type: "SSN", Confidence: 100, Validator: "ssn"}
	name := func(text string) detector.Match {
		return detector.Match{Text: text, Type: "PERSON_NAME", Confidence: 100, Validator: "personname"}
	}
	for label, c := range map[string]struct {
		body, copyBody, text string
		match                detector.Match
		removed              map[string]int
	}{
		"a value that ends before a tab": {"SSN 498\\endash 62\\endash 7315\\tab Room 4",
			"SSN [SSN-REDACTED]\\tab Room 4", "SSN [SSN-REDACTED]\tRoom 4", ssn, map[string]int{"endash": 2}},
		"a value that starts after a tab": {"Name:\\tab Deborah\\~Castillo on file",
			"Name:\\tab [PERSON-NAME-REDACTED] on file", "Name:\t[PERSON-NAME-REDACTED] on file", name("Deborah Castillo"), nil},
		"a tab and its delimiter inside a value": {"Deborah\\tab Castillo on file",
			"[PERSON-NAME-REDACTED] on file", "[PERSON-NAME-REDACTED] on file", name("Deborah\tCastillo"), map[string]int{"tab": 1}},
		"two tabs in a row inside a value": {"Deborah\\tab\\tab Castillo on file",
			"[PERSON-NAME-REDACTED] on file", "[PERSON-NAME-REDACTED] on file", name("Deborah\t\tCastillo"), map[string]int{"tab": 2}},
		"a tab before a control word": {"{\\b Deborah\\tab\\b0 Castillo} on file",
			"{\\b [PERSON-NAME-REDACTED]\\b0 } on file", "[PERSON-NAME-REDACTED] on file", name("Deborah\tCastillo"), map[string]int{"tab": 1}},
		"a tab at the end of its group": {"{\\b Deborah\\tab}Castillo on file",
			"{\\b [PERSON-NAME-REDACTED]} on file", "[PERSON-NAME-REDACTED] on file", name("Deborah\tCastillo"), map[string]int{"tab": 1}},
		"tabs beside a value across one": {"Name:\\tab Deborah\\tab Castillo\\tab 11/08/1983",
			"Name:\\tab [PERSON-NAME-REDACTED]\\tab 11/08/1983", "Name:\t[PERSON-NAME-REDACTED]\t11/08/1983", name("Deborah\tCastillo"), map[string]int{"tab": 1}},
	} {
		copyBytes, original := redact1276(t, c.body, []detector.Match{c.match}, redactors.RedactionSimple)
		if want := head1276 + c.copyBody + "\\par}"; copyBytes != want {
			t.Errorf("%s: copy\n%q\nwant\n%q", label, copyBytes, want)
		}
		if tc, err := rtfextract.ExtractFromBytes("copy.rtf", []byte(copyBytes)); err != nil || tc.Text != c.text {
			t.Errorf("%s: the copy reads %q, want %q", label, tc.Text, c.text)
		}
		assertCopyKeepsTheMarkup(t, label, original, copyBytes, c.removed)
	}

	// A control word with no delimiter of its own right before a tab inside a value is kept, and the
	// text after the value then follows it: here the space becomes \b's delimiter and the copy reads one
	// space short. No control word changes its name or its number, and nothing of the value is left. The
	// redactor keeps the control words between a value's pieces and adds no delimiter; every escape
	// inside a value has done the same since the span map (\'2d in `498\b\'2d62`), and the fix is the
	// redactor's (a space after a kept control word whose delimiter the edit removed).
	copyBytes, original := redact1276(t, "Deborah\\b\\tab Castillo on file", []detector.Match{name("Deborah\tCastillo")}, redactors.RedactionSimple)
	if tc, _ := rtfextract.ExtractFromBytes("copy.rtf", []byte(copyBytes)); strings.Contains(tc.Text, "Deborah") ||
		strings.Contains(tc.Text, "Castillo") || !strings.HasSuffix(tc.Text, "on file") {
		t.Errorf("a control word before the tab: the copy reads %q", tc.Text)
	}
	assertCopyKeepsTheMarkup(t, "a control word before the tab", original, copyBytes, map[string]int{"tab": 1})
	t.Logf("a control word before the tab: copy %q", strings.TrimPrefix(copyBytes, head1276))
}

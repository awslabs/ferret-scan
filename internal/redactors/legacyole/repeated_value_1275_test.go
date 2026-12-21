// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package legacyole

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/olefixture"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// #1275: a value that two overlap groups write, or a group reported in another file, must not refuse
// a legacy file whose copy is clean. Synthetic values throughout.

const (
	name1275     = "Jordan Whitfield"
	passport1275 = "512010001"
)

var strategies1275 = []redactors.RedactionStrategy{redactors.RedactionSimple, redactors.RedactionFormatPreserving}

// legacy1275 builds a file of the given extension: a main stream of body, and a SummaryInformation
// stream with props.
func legacy1275(ext, body string, props map[uint32]string) []byte {
	streams := []olefixture.Stream{{Name: mainStream(ext), Data: []byte(body)}}
	if len(props) > 0 {
		streams = append(streams, olefixture.Stream{Name: olefixture.StreamSummaryInformation, Data: olefixture.SummaryInformation(props)})
	}
	return olefixture.MustBuild(streams)
}

// group1275 is the pair of findings two checks report on one text: the same bytes, two types.
func group1275(line int, text, typeA, typeB string) []detector.Match {
	return []detector.Match{
		oleMatch(text, line, typeA, text, strings.ToLower(typeA), 60),
		oleMatch(text, line, typeB, text, strings.ToLower(typeB), 95),
	}
}

// redactFile runs the redactor on the file as given and returns the copy's bytes.
func redactFile1275(t *testing.T, data []byte, ext string, ms []detector.Match, st redactors.RedactionStrategy) ([]byte, error) {
	t.Helper()
	src := writeFixture(t, data, "in"+ext)
	out := filepath.Join(t.TempDir(), "out"+ext)
	if _, err := NewLegacyOLERedactor(nil, nil).RedactDocument(src, out, ms, st); err != nil {
		if _, serr := os.Stat(out); serr == nil {
			t.Errorf("%s %s: refused with %v and still left a file", ext, st, err)
		}
		return nil, err
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b, nil
}

// holdsAny reports whether the bytes hold the value as one byte per character or as UTF-16LE.
func holdsAny(b []byte, values ...string) string {
	for _, v := range values {
		if bytes.Contains(b, []byte(v)) || bytes.Contains(b, olefixture.UTF16LE(v)) {
			return v
		}
	}
	return ""
}

// wantOnlyValuesChanged fails unless the copy equals the original at every byte outside the values:
// the same size, and every difference inside an occurrence of one of the values.
func wantOnlyValuesChanged(t *testing.T, label string, orig, got []byte, values ...string) {
	t.Helper()
	if len(orig) != len(got) {
		t.Fatalf("%s: the copy is %d bytes, the original %d", label, len(got), len(orig))
	}
	covered := make([]bool, len(orig))
	for _, v := range values {
		for _, enc := range [][]byte{[]byte(v), olefixture.UTF16LE(v)} {
			for from := 0; ; {
				i := bytes.Index(orig[from:], enc)
				if i < 0 {
					break
				}
				for k := 0; k < len(enc); k++ {
					covered[from+i+k] = true
				}
				from += i + 1
			}
		}
	}
	for i := range orig {
		if orig[i] != got[i] && !covered[i] {
			t.Fatalf("%s: byte %d changed outside every reported value", label, i)
		}
	}
	changed := 0
	for i := range orig {
		if orig[i] != got[i] {
			changed++
		}
	}
	if changed == 0 {
		t.Fatalf("%s: the copy equals the original", label)
	}
}

// Author and Last saved by are one name, and a second check reports it on both lines: two overlap
// groups with one text. The first write removes both; the second finds nothing and must not refuse.
func TestLegacyOneNameInTwoGroupsGetsACopy(t *testing.T) {
	props := map[uint32]string{propAuthor: name1275, propLastAuthor: name1275}
	ms := append(group1275(2, name1275, "AUTHOR_INFO", "PERSON_NAME"), group1275(3, name1275, "LAST_MODIFIED_BY", "PERSON_NAME")...)
	for _, ext := range []string{".doc", ".xls", ".ppt"} {
		orig := legacy1275(ext, "Site inspection report.\r", props)
		for _, st := range strategies1275 {
			got, err := redactFile1275(t, orig, ext, ms, st)
			if err != nil {
				t.Fatalf("%s %s: one name in two groups was refused: %v", ext, st, err)
			}
			if v := holdsAny(got, name1275); v != "" {
				t.Errorf("%s %s: the copy still holds the name", ext, st)
			}
			wantOnlyValuesChanged(t, fmt.Sprintf("%s %v", ext, st), orig, got, name1275)
			if !bytes.Contains(got, []byte("Site inspection report.\r")) {
				t.Errorf("%s %s: text outside the value changed", ext, st)
			}
		}
	}
}

// One number written twice in the text and reported twice by two checks.
func TestLegacyOneNumberTwiceInTwoGroupsGetsACopy(t *testing.T) {
	l1, l2 := "Passport number "+passport1275+" is on file.", "Checked again: passport number "+passport1275+"."
	ms := append(group1275(1, passport1275, "PASSPORT", "SSN"), group1275(2, passport1275, "PASSPORT", "SSN")...)
	for _, ext := range []string{".doc", ".xls", ".ppt"} {
		orig := legacy1275(ext, l1+"\r"+l2+"\r", nil)
		for _, st := range strategies1275 {
			got, err := redactFile1275(t, orig, ext, ms, st)
			if err != nil {
				t.Fatalf("%s %s: one number twice was refused: %v", ext, st, err)
			}
			if holdsAny(got, passport1275) != "" {
				t.Errorf("%s %s: the copy still holds the number", ext, st)
			}
			wantOnlyValuesChanged(t, fmt.Sprintf("%s %v", ext, st), orig, got, passport1275)
		}
	}
}

// The controls of the issue: one group, two different names, one name once. They get the same copy
// as before: only the occurrences of the values differ from the original.
func TestLegacyControlsOfOneNameAreCopiedAsBefore(t *testing.T) {
	other := "Casey Morgan"
	cases := []struct {
		label string
		props map[uint32]string
		ms    []detector.Match
		vals  []string
	}{
		{"two names", map[uint32]string{propAuthor: name1275, propLastAuthor: other},
			append(group1275(2, name1275, "AUTHOR_INFO", "PERSON_NAME"), group1275(3, other, "LAST_MODIFIED_BY", "PERSON_NAME")...),
			[]string{name1275, other}},
		{"author only", map[uint32]string{propAuthor: name1275}, group1275(2, name1275, "AUTHOR_INFO", "PERSON_NAME"), []string{name1275}},
	}
	for _, c := range cases {
		orig := legacy1275(".doc", "Site inspection report.\r", c.props)
		for _, st := range strategies1275 {
			got, err := redactFile1275(t, orig, ".doc", c.ms, st)
			if err != nil {
				t.Fatalf("%s %s: %v", c.label, st, err)
			}
			if holdsAny(got, c.vals...) != "" {
				t.Errorf("%s %s: the copy holds a value", c.label, st)
			}
			wantOnlyValuesChanged(t, fmt.Sprintf("%s %v", c.label, st), orig, got, c.vals...)
		}
	}
}

// A group handed to a part by its container is reported in the container, so a part that holds none
// of its bytes is not refused for it; the part's own value is still written.
func TestLegacyGroupReportedInAnotherFileIsNotThisFilesToLocate(t *testing.T) {
	const ssn = "536-48-2173"
	body := "Payroll record. Social Security Number " + ssn + " is on file.\r"
	orig := legacy1275(".doc", body, map[uint32]string{2: "Payroll"})
	own := detector.Match{Text: ssn, Type: "SSN", Confidence: 100, LineNumber: 1, Filename: "/scan/body.docx"}
	foreign := group1275(1, passport1275, "PASSPORT", "SSN")
	for i := range foreign {
		foreign[i].Filename = "/scan/body.docx"
	}
	ms := append(foreign, own)
	for _, st := range strategies1275 {
		got, err := redactFile1275(t, orig, ".doc", ms, st)
		if err != nil {
			t.Fatalf("%s: a group reported in the container refused the part: %v", st, err)
		}
		if holdsAny(got, ssn, passport1275) != "" {
			t.Errorf("%s: the copy holds a value", st)
		}
		wantOnlyValuesChanged(t, fmt.Sprint(st), orig, got, ssn)
	}
}

// A group reported in THIS file whose union is in none of its streams still refuses it, with the same
// words, whether the match carries no file name or this file's own path. Decoys: the same group
// handed over as another file's, and as a group the file does hold, are not refused.
func TestLegacyGroupAbsentFromThisFileStillRefuses(t *testing.T) {
	data := olefixture.LegacyDoc("Located at 100 Martin\rLuther King Blvd\r", nil)
	src := writeFixture(t, data, "in.doc")
	for _, own := range []string{"", src} {
		ms := mlkMatches(1)
		for i := range ms {
			ms[i].Filename = own
		}
		for _, st := range strategies1275 {
			out := filepath.Join(t.TempDir(), "out.doc")
			_, err := NewLegacyOLERedactor(nil, nil).RedactDocument(src, out, ms, st)
			if err == nil || !strings.Contains(err.Error(), "an overlapping group of 2 findings (types PERSON_NAME, US_STREET_ADDRESS) was not found verbatim in any stream") {
				t.Fatalf("Filename %q %s: want the group refusal, got %v", own, st, err)
			}
			if strings.Contains(err.Error(), "Martin") {
				t.Errorf("the refusal names a value: %v", err)
			}
			if _, serr := os.Stat(out); serr == nil {
				t.Errorf("Filename %q %s: a file was left behind", own, st)
			}
		}
	}
	// The same group named after another file is that file's to locate.
	ms := mlkMatches(1)
	for i := range ms {
		ms[i].Filename = "/scan/other.docx"
	}
	if _, err := NewLegacyOLERedactor(nil, nil).RedactDocument(src, filepath.Join(t.TempDir(), "o.doc"), ms, redactors.RedactionSimple); err != nil {
		t.Errorf("a group reported in another file refused this one: %v", err)
	}
}

// The check after the writes still decides: a copy is never written while a unit's text can be read.
// Here the second unit's text was removed by the first, and a third value that nothing removes is
// reported in this file and found nowhere, which refuses.
func TestLegacyRepeatedValueDoesNotHideAMissingOne(t *testing.T) {
	props := map[uint32]string{propAuthor: name1275, propLastAuthor: name1275}
	ms := append(group1275(2, name1275, "AUTHOR_INFO", "PERSON_NAME"), group1275(3, name1275, "LAST_MODIFIED_BY", "PERSON_NAME")...)
	ms = append(ms, oleMatch("x", 4, "SSN", "555-66-7777", "ssn", 100))
	orig := legacy1275(".doc", "Site inspection report.\r", props)
	for _, st := range strategies1275 {
		if got, err := redactFile1275(t, orig, ".doc", ms, st); err == nil {
			t.Errorf("%s: a value reported in this file and in none of its bytes was written as a copy (%d bytes)", st, len(got))
		}
	}
}

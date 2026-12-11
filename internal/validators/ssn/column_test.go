// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ssn

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Each finding is positioned at its own bytes, not at the first copy of its text on the line (#1206):
// the pattern does not match a copy inside a longer token, and the search used to hand the finding that
// copy's position. want lists the 0-based offsets of the reported values, in the order reported.
func TestFindingColumnIsItsOwnOccurrence(t *testing.T) {
	v := NewValidator()
	for _, c := range []struct {
		name, line string
		want       []int
	}{
		{"inside a longer digit run, then labelled", "id 1130-07-5728, SSN 130-07-5728", []int{21}},
		{"inside two tokens, then labelled",
			"id 1130-07-5728 and A130-07-5728B, SSN 130-07-5728", []int{39}},
		// Two copies the pattern matches, after one it does not: the two findings used to take the
		// first two copies, so the first named the glued token and the second the first finding.
		{"a glued copy before two labelled ones",
			"id A130-07-5728B and SSN 130-07-5728 and again SSN 130-07-5728", []int{25, 51}},
		{"an ITIN inside a token, then labelled", "ref A912-70-3456B, ITIN: 912-70-3456", []int{25}},
		// A decimal fraction's tail is a copy the pattern matches; one standalone copy keeps both as
		// findings, and each is at its own place.
		{"a fraction tail and a labelled copy", "ratio 0.130075728 and SSN: 130075728", []int{8, 27}},
		// Decoys: the first copy IS the reported one.
		{"decoy: labelled first", "SSN 130-07-5728, id 1130-07-5728", []int{4}},
		{"decoy: one value", "Employee SSN: 130-07-5728", []int{14}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := v.ValidateContent(c.line+"\n", "column.txt")
			if err != nil {
				t.Fatalf("ValidateContent: %v", err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(c.want), got)
			}
			for i, m := range got {
				if m.StartColumn != c.want[i]+1 || m.EndColumn != c.want[i]+len(m.Text)+1 {
					t.Errorf("finding %d %q at columns %d-%d, want %d-%d (the first copy of its text is "+
						"at %d)", i, m.Text, m.StartColumn, m.EndColumn, c.want[i]+1,
						c.want[i]+len(m.Text)+1, strings.Index(c.line, m.Text)+1)
				}
			}
			assertColumnsNameText(t, got)
		})
	}
}

// The context windows still come from the text's first copy the pattern matches, as before: they are
// part of the suppression hash, so a second copy's window is the first's and its hash is unchanged.
func TestColumnDoesNotMoveTheContextWindow(t *testing.T) {
	v := NewValidator()
	const line = "id A130-07-5728B and SSN 130-07-5728 and again SSN 130-07-5728"
	got, err := v.ValidateContent(line+"\n", "column.txt")
	if err != nil || len(got) != 2 {
		t.Fatalf("ValidateContent = %d findings, %v; want 2", len(got), err)
	}
	first := strings.Index(line, " 130-07-5728") + 1
	for i, m := range got {
		if m.Context.BeforeText != line[:first] {
			t.Errorf("finding %d: BeforeText %q, want the first matched copy's %q", i, m.Context.BeforeText, line[:first])
		}
	}
}

// A value assembled from a glued digit run (the Word extraction path) has no offset of its own, so it
// carries no column and the scan's search positions it, as before.
func TestConcatenatedCandidateKeepsTheSearchedColumn(t *testing.T) {
	v := NewValidator()
	const line = "employee ssn 449874100130075728 end"
	got, err := v.ValidateContent(line+"\n", "report.docx")
	if err != nil {
		t.Fatalf("ValidateContent: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("no finding; the line is meant to take the concatenated path")
	}
	for _, m := range got {
		if m.StartColumn != 0 || m.EndColumn != 0 {
			t.Errorf("%q carries columns %d-%d; a synthesized candidate has no offset of its own",
				m.Text, m.StartColumn, m.EndColumn)
		}
	}
	detector.AssignLineColumns(got)
	assertColumnsNameText(t, got)
}

// Every finding's columns name exactly its text on its line.
func TestEveryFindingColumnNamesItsText(t *testing.T) {
	v := NewValidator()
	lines := []string{
		"SSN 449-87-4100 on file", "ssn: 449 87 4100", "socialSecurityNumber: 234-56-7801",
		`{"ssn": "449874100", "backup": "449874100"}`, "ITIN: 912-70-3456", "tax id 912 70 3456",
		"https://example.com/in/jane-roe-449874100 SSN 449874100",
		"Employee SSN: 130-07-5728 1 2 3 4 5 6 7 8 9 10 11 12 13",
	}
	reported := 0
	for _, line := range lines {
		got, err := v.ValidateContent(line+"\n", "column.txt")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", line, err)
		}
		reported += len(got)
		assertColumnsNameText(t, got)
	}
	if reported == 0 {
		t.Fatal("no finding on any line; the property was checked on nothing")
	}
}

func assertColumnsNameText(t *testing.T, ms []detector.Match) {
	t.Helper()
	for _, m := range ms {
		line := m.Context.FullLine
		s, e := m.StartColumn-1, m.EndColumn-1
		if m.StartColumn <= 0 || e > len(line) || s >= e || line[s:e] != m.Text {
			t.Errorf("%q on %q: columns %d-%d do not name the finding's own bytes",
				m.Text, line, m.StartColumn, m.EndColumn)
		}
	}
}

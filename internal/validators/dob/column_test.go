// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package dob

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// columnCases are lines whose reported dates are not all the first copy of their text on the line
// (#1206): the validator drops a copy inside a dotted quad or a longer digit run, and reports a later
// one. want lists the 0-based offsets of the reported dates, in the order the validator reports them.
var columnCases = []struct {
	name, line string
	want       []int
}{
	{"inside an IPv4 address, then labelled", "Visit 203.12.19.85 today, DOB 12.19.85", []int{30}},
	{"inside two addresses, then labelled",
		"Visit 203.12.19.85 and 10.12.19.85 today, DOB 12.19.85", []int{46}},
	{"inside a longer digit run between two labelled copies",
		"DOB 1985-03-14 ref 11985-03-14 and DOB 1985-03-14", []int{4, 39}},
	{"inside a run on both sides, then labelled",
		"date of birth 03/14/1985 ref 103/14/19851 DOB 03/14/1985", []int{14, 46}},
	{"a label-adjacent date-time after an unlabelled one",
		"logged 1987-03-14T09:00 and dob 1987-03-14T09:00", []int{32}},
	// Decoys: the first copy IS the reported one, so the column is what the search gave.
	{"decoy: the date comes first", "DOB 12.19.85, seen from 203.12.19.85", []int{4}},
	{"decoy: one labelled date", "Patient date of birth: 03/14/1985 per the intake form.", []int{23}},
}

// Each finding is positioned at its own bytes, not at the first copy of its text on the line.
func TestFindingColumnIsItsOwnOccurrence(t *testing.T) {
	v := NewValidator()
	for _, c := range columnCases {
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
					first := strings.Index(c.line, m.Text) + 1
					t.Errorf("finding %d %q at columns %d-%d, want %d-%d (the first copy of its text is "+
						"at %d)", i, m.Text, m.StartColumn, m.EndColumn, c.want[i]+1,
						c.want[i]+len(m.Text)+1, first)
				}
			}
			assertColumnsNameText(t, got)
		})
	}
}

// The column survives the scan convergence: detector.AssignLineColumns keeps it, and a later copy is
// not handed the earlier one's position.
func TestFindingColumnSurvivesAssignLineColumns(t *testing.T) {
	v := NewValidator()
	const line = "Visit 203.12.19.85 today, DOB 12.19.85"
	got, err := v.ValidateContent(line+"\n", "column.txt")
	if err != nil || len(got) != 1 {
		t.Fatalf("ValidateContent = %d findings, %v; want 1", len(got), err)
	}
	detector.AssignLineColumns(got)
	if got[0].StartColumn != 31 || got[0].EndColumn != 39 {
		t.Errorf("after AssignLineColumns the date is at %d-%d, want 31-39", got[0].StartColumn, got[0].EndColumn)
	}
}

// Every finding's columns name exactly its text on its line, over the shapes the validator reads.
func TestEveryFindingColumnNamesItsText(t *testing.T) {
	v := NewValidator()
	lines := []string{
		"DOB: 03/14/1987", "Date of Birth: 1985-03-14 (DOB 1985-03-14)", "born March 14, 1987",
		"DOB 14 March 1987", "dob: 1987-03-14T09:00:00Z", "Date of Birth: 1987/03/14",
		"DOB 14-MAR-1987", "date_of_birth=14MAR1987", "DOB: 3/14/87", `{"dateOfBirth": "1987-03-14"}`,
		"born 14th of March 1987, DOB 1987 March 14", "DOB 03.14.1987 and DOB 03.14.1987",
		"\u212a\u212a date of birth: 03/14/1985 per the intake form.",
	}
	for _, line := range lines {
		got, err := v.ValidateContent(line+"\n", "column.txt")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", line, err)
		}
		if len(got) == 0 {
			t.Errorf("%q: no finding; the line is meant to exercise a reported shape", line)
		}
		assertColumnsNameText(t, got)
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

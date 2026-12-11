// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package phone

import (
	"fmt"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Each finding is positioned at its own bytes, not at the first copy of its text on the line (#1206):
// the validator rejects a copy embedded in an identifier or a longer digit run and reports a later one.
// want lists the 0-based offsets of the reported numbers, in the order the validator reports them.
func TestFindingColumnIsItsOwnOccurrence(t *testing.T) {
	for _, c := range []struct {
		name, line string
		want       []int
	}{
		{"inside an identifier, then alone", "ticket ABC-415-555-0172 call 415-555-0172", []int{29}},
		{"inside a longer digit run, then alone", "ref 1712025550123 call 2025550123 now", []int{23}},
		{"inside two identifiers, then alone",
			"ticket ABC-415-555-0172, DEF-415-555-0172, call 415-555-0172", []int{48}},
		// The copy glued to a letter reports nothing on its own line. Here both findings are on the
		// second copy: main's reading of the number's tail and the wide reading of #889 that keeps
		// its "1-". The search put both inside the glued copy.
		{"a wide reading after a copy glued to a letter",
			"order X1-888-201-0055 or call 1-888-201-0055 now", []int{32, 30}},
		// Decoys: the first copy IS the reported one.
		{"decoy: alone first", "call 415-555-0172, ticket ABC-415-555-0172", []int{5}},
		{"decoy: repeated, reported once", "call 415-555-0172 or 415-555-0172", []int{5}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := phoneFindings(t, c.line)
			if len(got) != len(c.want) {
				t.Fatalf("got %d findings, want %d: %s", len(got), len(c.want), describe(got))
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

// The column survives the scan convergence: detector.AssignLineColumns keeps it.
func TestFindingColumnSurvivesAssignLineColumns(t *testing.T) {
	got := phoneFindings(t, "ticket ABC-415-555-0172 call 415-555-0172")
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %s", len(got), describe(got))
	}
	detector.AssignLineColumns(got)
	if got[0].StartColumn != 30 || got[0].EndColumn != 42 {
		t.Errorf("after AssignLineColumns the number is at %d-%d, want 30-42", got[0].StartColumn, got[0].EndColumn)
	}
}

// Every finding's columns name exactly its text on its line, over the international readings that
// replace or join main's findings (international.go) as well as main's own.
func TestEveryFindingColumnNamesItsText(t *testing.T) {
	var lines []string
	for _, c := range tableA {
		lines = append(lines, c[0])
	}
	for _, shape := range append(append([]string{}, tableB...), tableD...) {
		for _, carrier := range []string{"%s", "Phone: %s", "Please call me at %s tomorrow."} {
			lines = append(lines, fmt.Sprintf(carrier, shape))
		}
		// The same number glued to a letter first, then alone: the glued copy is not the finding.
		lines = append(lines, fmt.Sprintf("x%s; tel %s", shape, shape))
	}
	lines = append(lines, "Call 212-555-0142 or (212) 555-0143, fax 212.555.0144", "Tel: +1 297 201 0016 ext 7")
	reported := 0
	for _, line := range lines {
		got := phoneFindings(t, line)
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

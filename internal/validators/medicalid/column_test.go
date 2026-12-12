// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package medicalid

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// copyAt returns the 0-based byte offset of copy k (0-based) of text in line, or -1.
func copyAt(line, text string, k int) int {
	off := 0
	for i := 0; ; i++ {
		j := strings.Index(line[off:], text)
		if j < 0 {
			return -1
		}
		if i == k {
			return off + j
		}
		off += j + 1
	}
}

// Each finding is positioned at its own bytes, not at the first copy of its text on the line (#1206):
// the validator drops a copy that is an ARN's field (#1093) or the digits after a decimal point, and
// a UK health number binds only to the copy its label names, so a later copy is the finding. copies
// lists which copies of text the findings of typ are, in the order reported.
func TestFindingColumnIsItsOwnOccurrence(t *testing.T) {
	v := NewValidator()
	for _, c := range []struct {
		name, line, typ, text string
		copies                []int
	}{
		{"an ARN's resource id, then a labelled NPI",
			"user arn:aws:iam::123456789012:user/1245319599 is provider NPI 1245319599",
			"NPI", "1245319599", []int{1}},
		{"three copies, the first two in ARNs",
			"arn:aws:iam::123456789012:user/1245319599 arn:aws:iam::123456789013:user/1245319599 provider NPI 1245319599",
			"NPI", "1245319599", []int{2}},
		{"a decimal fraction's digits, then a labelled NPI",
			"ratio 0.1245319599 and provider NPI 1245319599", "NPI", "1245319599", []int{1}},
		{"a DEA number in an ARN, then labelled",
			"prescriber arn:aws:iam::123456789012:user/AB1234563 DEA AB1234563", "DEA_NUMBER", "AB1234563", []int{1}},
		{"an MBI in an ARN, then labelled",
			"medicare arn:aws:iam::123456789012:user/1EG4TE5MK73 Medicare MBI 1EG4TE5MK73",
			"MEDICARE_MBI", "1EG4TE5MK73", []int{1}},
		// The first copy has no NHS label, so only the second is an NHS number.
		{"an unlabelled number, then a labelled NHS number",
			"ref 9991112227 and Patient NHS number: 9991112227", "NHS_NUMBER", "9991112227", []int{1}},
		// The same value twice, both reported, each at its own copy.
		{"the same NPI twice", "provider NPI 1245319599 and NPI 1245319599", "NPI", "1245319599", []int{0, 1}},
		// Decoy: the first copy IS the finding.
		{"decoy: labelled first, then in an ARN",
			"provider NPI: 1245319599 arn:aws:iam::123456789012:user/1245319599", "NPI", "1245319599", []int{0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := v.ValidateContent(c.line+"\n", "column.txt")
			if err != nil {
				t.Fatalf("ValidateContent: %v", err)
			}
			var ofType []detector.Match
			for _, m := range got {
				if m.Type == c.typ {
					ofType = append(ofType, m)
				}
			}
			if len(ofType) != len(c.copies) {
				t.Fatalf("got %d %s findings, want %d: %+v", len(ofType), c.typ, len(c.copies), got)
			}
			for i, m := range ofType {
				at := copyAt(c.line, c.text, c.copies[i])
				if at < 0 {
					t.Fatalf("fixture: copy %d of %q is not on the line", c.copies[i], c.text)
				}
				if m.Text != c.text || m.StartColumn != at+1 || m.EndColumn != at+len(c.text)+1 {
					t.Errorf("finding %d %q at columns %d-%d, want copy %d at %d-%d (the first copy is at %d)",
						i, m.Text, m.StartColumn, m.EndColumn, c.copies[i], at+1, at+len(c.text)+1,
						strings.Index(c.line, c.text)+1)
				}
			}
			assertColumnsNameText(t, got)
		})
	}
}

// The column survives the scan convergence: detector.AssignLineColumns keeps it.
func TestFindingColumnSurvivesAssignLineColumns(t *testing.T) {
	const line = "user arn:aws:iam::123456789012:user/1245319599 is provider NPI 1245319599"
	got, err := NewValidator().ValidateContent(line+"\n", "column.txt")
	if err != nil || len(got) != 1 {
		t.Fatalf("ValidateContent = %d findings, %v; want 1", len(got), err)
	}
	detector.AssignLineColumns(got)
	if at := strings.LastIndex(line, "1245319599"); got[0].StartColumn != at+1 {
		t.Errorf("after AssignLineColumns the NPI is at column %d, want %d; the search alone would put "+
			"it inside the ARN, at %d", got[0].StartColumn, at+1, strings.Index(line, "1245319599")+1)
	}
}

// Every finding's columns name exactly its text on its line, over the forms the validator reads: the
// dashed and spaced MBI print forms, an MRN and a member ID behind their labels, a member ID behind a
// label on the line above, a column header, and the NHS and CHI print forms.
func TestEveryFindingColumnNamesItsText(t *testing.T) {
	v := NewValidator()
	contents := []string{
		"provider NPI 1245319599, DEA AB1234563\n",
		"Medicare MBI 1EG4-TE5-MK73 and medicare beneficiary 1EG4 TE5 MK73\n",
		"patient medical record number MRN 4417852\n",
		"Insurance member ID: W9998887776\n",
		"Member ID\nW9998887776\n",
		"name,member_id,plan\nJane Roe,W9998887776,gold\n",
		"NHS number: 999 111 2227, NHS No: 999-111-2227\n",
		"CHI number: 0101551234\n",
	}
	reported := 0
	for _, content := range contents {
		got, err := v.ValidateContent(content, "column.txt")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", content, err)
		}
		reported += len(got)
		assertColumnsNameText(t, got)
	}
	if reported == 0 {
		t.Fatal("no finding on any input; the property was checked on nothing")
	}
}

func assertColumnsNameText(t *testing.T, ms []detector.Match) {
	t.Helper()
	for _, m := range ms {
		line := m.Context.FullLine
		s, e := m.StartColumn-1, m.EndColumn-1
		if m.StartColumn <= 0 || e > len(line) || s >= e || line[s:e] != m.Text {
			t.Errorf("%s %q on %q: columns %d-%d do not name the finding's own bytes",
				m.Type, m.Text, line, m.StartColumn, m.EndColumn)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package vin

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

const columnVIN = "1HGCM82633A004352"

// Each finding is positioned at its own bytes, not at the first copy of its text on the line (#1206):
// the validator drops a copy that is an ARN's resource id (#1093), and the pattern does not match a
// copy glued to a letter, so a later copy is the finding. copies lists which copies of the VIN the
// findings are, in the order reported.
func TestFindingColumnIsItsOwnOccurrence(t *testing.T) {
	v := NewValidator()
	for _, c := range []struct {
		name, line string
		copies     []int
	}{
		{"an ARN's resource id, then labelled",
			"instance arn:aws:ec2:us-east-1:123456789012:instance/" + columnVIN + " belongs to VIN " + columnVIN,
			[]int{1}},
		{"three copies, the first two in ARNs",
			"arn:aws:ec2:us-east-1:123456789012:instance/" + columnVIN + " arn:aws:ec2:us-west-2:123456789012:instance/" +
				columnVIN + " VIN " + columnVIN, []int{2}},
		{"glued to a letter, then labelled", "X" + columnVIN + " VIN " + columnVIN, []int{1}},
		{"the same VIN twice, both reported", "VIN " + columnVIN + " and VIN " + columnVIN, []int{0, 1}},
		// Decoy: the first copy IS the finding.
		{"decoy: labelled first, then in an ARN",
			"VIN: " + columnVIN + " arn:aws:ec2:us-east-1:123456789012:instance/" + columnVIN, []int{0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := v.ValidateContent(c.line+"\n", "column.txt")
			if err != nil {
				t.Fatalf("ValidateContent: %v", err)
			}
			if len(got) != len(c.copies) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(c.copies), got)
			}
			for i, m := range got {
				at := copyAt(c.line, columnVIN, c.copies[i])
				if m.Text != columnVIN || m.StartColumn != at+1 || m.EndColumn != at+len(columnVIN)+1 {
					t.Errorf("finding %d %q at columns %d-%d, want copy %d at %d-%d (the first copy is at %d)",
						i, m.Text, m.StartColumn, m.EndColumn, c.copies[i], at+1, at+len(columnVIN)+1,
						strings.Index(c.line, columnVIN)+1)
				}
			}
			assertColumnsNameText(t, got)
		})
	}
}

// The column survives the scan convergence: detector.AssignLineColumns keeps it.
func TestFindingColumnSurvivesAssignLineColumns(t *testing.T) {
	line := "instance arn:aws:ec2:us-east-1:123456789012:instance/" + columnVIN + " belongs to VIN " + columnVIN
	got, err := NewValidator().ValidateContent(line+"\n", "column.txt")
	if err != nil || len(got) != 1 {
		t.Fatalf("ValidateContent = %d findings, %v; want 1", len(got), err)
	}
	detector.AssignLineColumns(got)
	if at := strings.LastIndex(line, columnVIN); got[0].StartColumn != at+1 {
		t.Errorf("after AssignLineColumns the VIN is at column %d, want %d; the search alone would put "+
			"it inside the ARN, at %d", got[0].StartColumn, at+1, strings.Index(line, columnVIN)+1)
	}
}

// Every finding's columns name exactly its text on its line, over the forms the validator reads: a
// lowercase VIN, one admitted by a label on the line above (labels.go), one in a table column.
func TestEveryFindingColumnNamesItsText(t *testing.T) {
	v := NewValidator()
	contents := []string{
		"VIN: " + columnVIN + "\n",
		"vin " + strings.ToLower(columnVIN) + " on the title\n",
		"Vehicle identification number:\n  WVWZZZ1JZ3W386752\n",
		"make,model,vin\nHonda,Accord," + columnVIN + "\n",
		"chassis WBA3A5C58FK198058 and VIN " + columnVIN + "\n",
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

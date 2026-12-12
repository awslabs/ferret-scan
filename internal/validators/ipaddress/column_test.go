// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ipaddress

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// Each finding is positioned at its own bytes, not at the first copy of its text on the line (#1206):
// the validator rejects a copy that is part of a longer dotted run or glued to letters, and reports a
// later one. want lists the 0-based offsets of the reported addresses, in the order reported.
func TestFindingColumnIsItsOwnOccurrence(t *testing.T) {
	v := NewValidator()
	for _, c := range []struct {
		name, line string
		want       []int
	}{
		{"inside a five-part dotted run, then alone",
			"build 1.203.12.19.85 deployed to host 203.12.19.85", []int{38}},
		{"glued to letters, then alone", "key x203.12.19.85y host ip 203.12.19.85", []int{27}},
		{"inside two rejected tokens, then alone",
			"build 1.203.12.19.85, key x203.12.19.85y, host ip 203.12.19.85", []int{50}},
		{"an IPv6 address glued to letters, then alone",
			"id x2606:4700:4700::1111z endpoint 2606:4700:4700::1111 online", []int{35}},
		// Decoys: the first copy IS the reported one, and a repeated address is reported once.
		{"decoy: alone first", "host 203.12.19.85, build 1.203.12.19.85", []int{5}},
		{"decoy: repeated, reported once", "host ip 203.12.19.85 and again 203.12.19.85", []int{8}},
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

// The column survives the scan convergence: detector.AssignLineColumns keeps it.
func TestFindingColumnSurvivesAssignLineColumns(t *testing.T) {
	v := NewValidator()
	got, err := v.ValidateContent("key x203.12.19.85y host ip 203.12.19.85\n", "column.txt")
	if err != nil || len(got) != 1 {
		t.Fatalf("ValidateContent = %d findings, %v; want 1", len(got), err)
	}
	detector.AssignLineColumns(got)
	if got[0].StartColumn != 28 || got[0].EndColumn != 40 {
		t.Errorf("after AssignLineColumns the address is at %d-%d, want 28-40", got[0].StartColumn, got[0].EndColumn)
	}
}

// Every finding's columns name exactly its text on its line, over the forms the validator reads.
func TestEveryFindingColumnNamesItsText(t *testing.T) {
	v := NewValidator()
	lines := []string{
		"server ip 203.0.114.7 and 198.51.99.20", "listen 203.12.19.85:8443", "allow 203.12.19.0/24",
		"endpoint 2606:4700:4700::1111 online", "peer 2a00:1450:4001:81b::200e via 2001:4860:4860::8888",
		"src,dst\n203.12.19.85,198.18.140.9", "[2607:f8b0:4005:80b::200e]:443",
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

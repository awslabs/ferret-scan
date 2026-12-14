// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package bankaccount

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
// the validator drops a copy inside an ARN (#1093), and its patterns do not match a copy glued to a
// letter, so a later copy is the finding. copies lists which copies of text the findings of typ are,
// in the order reported.
func TestFindingColumnIsItsOwnOccurrence(t *testing.T) {
	v := NewValidator()
	for _, c := range []struct {
		name, line, typ, text string
		copies                []int
	}{
		{"an ARN's account field, then alone",
			"role arn:aws:iam::987654321098:role/payroll pays to bank account number 987654321098",
			"US_BANK_ACCOUNT", "987654321098", []int{1}},
		{"three copies, the first two in ARNs",
			"role arn:aws:iam::987654321098:role/a arn:aws:iam::987654321098:role/b bank account 987654321098",
			"US_BANK_ACCOUNT", "987654321098", []int{2}},
		{"glued to letters, then alone", "ref X987654321098Y bank account 987654321098",
			"US_BANK_ACCOUNT", "987654321098", []int{1}},
		{"a routing number in an ARN, then alone",
			"routing arn:aws:iam::021000021:role/x and the routing number is 021000021",
			"ABA_ROUTING", "021000021", []int{1}},
		{"an IBAN glued to a letter, then alone",
			"payment ref xGB82WEST12345698765432 to IBAN GB82WEST12345698765432",
			"IBAN", "GB82WEST12345698765432", []int{1}},
		{"a grouped IBAN glued to a letter, then alone",
			"ref xGB82 WEST 1234 5698 7654 32 and IBAN GB82 WEST 1234 5698 7654 32",
			"IBAN", "GB82 WEST 1234 5698 7654 32", []int{1}},
		// U+017F uppercases from 2 bytes to 1, so an offset in the uppercased copy is 2 bytes short
		// here: the column must be the original line's (see upperWithOffsets).
		{"an IBAN after runes that uppercase shorter",
			"\u017f\u017f ref xGB82WEST12345698765432, IBAN GB82WEST12345698765432",
			"IBAN", "GB82WEST12345698765432", []int{1}},
		{"a SWIFT code glued to letters, then alone", "ref XCHASUS33X swift code CHASUS33",
			"SWIFT_BIC", "CHASUS33", []int{1}},
		// The same value twice, both reported, each at its own copy.
		{"the same account twice", "bank account 987654321098, again account 987654321098",
			"US_BANK_ACCOUNT", "987654321098", []int{0, 1}},
		{"the same routing number twice", "routing number 021000021 and routing number 021000021",
			"ABA_ROUTING", "021000021", []int{0, 1}},
		// Decoy: the first copy IS the finding.
		{"decoy: alone first, then in an ARN",
			"bank account number: 987654321098 role arn:aws:iam::987654321098:role/x",
			"US_BANK_ACCOUNT", "987654321098", []int{0}},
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
	const line = "role arn:aws:iam::987654321098:role/payroll pays to bank account number 987654321098"
	got, err := NewValidator().ValidateContent(line+"\n", "column.txt")
	if err != nil || len(got) != 1 {
		t.Fatalf("ValidateContent = %d findings, %v; want 1", len(got), err)
	}
	detector.AssignLineColumns(got)
	if at := strings.LastIndex(line, "987654321098"); got[0].StartColumn != at+1 {
		t.Errorf("after AssignLineColumns the account is at column %d, want %d; the search alone "+
			"would put it inside the ARN, at %d", got[0].StartColumn, at+1, strings.Index(line, "987654321098")+1)
	}
}

// Every finding's columns name exactly its text on its line, over the forms the validator reads.
func TestEveryFindingColumnNamesItsText(t *testing.T) {
	v := NewValidator()
	lines := []string{
		"IBAN: GB82WEST12345698765432", "IBAN GB82 WEST 1234 5698 7654 32 BIC: NWBKGB2L",
		"IBAN DE89-3704-0044-0532-0130-00", "IBAN DE89  3704  0044  0532  0130  00",
		"bank_iban_DE89370400440532013000_2026", "Payment ref \u017f IBAN GB82WEST12345698765432 end",
		"swift code CHASUS33 and bic NWBKGB2L", "routing number 021000021, account number 4000123456",
		"bank account 12345678 and 98765432109876543", "direct deposit acct 000123456789",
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
			t.Errorf("%s %q on %q: columns %d-%d do not name the finding's own bytes",
				m.Type, m.Text, line, m.StartColumn, m.EndColumn)
		}
	}
}

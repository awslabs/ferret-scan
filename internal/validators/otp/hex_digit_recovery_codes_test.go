// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package otp

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// #1245: a recovery code drawn from hex characters or from digits only matched reHexDashBlock and
// was skipped in every context. It is now reported when an explicit "recovery code(s)" or "backup
// code(s)" label precedes it on its line and its groups are not all a patterned run.

func TestHexAndDigitCodesAfterALabelAreReported(t *testing.T) {
	cases := []struct{ name, line, want string }{
		{"hex pairs", "Recovery codes: 7d3a0-f2c91 e84b6-1a5fd 0c9e2-b7d43",
			"[0c9e2-b7d43=60 7d3a0-f2c91=60 e84b6-1a5fd=60]"},
		{"digit pairs", "Backup codes: 3819-2047 5562-9031 7740-1286",
			"[3819-2047=60 5562-9031=60 7740-1286=60]"},
		{"singular label", "Backup code: 3819-2047 5562-9031",
			"[3819-2047=75 5562-9031=75]"},
		{"label after other words", "Your 2FA recovery codes are 7d3a0-f2c91 e84b6-1a5fd",
			"[7d3a0-f2c91=75 e84b6-1a5fd=75]"},
		{"upper-case hex", "Recovery codes: 7D3A0-F2C91 E84B6-1A5FD",
			"[7D3A0-F2C91=60 E84B6-1A5FD=60]"},
		{"three groups", "Recovery codes: 7d3a-f2c9-e84b 1a5f-0c9e-b7d4",
			"[1a5f-0c9e-b7d4=70 7d3a-f2c9-e84b=70]"},
		{"BitLocker key, groups of six", "Backup codes: 123459-402716-838205-616873-091527-775340-264918-503862",
			"[123459-402716-838205-616873-091527=70 775340-264918-503862=70]"},
		{"steps of three are not a pattern", "Recovery codes: 1470-9630 0369-fc96",
			"[0369-fc96=60 1470-9630=60]"},
		{"one patterned group among random ones", "Recovery codes: 1234-9d3a 5562-9031",
			"[1234-9d3a=60 5562-9031=60]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := fmt.Sprint(recoveryFindings(t, tc.line)); got != tc.want {
				t.Errorf("on %q reported %s, want %s", tc.line, got, tc.want)
			}
		})
	}
}

// Lines that must stay silent: no label before the block, patterned examples, ids that are not
// codes, and the label coming after the block.
func TestHexAndDigitBlocksStaySilentWithoutALabelOrWhenPatterned(t *testing.T) {
	cases := []struct{ name, line string }{
		{"no label, topic word only", "MFA session: aabb1122-ccdd-3344 eeff5566-7788-9900"},
		{"no label, backup in a path", "cp /backup/7d3a0-f2c91 /backup/e84b6-1a5fd"},
		{"label after the blocks", "7d3a0-f2c91 e84b6-1a5fd are the recovery codes"},
		{"ascending and descending digits", "Backup codes: 1234-5678 8765-4321 2468-1357"},
		{"repeated characters", "Backup codes: 0000-0000 1111-2222 9999-9999"},
		{"ascending hex", "Recovery codes: abcde-12345 01234-56789"},
		{"hex run across the digit-letter boundary", "Recovery codes: 89abc-def01 fedcb-a9876"},
		{"ZIP+4 near a topic word", "Backup site ZIP: 98101-1234 and 10001-2345 emergency"},
		{"phone numbers near a topic word", "Emergency contact backup 555-0100 and 555-0101"},
		{"date ranges near a topic word", "Backup window 2024-01-15 2024-01-16"},
		{"ISSN near a topic word", "Recovery in practice, ISSN 1234-5679 and 2049-3630"},
		{"a UUID after the label", "Recovery codes: 123e4567-e89b-12d3-a456-426614174000 123e4567-e89b-12d3-a456"},
		{"a single block", "Recovery codes: 7d3a0-f2c91"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := recoveryFindings(t, tc.line); len(got) != 0 {
				t.Errorf("reported %v on %q, want nothing", got, tc.line)
			}
		})
	}
}

// A line with a label and unrelated numbers is reported at LOW, which the issue measured and accepts.
func TestHexAndDigitNumbersAfterALabelAreLowConfidence(t *testing.T) {
	line := "Recovery codes: none generated yet, see ticket 20240115-0042 and 20240116-0043"
	if got, want := fmt.Sprint(recoveryFindings(t, line)), "[20240115-0042=50 20240116-0043=50]"; got != want {
		t.Errorf("on %q reported %s, want %s", line, got, want)
	}
}

func TestIsPatternedCode(t *testing.T) {
	yes := []string{"1234-5678", "8765-4321", "2468-1357", "0000-0000", "abcde-12345", "ABCDE-12345",
		"89abc-def01", "fedcb-a9876", "1111-2222-3333", "9012-3456", "def01-23456"}
	no := []string{"7d3a0-f2c91", "3819-2047", "1234-9d3a", "1235-5678", "1357-9bd1", "3819-2047",
		"1234-5678-9d3a"}
	for _, c := range yes {
		if !isPatternedCode(c) {
			t.Errorf("isPatternedCode(%q) = false, want true", c)
		}
	}
	for _, c := range no {
		if isPatternedCode(c) {
			t.Errorf("isPatternedCode(%q) = true, want false", c)
		}
	}
}

// Random codes of both alphabets are found, all of them, after a label, and none without one. A
// code in which every group happens to be patterned is the one thing that may be missed, so the
// generator skips those.
func TestRandomHexAndDigitCodesAreFoundOnlyAfterALabel(t *testing.T) {
	rng := rand.New(rand.NewSource(1245))
	for _, alphabet := range []string{"0123456789abcdef", "0123456789"} {
		for round := 0; round < 40; round++ {
			var codes []string
			for tries := 0; len(codes) < 4; tries++ {
				if tries > 1000 {
					t.Fatalf("no unpatterned code drawn from %q in 1000 tries", alphabet)
				}
				c := randomCode(rng, alphabet, 2, 5)
				if !isPatternedCode(c) {
					codes = append(codes, c)
				}
			}
			sort.Strings(codes)
			joined := strings.Join(codes, " ")
			got := recoveryFindings(t, "Recovery codes: "+joined)
			if len(got) != len(codes) {
				t.Fatalf("alphabet %q: %q reported %v, want all %d codes", alphabet, joined, got, len(codes))
			}
			if got := recoveryFindings(t, "MFA backup: "+joined); len(got) != 0 {
				t.Fatalf("alphabet %q: without a label %q reported %v", alphabet, joined, got)
			}
		}
	}
}

// The label must come before the block: a block that stands before the label stays silent, one after
// it is reported.
func TestOnlyBlocksAfterTheLabelAreReported(t *testing.T) {
	line := "7d3a0-f2c91 recovery codes: 3819-2047 5562-9031"
	if got, want := fmt.Sprint(recoveryFindings(t, line)), "[3819-2047=60 5562-9031=60]"; got != want {
		t.Errorf("on %q reported %s, want %s", line, got, want)
	}
}

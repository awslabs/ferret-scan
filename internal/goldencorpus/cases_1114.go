// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"fmt"
	"strings"
)

// The #1114 cases of the normalized second pass, in their own file and appended from an init as
// cases_1115.go is. The self-scan reads this file, so no source line holds a value: each is built by
// seq1114 at init.

// seq1114 returns n digits counting up from first and wrapping from 9 to 0: seq1114(1, 4) is "1234".
func seq1114(first, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + (first+i)%10)
	}
	return string(b)
}

func init() {
	const nbsp, enDash = "\u00a0", "\u2013"
	member := "W" + seq1114(1, 8) + "0"
	// The trigger of the second pass: an en dash between two digits, on a line of its own.
	trigger := "See pages " + seq1114(1, 1) + "0" + enDash + seq1114(1, 2) + " of the appendix.\n"
	filler := "The review continued with the usual items.\n"

	// Thirty lines of preamble, so the values sit past the 21 lines the pass keeps for the table analysis
	// (the first line that is not blank and the 20 after it) and only the line scope can reach them.
	var preamble strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&preamble, "Item %d of the minutes was noted without discussion.\n", i)
	}

	// MEDICAL_ID only: a type the corpus already holds, so the metadata-key census does not move. The
	// demo's second line, an account number behind `Account<NBSP>Number:`, is in the execguard sweep
	// (TestLineScopedPassEqualsWholeDocumentPass, "nbsp-demo").
	Cases = append(Cases,
		Case{
			Name: "normalized_pass_nbsp_label_1114",
			Description: "#1114: the NBSP demo. The label holds a NO-BREAK SPACE, so only the normalized " +
				"second pass sees `Member ID:`; the pass runs because a line three below holds an en dash " +
				"between digits. INSURANCE_MEMBER_ID on line 31 must be reported: it comes from a line " +
				"the normalization changed that is not the trigger's, so a pass scoped to the trigger's " +
				"line and its neighbours would lose it.",
			Checks: []string{"MEDICAL_ID"},
			Input: preamble.String() +
				"Member" + nbsp + "ID: " + member + "\n" +
				filler + filler +
				trigger,
		},
		Case{
			Name: "normalized_pass_label_above_1114",
			Description: "#1114: a label on its own line, holding a NO-BREAK SPACE, above a value the " +
				"normalization does not change, with the trigger five lines below. The line-scoped pass " +
				"re-runs each changed line with one line either side, so the value on line 32 is reported " +
				"through its label on line 31.",
			Checks: []string{"MEDICAL_ID"},
			Input: preamble.String() +
				"Member" + nbsp + "ID:\n" +
				member + "\n" +
				filler + filler + filler + filler +
				trigger,
		},
	)
}

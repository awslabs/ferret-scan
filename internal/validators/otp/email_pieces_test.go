// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package otp

import (
	"reflect"
	"strings"
	"testing"
)

// #1229: on a line that names backup, recovery, emergency, 2fa or mfa, the local part and a domain label
// of one e-mail address each match the recovery-code block pattern, and main reported both as
// RECOVERY_CODES. A piece of an address is part of the address, so it is dropped, never demoted. The
// answer comes from the bytes of the line (kwmatch.InsideEmailAddress), not from the email check: this
// validator runs alone here, as it does under --checks OTP.

// issue1229Lines is the issue's reproduction. Main reported six pieces on lines 1-3: site-ops24 5 and
// plant-east2 15, team-2024 15 and data-ctr01 5, HELP-DESK 30 and ACME-CORP 30. Line 4 has no keyword
// and line 5 one hyphenated piece, so they reported none.
const issue1229Lines = "Emergency contact: site-ops24@plant-east2.example.com\n" +
	"Backup alerts go to team-2024@data-ctr01.example.org\n" +
	"MFA help: HELP-DESK@ACME-CORP.EXAMPLE.COM\n" +
	"Plain contact: site-ops24@plant-east2.example.com\n" +
	"Backup alerts go to jsmith@example.com and team-2024@example.org\n"

// highPieces is the line on which the pieces outrank the address: on main both scored 100 HIGH and the
// address 53 LOW, so the pre-commit hook blocked on two pieces of an e-mail address. mediumPieces gave
// 70 MEDIUM each.
const (
	highPieces   = "MFA 2FA two-factor recovery code contact: ABCD-EFGH-JKLM@PQRS-TUVW-XYZA.invalid"
	mediumPieces = "Emergency contact: WXYZ-2345-6789@QRST-4567-8912.invalid"
)

func TestPiecesOfAnEmailAddressAreNotRecoveryCodes(t *testing.T) {
	const addr = "ABCD-EFGH-JKLM@PQRS-TUVW-XYZA.example.com"
	cases := []struct{ name, content string }{
		{"the issue's five lines", issue1229Lines},
		{"pieces at 100 HIGH on main", highPieces},
		{"two lines, 100 HIGH and 70 MEDIUM on main", highPieces + "\n" + mediumPieces},
		{"angle brackets", "MFA recovery codes contact: <" + addr + ">"},
		{"double quotes", `MFA backup codes owner: "` + addr + `"`},
		{"mailto link", "Recovery codes are mailed from mailto:" + addr},
		{"address at the start of the line", addr + " holds the MFA recovery codes"},
		{"address ends a sentence", "MFA recovery codes go to " + addr + "."},
		{"two addresses", "Backup codes: ABCD-EFGH@WXYZ-2345.example.com, JKLM-NPQR@STUV-6789.example.org"},
		{"guillemets", "MFA Notfall: \u00ab" + addr + "\u00bb"},
		{"ellipsis after it", "MFA recovery: " + addr + "\u2026"},
		{"no-break space before it", "MFA recovery:\u00a0" + addr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := recoveryFindings(t, tc.content); len(got) != 0 {
				t.Errorf("reported %v, want no RECOVERY_CODES: every block is a piece of an address", got)
			}
		})
	}
}

// The controls: a code written next to an address, or in bytes that are not an address under the
// definition, keeps exactly what main reports, confidence included.
func TestRecoveryCodesNextToAnEmailAddressAreStillReported(t *testing.T) {
	const addr = "site-ops24@plant-east2.example.com"
	// The shape measured on the private corpus: the tag after the '+' of a plus address.
	const plusTag = "teamlead+abc12-accounts@example.com"
	const plusJoined = "GHJK-5678+MNPQ-9012+ops-desk1@example.com"
	const pctJoined = "GHJK-5678%20MNPQ-9012%20ops-desk1@example.com"
	cases := []struct {
		name, line string
		want       []string
	}{
		// The measured shape: the tag is dropped and the codes after the address keep main's confidences.
		// Main also reported the tag, abc12-accounts 20.
		{"a plus tag and codes after the address", "MFA recovery codes for " + plusTag + ": GHJK-5678 MNPQ-9012",
			[]string{"GHJK-5678=30", "MNPQ-9012=30"}},
		// A '+' or a '%' ends the local part (see the doc comment of kwmatch.InsideEmailAddress), so codes
		// joined to an address the way URL-encoded text writes spaces keep main's answer. On the '%20' line
		// only the fragment after the last "%20" is the local part, so it alone is dropped: main also
		// reported 20ops-desk1 15.
		{"codes joined to an address by plus signs", "q=backup+codes+" + plusJoined,
			[]string{"GHJK-5678=15", "MNPQ-9012=15"}},
		{"codes joined to an address by %20", "backup=" + pctJoined,
			[]string{"20MNPQ-9012=5", "GHJK-5678=15"}},
		// The issue's second criterion. Main also reported the address's pieces, site-ops24 5 and
		// plant-east2 15.
		{"codes before an address", "Recovery codes: GHJK-5678 MNPQ-9012 for " + addr,
			[]string{"GHJK-5678=15", "MNPQ-9012=15"}},
		{"codes after an address", "MFA recovery codes: " + addr + " GHJK-5678 MNPQ-9012",
			[]string{"GHJK-5678=30", "MNPQ-9012=30"}},
		{"codes after a comma", "MFA recovery codes: " + addr + ",GHJK-5678,MNPQ-9012",
			[]string{"GHJK-5678=30", "MNPQ-9012=30"}},
		// The domain as read ends at "GHJK", so the block runs past the address and is not inside it.
		{"a code glued to the domain", "MFA recovery codes: " + addr + ".GHJK-5678 MNPQ-9012",
			[]string{"GHJK-5678=30", "MNPQ-9012=30"}},
		{"the same blocks with no address", "MFA help: HELP-DESK ACME-CORP",
			[]string{"ACME-CORP=75", "HELP-DESK=75"}},
		// Not an address under the definition, so main's answer stands, pieces included.
		{"a host with no dot", "MFA recovery codes: site-ops24@plant-east2 GHJK-5678",
			[]string{"GHJK-5678=75", "plant-east2=75", "site-ops24=65"}},
		{"two at signs", "MFA recovery codes: ABCD-EFGH@JKLM-NPQR@STUV-WXYZ.example.com",
			[]string{"ABCD-EFGH=30", "JKLM-NPQR=30", "STUV-WXYZ=30"}},
		{"a local part longer than 64 bytes",
			"MFA recovery codes: " + strings.Repeat("a", 60) + ".ABCD-EFGH@WXYZ-2345.example.com",
			[]string{"ABCD-EFGH=30", "WXYZ-2345=30"}},
		{"a non-ASCII letter after the at sign", "MFA recovery codes: ABCD-EFGH@\u00fcber-ops.example.com JKLM-NPQR",
			[]string{"ABCD-EFGH=30", "JKLM-NPQR=30"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := recoveryFindings(t, tc.line); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("reported %v, want %v", got, tc.want)
			}
		})
	}
}

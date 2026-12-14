// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

// The case of #1229 in its own file, as cases_1115.go is: on a line that names backup, recovery,
// emergency, 2fa or mfa, a hyphenated piece of an e-mail address is part of the address, not a recovery
// code. Each address is joined at init (address1229) and no source line holds a keyword next to an
// address's pieces, so this file's own lines are not findings for the repository self-scan.

// address1229 joins a local part and a domain into an e-mail address.
func address1229(local, domain string) string { return local + "@" + domain }

func init() {
	ops := address1229("site-ops24", "plant-east2.example.com")
	team := address1229("team-2024", "data-ctr01.example.org")
	help := address1229("HELP-DESK", "ACME-CORP.EXAMPLE.COM")
	jsmith, team2 := address1229("jsmith", "example.com"), address1229("team-2024", "example.org")
	high := address1229("ABCD-EFGH-JKLM", "PQRS-TUVW-XYZA.invalid")
	medium := address1229("WXYZ-2345-6789", "QRST-4567-8912.invalid")
	codes := "GHJK-5678 MNPQ-9012"
	Cases = append(Cases, Case{
		Name: "otp_recovery_email_pieces",
		Description: "#1229: on a line that names backup, recovery, emergency, 2fa or mfa, the local part and " +
			"a domain label of one e-mail address each match the recovery-code block pattern, and main " +
			"reported both as RECOVERY_CODES next to the address. Lines 1-5 are the issue's reproduction: " +
			"lines 1-3 gave two pieces each (6 findings, all LOW), line 4 has no keyword and line 5 one " +
			"hyphenated piece; the 6 e-mail findings are unchanged and the pieces are gone. Line 6 keeps its " +
			"two codes next to an address. Line 7 gave its two pieces at 100 HIGH while the address scores " +
			"LOW, so the pre-commit hook blocked on them, and line 8 gave its pieces at 70 MEDIUM; both now " +
			"report the address alone.",
		Checks: []string{"OTP", "EMAIL"},
		Input: "Emergency contact: " + ops + "\n" +
			"Backup alerts go to " + team + "\n" +
			"MFA help: " + help + "\n" +
			"Plain contact: " + ops + "\n" +
			"Backup alerts go to " + jsmith + " and " + team2 + "\n" +
			"Recovery codes: " + codes + " for " + ops + "\n" +
			"MFA 2FA two-factor recovery code contact: " + high + "\n" +
			"Emergency contact: " + medium + "\n",
	})
}

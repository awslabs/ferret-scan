// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

// The case of #1245 in its own file, as cases_1229.go is: a recovery code made only of hex characters
// or only of digits is reported when an explicit "recovery codes" or "backup codes" label comes before
// it on its line, and stays silent without the label or when every group is a patterned example.

func init() {
	Cases = append(Cases, Case{
		Name: "otp_hex_digit_recovery_codes",
		Description: "#1245: lines 1 and 2 are the issue's reproduction: hex codes and digit codes after an " +
			"explicit label were skipped as hex-only blocks and gave no finding, so no redacted copy was " +
			"written; each now gives 3 RECOVERY_CODES at 60. Line 3 (letters beyond a-f) was reported before " +
			"and is unchanged. Lines 4 and 5 are patterned examples and stay silent, as does line 6, which " +
			"has no label, and line 7, whose label comes after its blocks.",
		Checks: []string{"OTP"},
		Input: "Recovery codes: 7d3a0-f2c91 e84b6-1a5fd 0c9e2-b7d43\n" +
			"Backup codes: 3819-2047 5562-9031 7740-1286\n" +
			"Recovery codes: 4f9k2-8xq3m 7b2n9-k4p8w a3m7q-9x2k5\n" +
			"Backup codes: 1234-5678 8765-4321 2468-1357\n" +
			"Recovery codes: abcde-12345 01234-56789\n" +
			"MFA session: aabb1122-ccdd-3344 eeff5566-7788-9900\n" +
			"5c8e1-d07fa 2b9d4-6e3c8 are the recovery codes\n",
	})
}

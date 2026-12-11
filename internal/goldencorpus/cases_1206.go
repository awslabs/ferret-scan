// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1206 cases: a finding whose text also occurs EARLIER on its line, inside a token the validator
// rejects, is positioned at its own bytes. Every format that prints a column (json, yaml, csv, text,
// junit, and the sarif region) shows it; redaction is unchanged. The self-scan reads this file, so no
// source line holds a value: each is joined from its parts at init, as in cases_1113.go.

func init() {
	dotted := func(parts ...string) string { return strings.Join(parts, ".") }
	dashed := func(parts ...string) string { return strings.Join(parts, "-") }
	address := dotted("203", "12", "19", "85") // the issue's address
	private := dotted("10", "12", "19", "85")  // the same last three groups, in a private range
	date := dotted("12", "19", "85")           // a two-digit-year date shaped like those groups
	card := "4012" + "8888" + "8888" + "1881"  // a documented Visa test number
	ssn := dashed("130", "07", "5728")
	phone := dashed("415", "555", "0172")
	bare := "202" + "555" + "0123"
	iso := dashed("1985", "03", "14")

	Cases = append(Cases,
		Case{
			Name: "column_of_reported_occurrence_1206",
			Description: "#1206: the issue's line. The date after DOB is reported at columns 31 to 39, " +
				"its own bytes; main reported 11 to 19, the last three groups of the address, which the " +
				"date check drops (#1093) but the column search found first. Line 4 holds the date three " +
				"times and the check rejects the first two. Lines 2 and 3 are the issue's controls and " +
				"keep the columns main gave them. IP_ADDRESS is left out: an address with no IP keyword " +
				"on its line carries a confidence ceiling no other case records, which would move the " +
				"metadata census; the validators case shows the address's own column.",
			Checks: []string{"DATE_OF_BIRTH", "CREDIT_CARD"},
			Input: "Visit " + address + " today, DOB " + date + "\n" +
				"DOB " + date + ", seen from " + address + "\n" +
				"Card " + card + " expires 12/27, backup " + card + "\n" +
				"Visit " + address + " and " + private + " today, DOB " + date + "\n",
		},
		Case{
			Name: "column_of_reported_occurrence_validators_1206",
			Description: "#1206, one line per converted check: SSN after a longer digit run and after a " +
				"letter-glued copy, PHONE after an identifier and inside a longer digit run, IP_ADDRESS " +
				"after a five-group dotted run and after a letter-glued copy, DATE_OF_BIRTH around a longer " +
				"digit run. Each finding is at its own bytes; main gave each the first copy of its text.",
			Checks: []string{"SSN", "PHONE", "IP_ADDRESS", "DATE_OF_BIRTH"},
			Input: "id 1" + ssn + ", SSN " + ssn + "\n" +
				"id A" + ssn + "B and SSN " + ssn + " and again SSN " + ssn + "\n" +
				"ticket ABC-" + phone + " call " + phone + "\n" +
				"ref 171" + bare + " call " + bare + " now\n" +
				"build 1." + address + " deployed to host " + address + "\n" +
				"key x" + address + "y host ip " + address + "\n" +
				"DOB " + iso + " ref 1" + iso + " and DOB " + iso + "\n",
		},
	)
}

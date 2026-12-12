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
	awsAccount := "1234" + "5678" + "9012" // the account id of AWS's documentation
	bankAccount := "9876" + "5432" + "1098"
	routing := "0210" + "00021"     // a published routing number
	vin := "1HGCM8" + "2633A004352" // a sample VIN with a valid check digit
	npi := "12453" + "19599"        // passes the NPI check digit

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

	// A file case rather than a content case: it runs the file path the CLI takes (core.ScanFile and
	// the redaction sink), and the metadata census reads content cases only. As a content case it would
	// add NPI and US_BANK_ACCOUNT to the census, two types no case reports today.
	FileCases = append(FileCases,
		FileCase{
			Name: "file_column_of_reported_occurrence_arn_1206",
			Description: "#1206, the checks that drop a copy of their value inside an ARN (#1093): a bank " +
				"account number, a routing number, a VIN and an NPI each written first as a field of an " +
				"ARN, which the check drops, and then on their own. Each finding is at the copy after the " +
				"ARN; main gave each the copy inside the ARN. The last line holds the account number three " +
				"times, the first two in ARNs.",
			Checks:   []string{"BANK_ACCOUNT", "VIN", "MEDICAL_ID"},
			Filename: "arn_fields.txt",
			Content: []byte("role arn:aws:iam::" + bankAccount + ":role/payroll pays to bank account number " +
				bankAccount + "\n" +
				"routing arn:aws:iam::" + routing + ":role/x and the routing number is " + routing + "\n" +
				"instance arn:aws:ec2:us-east-1:" + awsAccount + ":instance/" + vin + " belongs to VIN " + vin + "\n" +
				"user arn:aws:iam::" + awsAccount + ":user/" + npi + " is provider NPI " + npi + "\n" +
				"role arn:aws:iam::" + bankAccount + ":role/a arn:aws:iam::" + bankAccount + ":role/b bank account " +
				bankAccount + "\n"),
			Tier1Parity: true,
		},
	)
}

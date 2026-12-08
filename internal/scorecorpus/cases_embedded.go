// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scorecorpus

// Values that sit inside a longer token (#1093): the three groups of a dotted quad that read as a
// date, and the account id, resource id or bucket part of an ARN that read as a bank account, a VIN,
// an NPI, an SSN or a recovery code. On the private corpus at main @ 109bf13f they were 2,936 of the
// 3,166 findings that sit inside another finding. The token is reported once, as the IP address or the
// ARN; the bytes inside it are an octet or an ARN field, not a second value.
//
// The decoys run with only the validator under test enabled, so the answer cannot come from the
// ipaddress or cloudresources check claiming the span. OTP is not scored in this corpus (see
// UnscoredChecks); its ARN decoy is a unit test in internal/validators/otp.
//
// The controls are the other half: the same shapes standing alone must keep being reported, and so
// must a bare value that shares a line with an ARN carrying the same digits.

// embeddedRow is one validator's decoys (a token that holds its pattern) and controls (the same
// shapes standing alone). Each row is its own pair of cases with one check enabled, so the cost of a
// regression lands on that check's scorecard and nothing else.
type embeddedRow struct {
	name, check, decoys, controls string
	labels                        []Label
}

var embeddedRows = []embeddedRow{
	{
		name: "dob", check: "DATE_OF_BIRTH",
		decoys: "gateway 12.19.85.4 is up\n" +
			"born 12.19.85.4 or so\n" +
			"DOB: 10.20.30.1994\n" +
			"date of birth arn:aws:s3:::bucket/12.19.85 key\n",
		controls: "Date of birth: 12.19.85\n" +
			"Date of birth: 12/19/1985 role arn:aws:iam::123456789012:role/x\n",
		labels: []Label{
			{Line: 1, Value: "12.19.85", Types: []string{"DATE_OF_BIRTH"}, MinBand: BandHigh},
			{Line: 2, Value: "12/19/1985", Types: []string{"DATE_OF_BIRTH"}, MinBand: BandHigh},
		},
	},
	{
		name: "bank", check: "BANK_ACCOUNT",
		decoys: "bank account number arn:aws:iam::123456789012:role/x\n" +
			"bank account arn:aws:iam::123456789012:user/payments\n",
		controls: "Account number: 987654321098\n" +
			"bank account number: 987654321098 role arn:aws:iam::123456789012:role/x\n",
		labels: []Label{
			{Line: 1, Value: "987654321098", Types: []string{"US_BANK_ACCOUNT"}, MinBand: BandMedium},
			{Line: 2, Value: "987654321098", Types: []string{"US_BANK_ACCOUNT"}, MinBand: BandHigh},
		},
	},
	{
		name: "vin", check: "VIN",
		decoys:   "vehicle VIN arn:aws:ec2:us-east-1:123456789012:instance/1HGCM82633A004352\n",
		controls: "VIN: 1HGCM82633A004352\n",
		labels:   []Label{{Line: 1, Value: "1HGCM82633A004352", Types: []string{"VIN"}, MinBand: BandHigh}},
	},
	{
		name: "npi", check: "MEDICAL_ID",
		decoys:   "NPI provider arn:aws:iam::123456789012:user/1245319599\n",
		controls: "NPI: 1245319599\n",
		labels:   []Label{{Line: 1, Value: "1245319599", Types: []string{"NPI"}, MinBand: BandHigh}},
	},
	{
		name: "ssn", check: "SSN",
		decoys: "SSN arn:aws:iam::123456789012:user/130075728\n",
		controls: "SSN: 130-07-5728\n" +
			"SSN: 130-07-5728 arn:aws:iam::123456789012:user/130075728\n",
		labels: []Label{
			{Line: 1, Value: "130-07-5728", Types: []string{"SSN"}, MinBand: BandHigh},
			{Line: 2, Value: "130-07-5728", Types: []string{"SSN"}, MinBand: BandHigh},
		},
	},
}

func init() {
	var cases []Case
	for _, r := range embeddedRows {
		cases = append(cases,
			Case{
				Name:   "embedded_decoys_" + r.name,
				Origin: "synthetic (#1093)",
				Rationale: "A date-shaped prefix of a dotted quad, or a field of an ARN, is not this type of value. " +
					"Reporting it doubles every IP address and ARN in an infrastructure file with a finding a " +
					"reviewer must dismiss one by one.",
				Checks:   []string{r.check},
				Input:    r.decoys,
				Negative: true,
			},
			Case{
				Name:   "embedded_controls_" + r.name,
				Origin: "synthetic (#1093)",
				Rationale: "The same shape standing alone is still reported, and so is a bare value that shares a " +
					"line with an ARN: a guard that dropped the line would turn a real value into cleartext.",
				Checks:     []string{r.check},
				Input:      r.controls,
				Labels:     r.labels,
				Redactable: true,
			})
	}
	Register(checkCorpus{Check: "embedded_shapes", Gated: cases})
}

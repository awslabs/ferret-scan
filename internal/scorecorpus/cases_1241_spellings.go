// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scorecorpus

// The cases of #1241: one value written twice on one line, once in ASCII and once with a character the
// normalized pass folds, one case per fold class (a dash, a no-break space, a fullwidth digit, a
// zero-width space). Before #1241 the pass dropped the second spelling as a duplicate of the first, so
// only the ASCII copy was reported and redacted and the other spelling survived in the redacted copy:
// each labelled second spelling was a whole_leak, under every strategy. The PHONE case is the check that
// reports a number once per line, whose second spelling the pass reports as a copy of the first finding.
// The last two cases are the wrong-bytes form and its decoy: a value after a rejected copy of its digits
// is reported on its own bytes, and a second spelling glued to a digit is not reported, as in ASCII.
//
// Each case is one line, so no other line's finding can mask a copy through the completeness sweep and
// hide a lost finding. Every character the pass folds is written as an escape.
func init() {
	const (
		en = "\u2013" // EN DASH
		nb = "\u00a0" // NO-BREAK SPACE
		zw = "\u200b" // ZERO WIDTH SPACE
	)
	ssn := []string{"SSN"}
	visa := []string{"VISA"}
	phone := []string{"PHONE"}
	rationale := "A value written twice on one line, in ASCII and in a spelling the normalized pass folds: " +
		"a table row flattened to a line, a letter quoting a number, text pasted from two sources. Both " +
		"copies must be reported, and neither may reach a redacted copy in cleartext."
	Register(checkCorpus{
		Check: "multi",
		Gated: []Case{
			{
				Name:      "spelling_dash_ssn_1241",
				Origin:    "synthetic (#1241: the issue's line)",
				Rationale: rationale,
				Checks:    ssn,
				Input:     "SSN 130-07-5728 and SSN 130" + en + "07" + en + "5728\n",
				Labels: []Label{
					{Line: 1, Value: "130-07-5728", Types: ssn, MinBand: BandHigh},
					{Line: 1, Value: "130" + en + "07" + en + "5728", Types: ssn, MinBand: BandHigh},
				},
				Redactable: true,
			},
			{
				Name:      "spelling_no_break_space_card_1241",
				Origin:    "synthetic (#1241, the documented Visa test number)",
				Rationale: rationale,
				Checks:    []string{"CREDIT_CARD"},
				Input:     "Card 4012 8888 8888 1881 and card 4012" + nb + "8888" + nb + "8888" + nb + "1881\n",
				Labels: []Label{
					{Line: 1, Value: "4012 8888 8888 1881", Types: visa, MinBand: BandLow},
					{Line: 1, Value: "4012" + nb + "8888" + nb + "8888" + nb + "1881", Types: visa, MinBand: BandLow},
				},
				Redactable: true,
			},
			{
				Name:      "spelling_fullwidth_digit_ssn_1241",
				Origin:    "synthetic (#1241)",
				Rationale: rationale,
				Checks:    ssn,
				Input:     "SSN 131-07-5728 and SSN \uff11\uff13\uff11-\uff10\uff17-\uff15\uff17\uff12\uff18\n",
				Labels: []Label{
					{Line: 1, Value: "131-07-5728", Types: ssn, MinBand: BandHigh},
					{Line: 1, Value: "\uff11\uff13\uff11-\uff10\uff17-\uff15\uff17\uff12\uff18", Types: ssn, MinBand: BandHigh},
				},
				Redactable: true,
			},
			{
				Name:      "spelling_zero_width_ssn_1241",
				Origin:    "synthetic (#1241)",
				Rationale: rationale,
				Checks:    ssn,
				Input:     "SSN 132-07-5728 and SSN 132-07" + zw + "-5728\n",
				Labels: []Label{
					{Line: 1, Value: "132-07-5728", Types: ssn, MinBand: BandHigh},
					{Line: 1, Value: "132-07" + zw + "-5728", Types: ssn, MinBand: BandHigh},
				},
				Redactable: true,
			},
			{
				Name:      "spelling_dash_phone_1241",
				Origin:    "synthetic (#1241, a 555-01xx number)",
				Rationale: rationale + " PHONE reports a number once per line.",
				Checks:    phone,
				Input:     "call 415-555-0172 or 415" + en + "555" + en + "0172 now\n",
				Labels: []Label{
					{Line: 1, Value: "415-555-0172", Types: phone, MinBand: BandLow},
					{Line: 1, Value: "415" + en + "555" + en + "0172", Types: phone, MinBand: BandLow},
				},
				Redactable: true,
			},
			{
				Name:   "spelling_after_rejected_copy_ssn_1241",
				Origin: "synthetic (#1241, the wrong-bytes form)",
				Rationale: "The value's ASCII digits first inside a token the check rejects, then the value " +
					"with en dashes. Only the en-dash copy is the value: reporting the digits inside the token " +
					"masks part of it and, before #1241, left the value in cleartext.",
				Checks: ssn,
				Input:  "id 1133-07-5728 SSN 133" + en + "07" + en + "5728\n",
				Labels: []Label{
					{Line: 1, Value: "133" + en + "07" + en + "5728", Types: ssn, MinBand: BandHigh},
				},
				Redactable: true,
			},
			{
				Name:   "spelling_glued_second_copy_ssn_1241",
				Origin: "synthetic (#1241, the decoy of the wrong-bytes form)",
				Rationale: "The second spelling glued to a digit is part of a longer token, which the check " +
					"rejects in ASCII as well; only the first copy is the value.",
				Checks: ssn,
				Input:  "SSN 134-07-5728 and id 1134" + en + "07" + en + "5728\n",
				Labels: []Label{
					{Line: 1, Value: "134-07-5728", Types: ssn, MinBand: BandHigh},
				},
				Redactable: true,
			},
		},
	})
}

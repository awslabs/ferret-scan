// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"strconv"
	"strings"
)

// The #1241 cases of the normalized second pass: a value written twice on one line, once in ASCII and
// once with a character the normalization folds, is two findings and is redacted twice; a value written
// after a rejected copy of its text is reported on its own bytes. The self-scan reads this file, so no
// source line holds a value: each is joined from its parts at init, as in cases_1206.go. Every
// character the normalization folds is written as an escape.
//
// Each line holds its own value. Redaction masks every copy of a reported value anywhere in the file,
// so a value shared by two lines would let one line's finding mask the other line's copy and hide a
// finding the other line lost.

func init() {
	dashed := func(parts ...string) string { return strings.Join(parts, "-") }
	spelled := func(s, from, to string) string { return strings.ReplaceAll(s, from, to) }
	fullwidth := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if r >= '0' && r <= '9' {
				r += '\uff10' - '0'
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	// ssn returns the issue's value with its area number raised by i, one value per line.
	ssn := func(i int) string { return dashed(strconv.Itoa(130+i), "07", "5728") }
	const (
		enDash     = "\u2013"
		nbHyphen   = "\u2011"
		figureDash = "\u2012"
		minusSign  = "\u2212"
		noBreak    = "\u00a0"
		zeroWidth  = "\u200b"
	)
	cardGroups := strings.Join([]string{"4012", "8888", "8888", "1881"}, " ") // a documented Visa test number
	phone := dashed("415", "555", "0172")
	dob := dashed("03", "14", "1985")

	Cases = append(Cases,
		Case{
			Name: "normalized_pass_two_spellings_1241",
			Description: "#1241: each line holds one value twice, in ASCII and then with a dash, a no-break " +
				"space, a fullwidth digit or a zero-width space. Each line reports both copies and every " +
				"redacted copy masks both; main reported the first and left the second in cleartext. Line 8 " +
				"is PHONE, which reports a number once per line, so its second spelling is the pass's copy " +
				"of the first finding. Line 10 holds three spellings.",
			Checks: []string{"SSN", "CREDIT_CARD", "PHONE", "DATE_OF_BIRTH"},
			Input: "SSN " + ssn(0) + " and SSN " + spelled(ssn(0), "-", enDash) + "\n" +
				"SSN " + ssn(1) + " and SSN " + spelled(ssn(1), "-", nbHyphen) + "\n" +
				"SSN " + ssn(2) + " and SSN " + spelled(ssn(2), "-", figureDash) + "\n" +
				"SSN " + ssn(3) + " and SSN " + spelled(ssn(3), "-", minusSign) + "\n" +
				"SSN " + ssn(4) + " and SSN " + fullwidth(ssn(4)) + "\n" +
				"SSN " + ssn(5) + " and SSN " + strings.Replace(ssn(5), "-", zeroWidth+"-", 2) + "\n" +
				"Card " + cardGroups + " and card " + spelled(cardGroups, " ", noBreak) + "\n" +
				"call " + phone + " or " + spelled(phone, "-", enDash) + " now\n" +
				"DOB " + dob + " and DOB " + spelled(dob, "-", enDash) + "\n" +
				"SSN " + ssn(6) + ", SSN " + spelled(ssn(6), "-", enDash) + " and SSN " + fullwidth(ssn(6)) + "\n",
		},
		Case{
			Name: "normalized_pass_after_rejected_copy_1241",
			Description: "#1241, the wrong-bytes form: the line holds the value's ASCII digits first inside a " +
				"token the check rejects (glued to a digit, inside a ticket id), then the value with en " +
				"dashes. The finding is the en-dash copy at its own column, and the rejected token is left as " +
				"it is; main reported the digits inside the token, masked them, and left the value. Line 3 is " +
				"the decoy: the en-dash copy is the glued one, so only the ASCII value is reported, as main " +
				"reports it, and the glued copy is left as it is.",
			Checks: []string{"SSN", "PHONE"},
			Input: "id 1" + ssn(0) + " SSN " + spelled(ssn(0), "-", enDash) + "\n" +
				"ticket ABC-" + phone + " call " + spelled(phone, "-", enDash) + " now\n" +
				"SSN " + ssn(1) + " and id 1" + spelled(ssn(1), "-", enDash) + "\n",
		},
	)
}

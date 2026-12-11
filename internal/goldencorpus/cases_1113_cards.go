// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The card cases of #1113 part E1, a card number next to sentence punctuation, in their own file as
// cases_1115.go is. Every number is completed with its Luhn check digit at init (e1Card), so no source
// line holds a value the validator would report.

// e1Card joins digit groups and appends the Luhn check digit.
func e1Card(groups ...string) string {
	digits := strings.Join(groups, "")
	for d := byte('0'); d <= '9'; d++ {
		if s := digits + string(d); e1LuhnValid(s) {
			return s
		}
	}
	panic("unreachable: one of ten check digits always passes")
}

func e1LuhnValid(s string) bool {
	sum, double := 0, false
	for i := len(s) - 1; i >= 0; i-- {
		d := int(s[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// e1Group writes a 16-digit number in four groups of four, joined by sep.
func e1Group(pan, sep string) string {
	return pan[:4] + sep + pan[4:8] + sep + pan[8:12] + sep + pan[12:]
}

func init() {
	bare := e1Card("4000", "1234", "5678", "901")
	spaced, dashed := e1Group(bare, " "), e1Group(bare, "-")
	// A 13-digit ISBN that is also Luhn-valid, and a Luhn-valid 14-digit archive.org timestamp.
	isbn, stamp := e1Card("978", "030", "640", "000"), e1Card("2006", "1231", "2359", "0")
	Cases = append(Cases,
		Case{
			Name: "creditcard_sentence_punctuation",
			Description: "#1113 part E1: a card number next to sentence punctuation. Lines 1-7 end the " +
				"number with '.', '!' or '?' at the end of the line or before whitespace and a letter or a " +
				"quote; line 8 puts '#' before it (CC#), line 9 '#' before a bare run, line 10 '&' after it " +
				"in a query string. Each reports the VISA at the confidence of the same line with the " +
				"punctuation replaced by a space; before E1 lines 1-10 reported nothing. Line 9 has no card " +
				"word and is a bare run, so the bare-run ceiling holds it at MEDIUM 75. Line 11 is the " +
				"control, reported before and after.",
			Checks: []string{"CREDIT_CARD"},
			Input: "My card is " + spaced + ".\n" +
				"Is the card " + spaced + "?\n" +
				"Card: " + spaced + "! Thanks\n" +
				"Paid with card " + bare + "!\n" +
				"Card ending: " + dashed + ".\n" +
				"Is the card " + spaced + "? yes\n" +
				"Card " + spaced + ". \"Charged\" was the reply.\n" +
				"Paid with CC#" + spaced + " yesterday\n" +
				"see #" + bare + " above\n" +
				"GET /pay?card=" + bare + "&lang=en\n" +
				"Card number " + spaced + " is on file\n",
		},
		Case{
			Name: "creditcard_sentence_punctuation_decoys",
			Description: "#1113 part E1 decoys, which must stay EMPTY: the shapes the issue measured each " +
				"wider boundary would admit (its table, rows 5-11) and the ones E1's sentence rule leaves " +
				"out. A negative integer literal (line 1, '-' before), a decimal fraction (2, '.' before), a " +
				"path segment (3, '/' on both sides), a float literal divided by an expression (4: '.', " +
				"whitespace, then '/'), a Go rational literal (5, '/' after), an ISBN-13 and an archive.org " +
				"timestamp in URL paths (6, 7), '_' before (8), a file extension (9) and a decimal (10) " +
				"after '.', a digit after '. ' (11), a query after '?' (12), and '?' and '&' before the " +
				"number (13, 14). Every number passes Luhn.",
			Checks: []string{"CREDIT_CARD"},
			Input: "x := -" + bare + "\n" +
				"ratio = 0." + bare + "\n" +
				"GET /cards/" + bare + "/charge\n" +
				"const f = " + bare + ". / (1 << 30)\n" +
				"r.SetString(\"" + bare + "/3\")\n" +
				"https://catalog.example.org/isbn/" + isbn + "/details\n" +
				"https://web.archive.org/web/" + stamp + "/https://example.com/\n" +
				"id_" + bare + " ok\n" +
				"uploaded " + bare + ".pdf ok\n" +
				"value " + bare + ".5 units\n" +
				"Total: " + bare + ". 2 more\n" +
				"card=" + bare + "?x=1\n" +
				"GET /pay?" + bare + "\n" +
				"a&" + bare + " b\n",
		},
	)
}

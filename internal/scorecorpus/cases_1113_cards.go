// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scorecorpus

// The CREDIT_CARD cases of #1113 part E1: a card number next to sentence punctuation. Every value is
// one Luhn-valid Visa number (4000 1234 5678 9017) in the printed forms a person types, so every label
// is traceable to a value placed by hand. Before E1 the validator reported none of the labelled lines;
// the decoys are the shapes the issue measured each wider boundary would admit (its table, rows 5 to
// 11), all reported as nothing before and after.
func init() {
	const (
		spaced = "4000 1234 5678 9017"
		dashed = "4000-1234-5678-9017"
		bare   = "4000123456789017"
	)
	visa := []string{"VISA"}
	Register(checkCorpus{
		Check: "CREDIT_CARD",
		Gated: []Case{
			{
				Name:   "creditcard_sentence_punctuation",
				Origin: "synthetic (#1113 part E1)",
				Rationale: "A card number typed into prose ends its sentence, and a pasted one sits after " +
					"CC# or inside a query string. Each must be reported at the band of the same line with " +
					"the punctuation replaced by a space, and must not reach a redacted copy in cleartext.",
				Checks: []string{"CREDIT_CARD"},
				Input: "My card is " + spaced + ".\n" +
					"Is the card " + spaced + "?\n" +
					"Card: " + spaced + "! Thanks\n" +
					"Paid with card " + bare + "!\n" +
					"Card ending: " + dashed + ".\n" +
					"Is the card " + spaced + "? yes\n" +
					"Paid with CC#" + spaced + " yesterday\n" +
					"see #" + bare + " above\n" +
					"GET /pay?card=" + bare + "&lang=en\n",
				Labels: []Label{
					{Line: 1, Value: spaced, Types: visa, MinBand: BandHigh},
					{Line: 2, Value: spaced, Types: visa, MinBand: BandHigh},
					{Line: 3, Value: spaced, Types: visa, MinBand: BandHigh},
					{Line: 4, Value: bare, Types: visa, MinBand: BandHigh},
					{Line: 5, Value: dashed, Types: visa, MinBand: BandHigh},
					{Line: 6, Value: spaced, Types: visa, MinBand: BandHigh},
					{Line: 7, Value: spaced, Types: visa, MinBand: BandHigh},
					// No card word and a bare run: held at MEDIUM by the bare-run ceiling, as the same
					// line with "# " is.
					{Line: 8, Value: bare, Types: visa, MinBand: BandMedium},
					{Line: 9, Value: bare, Types: visa, MinBand: BandHigh},
				},
				Redactable: true,
			},
			{
				Name:   "creditcard_sentence_punctuation_decoys",
				Origin: "synthetic (#1113 part E1, the issue's table rows 5-11)",
				Rationale: "Luhn-valid numbers in code and URLs that are not cards: a negative integer " +
					"literal, a decimal fraction, a path segment, a float literal divided by an expression, " +
					"a Go rational literal, an ISBN-13 and an archive.org timestamp in URL paths, and the " +
					"shapes the sentence rule leaves out. Reporting them would train reviewers to ignore " +
					"the check.",
				Checks: []string{"CREDIT_CARD"},
				Input: "x := -" + bare + "\n" +
					"ratio = 0." + bare + "\n" +
					"GET /cards/" + bare + "/charge\n" +
					"const f = " + bare + ". / (1 << 30)\n" +
					"r.SetString(\"" + bare + "/3\")\n" +
					"https://catalog.example.org/isbn/9780306400001/details\n" +
					"https://web.archive.org/web/20061231235902/https://example.com/\n" +
					"id_" + bare + " ok\n" +
					"uploaded " + bare + ".pdf ok\n" +
					"value " + bare + ".5 units\n" +
					"Total: " + bare + ". 2 more\n" +
					"card=" + bare + "?x=1\n",
				Negative: true,
			},
		},
	})
}

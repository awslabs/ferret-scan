// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1293 case, in its own file as cases_1276.go is: a Word document written with manual line
// breaks (Shift+Enter), the way an address block, a signature and a letterhead are. The values are
// assembled at init so no source line holds them.

func init() {
	const br = `</w:t><w:br/><w:t xml:space="preserve">`
	name := strings.Join([]string{"Deborah", "Castillo"}, " ")
	first := strings.Join([]string{"498", "62", "7315"}, "-")
	second := strings.Join([]string{"524", "71", "9036"}, "-")
	FileCases = append(FileCases,
		FileCase{
			Name: "file_docx_manual_line_breaks_1293",
			Description: "#1293: a .docx written with manual line breaks (w:br). An address block (name, street, city, " +
				"SSN, three breaks in one paragraph), an e-mail address before a break and a sentence after it, and an " +
				"SSN before a break and a sentence after it. The reader dropped a break and glued the two sides, so " +
				"the SSNs were not reported at 100 HIGH, the e-mail address was reported with the next word attached " +
				"(and a redacted copy lost that word). Each is now what the same text as paragraphs gives.",
			Checks:   []string{"SSN", "PERSON_NAME", "EMAIL"},
			Filename: "line-breaks.docx",
			Content: BuildDOCXWithRawRuns("Jane Analyst", "Ops Reviewer", []string{
				name + br + "1420 Wexford Lane" + br + "Springfield, IL 62704" + br + "SSN " + first,
				"Contact: d.castillo@example.com" + br + "Next line of the note.",
				"Employee SSN: " + second + br + "Last line of the note.",
			}),
			EnablePreprocessors: true,
		},
	)
}

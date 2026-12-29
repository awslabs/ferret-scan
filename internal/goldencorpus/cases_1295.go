// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1295 case, in its own file as cases_1293.go is: a Word document whose values are written with
// non-breaking hyphens (Ctrl+Shift+Hyphen), an empty element between two pieces of text. The values are
// assembled at init so no source line holds them.

func init() {
	const nbh = `</w:t><w:noBreakHyphen/><w:t xml:space="preserve">`
	name := strings.Join([]string{"Deborah", "Castillo"}, " ") + nbh + "Reyes"
	ssn := strings.Join([]string{"498", "62", "7315"}, nbh)
	dob := strings.Join([]string{"1984", "07", "19"}, nbh)
	FileCases = append(FileCases,
		FileCase{
			Name: "file_docx_non_breaking_hyphens_1295",
			Description: "#1295: a .docx whose values are written with non-breaking hyphens (w:noBreakHyphen). A " +
				"hyphenated name, a labelled SSN and a labelled date of birth, each across the element. The reader " +
				"wrote nothing for it, so the SSN was reported without its hyphens and the name and the date of " +
				"birth were not reported. Each is now what the same text typed with ordinary hyphens gives.",
			Checks:   []string{"SSN", "PERSON_NAME", "DATE_OF_BIRTH"},
			Filename: "non-breaking-hyphens.docx",
			Content: BuildDOCXWithRawRuns("Jane Analyst", "Ops Reviewer", []string{
				"Prepared for " + name + " today.",
				"Employee SSN: " + ssn + " on file.",
				"Date of birth: " + dob,
			}),
			EnablePreprocessors: true,
		},
	)
}

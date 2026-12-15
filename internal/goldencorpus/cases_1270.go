// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1270 case, in its own file as cases_1276.go is: a mail-merge letter saved with a record previewed
// (merge.rtf of #1270's gen.py), with the number assembled at init so no source line holds it.

func init() {
	number := strings.Join([]string{"517", "48", "2096"}, "-")
	field := func(instruction, result string) string {
		return "{\\field{\\*\\fldinst{" + instruction + "}}{\\fldrslt{" + result + "}}}"
	}
	letter := "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss Calibri;}}{\\colortbl ;\\red5\\green99\\blue193;}\r\n" +
		"{\\footer\\pard\\plain\\f0\\fs22 Page " + field(" PAGE ", "2") + "\\par}\r\n" +
		"\\pard\\plain\\f0\\fs22 Dear " + field(" MERGEFIELD FirstName ", "Deborah") + " " + field(" MERGEFIELD LastName ", "Castillo") + ",\\par\r\n" +
		"\\pard\\plain\\f0\\fs22 your Social Security Number " + field(" MERGEFIELD Ssn ", "{\\insrsid1 "+number[:7]+"}{\\insrsid2 "+number[7:]+"}") +
		" is on file.\\par\r\n}\r\n"
	FileCases = append(FileCases,
		FileCase{
			Name: "file_rtf_merge_field_results_1270",
			Description: "#1270: a mail-merge letter saved with a record previewed. The name and the Social Security " +
				"number are the results of MERGEFIELD fields, the number written in two formatting runs, and the " +
				"footer holds a PAGE field. The reader dropped every field, so the letter reported nothing at exit " +
				"0 where the same letter as .docx reports SSN 100 HIGH. The results are read now, as the shown text of " +
				"a field, and the page number is not. The redaction has to remove the number from its two runs.",
			Checks:              []string{"SSN", "PERSON_NAME"},
			Filename:            "merge.rtf",
			Content:             []byte(letter),
			EnablePreprocessors: true,
		},
	)
}

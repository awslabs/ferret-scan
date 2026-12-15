// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1276 case, in its own file as cases_1252.go is: RTF the way WordPad writes it (#1276's gen.py
// header), with the numbers assembled at init so no source line holds them.

// rtfWordPad1276 wraps paragraphs in the header WordPad writes.
func rtfWordPad1276(paragraphs ...string) []byte {
	var b strings.Builder
	b.WriteString("{\\rtf1\\ansi\\ansicpg1252\\deff0\\nouicompat\\deflang1033{\\fonttbl{\\f0\\fswiss\\fcharset0 Calibri;}}\r\n" +
		"{\\*\\generator Riched20 10.0.19041}\\viewkind4\\uc1 \r\n")
	for _, p := range paragraphs {
		b.WriteString("\\pard\\sa200\\sl276\\slmult1\\f0\\fs22\\lang9 " + p + "\\par\r\n")
	}
	b.WriteString("}\r\n")
	return []byte(b.String())
}

func init() {
	first := strings.Join([]string{"517", "48", "2096"}, "-")
	second := strings.Join([]string{"524", "71", "9036"}, "-")
	third := strings.Join([]string{"498", "62", "7315"}, "-")
	FileCases = append(FileCases,
		FileCase{
			Name: "file_rtf_special_characters_1276",
			Description: "#1276: a label and its SSN typed with a tab between them (\\tab), an SSN followed by an em " +
				"dash (\\emdash, which Word's AutoFormat writes for a typed --), and a second spelling of the first " +
				"SSN with code page 1252 en dashes (\\'96). The reader deleted the em dash, so the SSN glued to the " +
				"next word and was not reported; it read the tab as a line break, so the first SSN lost its label " +
				"and fell to 60 MEDIUM; and it read \\'96 as a control character, so the second spelling was not " +
				"reported and stayed in a redacted copy. All three are now reported at 100 HIGH. The last line is a " +
				"list typed with tab stops: a first name, \\tab, a last name is one PERSON_NAME, as in the .docx and " +
				"text twins, and the redaction has to remove the tab with it; with the tab unmapped the whole file " +
				"was refused.",
			Checks:   []string{"SSN", "PERSON_NAME"},
			Filename: "special.rtf",
			Content: rtfWordPad1276(
				"Employee SSN:\\tab "+first,
				"Employee SSN "+second+"\\emdash on file since May.",
				"Second copy: SSN "+strings.ReplaceAll(first, "-", "\\'96")+" on file.",
				"Deborah\\tab Castillo\\tab "+third),
			EnablePreprocessors: true,
		},
	)
	// #1264's brace-fonttbl.rtf is not a golden case: the file ends inside a group, so it is cut short by
	// design, and TestGoldenFileRedactionSink expects every file case to redact as complete. The
	// extractor's tests pin it (TestAnUnclosedSkippedGroupDoesNotTakeTheBodyWithIt).
}

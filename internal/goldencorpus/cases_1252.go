// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// The #1252 case, in its own file as cases_1197.go is: early.rtf of the issue's mkrtfbin.py, an RTF
// whose first 512 bytes hold a picture stored as raw bytes after \binN. The router judged the file by
// those bytes and skipped it as an unsupported type, so the number after the picture was never
// reported; it is now read by the RTF reader, which steps over the picture by its length. The picture is
// grey8x8JPEG of cases_1197.go, which is the issue's JPEG, and the number is assembled at init so no
// source line holds it.

// rtfBinFirst1252 is early.rtf: the picture as \bin159 at byte 45, then a sentence with the value.
func rtfBinFirst1252(value string) []byte {
	jpeg, err := hex.DecodeString(grey8x8JPEG)
	if err != nil {
		panic(err)
	}
	return []byte("{\\rtf1\\ansi\\deff0 " +
		fmt.Sprintf("{\\pict\\jpegblip\\picw8\\pich8\\bin%d ", len(jpeg)) + string(jpeg) + "}" +
		"Payroll record for the facilities team. Social Security Number " + value + " is on file.\\par }")
}

func init() {
	value := strings.Join([]string{"536", "48", "2173"}, "-")
	FileCases = append(FileCases,
		FileCase{
			Name: "file_rtf_bin_picture_first_1252",
			Description: "#1252: early.rtf of the issue, a JPEG stored as \\bin159 at byte 45 and then a sentence " +
				"with an SSN. Its first 512 bytes hold 52 NUL bytes, so the text sniff called the file binary " +
				"and it was skipped as an unsupported type, with no finding and exit 0 under " +
				"--fail-on-incomplete. A file named .rtf whose first bytes carry the RTF signature now goes to " +
				"the RTF reader, which steps over the picture and reports the SSN.",
			Checks:              []string{"SSN"},
			Filename:            "early.rtf",
			Content:             rtfBinFirst1252(value),
			EnablePreprocessors: true,
		},
	)
}

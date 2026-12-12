// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1255 and #1254 cases: text files that are not valid UTF-8, read with the one decision
// preprocessors.DecodeText makes. File cases, so they run the file path the CLI takes (the file
// router, the plaintext preprocessor and the redaction sink) and stay out of the metadata census,
// which reads content cases only. Not Tier1Parity: core.ScanContent is handed bytes as they are by
// that test, while the CLI's standard input and pkg/scan decode them first, so the two would read
// these files differently for a reason that is not the file path's. The self-scan reads this file,
// so no source line holds a value: each is joined from its parts at init, as in cases_1113.go.

func init() {
	dash := "\u2013" // en dash
	ssn := strings.Join([]string{"130", "07", "5728"}, "-")
	ssnDashed := strings.Join([]string{"130", "07", "5728"}, dash)
	fullwidth := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r + 0xFEE0
		}
		return r
	}, ssn)
	name := "Dr. Jos\u00e9 " + "Garc\u00eda"
	filler := strings.Repeat("plain filler line with nothing to report in it\n", 14) // 658 bytes of ASCII

	FileCases = append(FileCases,
		FileCase{
			Name: "file_utf8_one_stray_byte_1255",
			Description: "#1255: a UTF-8 file with one byte 0xFF on its first line. It is read as UTF-8 with " +
				"that byte as one U+FFFD, so the SSN written with en dashes and the one in fullwidth digits " +
				"are reported at 100 and the name with accents as PERSON_NAME. Main read the whole file as " +
				"single-byte, reported neither SSN and turned the name into an INTELLECTUAL_PROPERTY finding " +
				"on a mangled copyright sign.",
			Checks:   []string{"SSN", "PERSON_NAME", "INTELLECTUAL_PROPERTY"},
			Filename: "one_stray_byte.txt",
			Content: []byte("note \xff for the file\n" +
				"SSN " + ssnDashed + " on file\n" +
				"SSN " + fullwidth + " on file\n" +
				"Attending physician: " + name + " signed the form\n"),
		},
		FileCase{
			Name: "file_latin1_after_512_bytes_1254",
			Description: "#1254: a Latin-1 file whose first byte above 127 comes after its first 512 bytes. " +
				"It is read as single-byte, as main read it; the case pins the findings, and the redaction " +
				"sink that its copy holds no reported value. The copy's bytes are pinned by the redactor's " +
				"own test (TestTheCopyIsWrittenInTheEncodingTheScanRead): main wrote it as UTF-8.",
			Checks:   []string{"SSN", "PERSON_NAME"},
			Filename: "latin1_late.txt",
			Content: []byte("SSN " + ssn + " on file\n" + filler +
				"Attending physician: Dr. Jos\xe9 Garc\xeda signed the form\n" +
				"Employee record for Zo\xeb Br\xfcckner, caf\xe9 account\n"),
		},
	)
}

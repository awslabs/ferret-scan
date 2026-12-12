// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	plaintextredactor "github.com/awslabs/ferret-scan/v2/internal/redactors/plaintext"
)

// redactAsRead redacts text as ScanText reads it and returns the redaction in text's own bytes.
//
// ScanText reads text that is not valid UTF-8 the way the CLI reads a file or standard input
// (preprocessors.DecodeString): a single-byte text byte for byte, UTF-8 with each byte that is not
// valid UTF-8 as one U+FFFD. Its findings are substrings of THAT text, so this reads text the same
// way to find them, and writes the result back the way the CLI writes a redacted copy: every byte
// outside the masked values as it was in text, a byte that is not valid UTF-8 included. Valid UTF-8
// with no byte order mark is redacted as it is, as it always was.
//
// A finding whose text is not valid UTF-8, a substring of the raw text as a caller may have taken it
// before ScanText read text this way, is read the same way first, so it is found too.
func redactAsRead(redactor *plaintextredactor.PlainTextRedactor, text string, matches []detector.Match, strategy redactors.RedactionStrategy) (string, []redactors.RedactionMapping, error) {
	decoded, decoding := preprocessors.DecodeString(text)
	if decoding.Encoding == preprocessors.EncodingUTF8 && decoding.Replaced() == 0 {
		return redactor.RedactString(text, matches, strategy) // valid UTF-8, no byte order mark
	}
	for i := range matches {
		readMatchAs(&matches[i], decoding)
	}
	work, writeBack, err := plaintextredactor.EscapeForRedaction(decoded, decoding, matches)
	if err != nil {
		return "", nil, err
	}
	redacted, mappings, err := redactor.RedactString(work, matches, strategy)
	if err != nil {
		return "", nil, err
	}
	return string(writeBack.Encode(redacted)), mappings, nil
}

// readMatchAs reads each text field of m, and of the cluster members it carries, as decoding
// reads its input (preprocessors.TextDecoding.ReadFragment). The members are RedactText's own
// copies, built from the caller's findings, so nothing of the caller's is changed.
func readMatchAs(m *detector.Match, decoding preprocessors.TextDecoding) {
	m.Text = decoding.ReadFragment(m.Text)
	m.Context.BeforeText = decoding.ReadFragment(m.Context.BeforeText)
	m.Context.AfterText = decoding.ReadFragment(m.Context.AfterText)
	m.Context.FullLine = decoding.ReadFragment(m.Context.FullLine)
	if members, ok := m.Metadata[redactors.ClusterMembersKey].([]detector.Match); ok {
		for i := range members {
			readMatchAs(&members[i], decoding)
		}
	}
}

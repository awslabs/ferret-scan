// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	plaintextredactor "github.com/awslabs/ferret-scan/v2/internal/redactors/plaintext"
)

// readAsText returns text as ScanText reads it, always valid UTF-8, and how it was read. Text that is
// already valid UTF-8 comes back as it is, a byte order mark included, as it always has.
func readAsText(text string) (string, preprocessors.TextDecoding) {
	decoded, decoding := preprocessors.DecodeString(text)
	switch decoding.Encoding {
	case preprocessors.EncodingUTF8, preprocessors.EncodingUTF8BOM, preprocessors.EncodingUnknown:
		if decoding.Replaced() == 0 {
			return text, decoding // valid UTF-8: nothing was changed but a byte order mark
		}
	}
	return decoded, decoding
}

// redactAsRead redacts text as ScanText reads it and returns the redaction as that text: valid UTF-8
// for every input.
//
// ScanText reads text that is not valid UTF-8 the way the CLI reads a file or standard input holding
// the same bytes (preprocessors.DecodeString): a single-byte text as its letters, UTF-8 with each byte
// that is not valid UTF-8 as one U+FFFD. Its findings are substrings of THAT text, so this reads text
// the same way to find them and returns the masked text, not the input's bytes. The CLI writes a file
// and standard input back byte for byte, because the copy is a file; a Go string a library returns is
// valid UTF-8, and a caller who needs the bytes of its own input has them (#1255).
//
// A finding whose text is not valid UTF-8, a substring of the raw text as a caller may have taken it
// before ScanText read text this way, is read the same way first, so it is found too.
func redactAsRead(redactor *plaintextredactor.PlainTextRedactor, text string, matches []detector.Match, strategy redactors.RedactionStrategy) (string, []redactors.RedactionMapping, error) {
	read, decoding := readAsText(text)
	if read == text {
		return redactor.RedactString(text, matches, strategy)
	}
	for i := range matches {
		readMatchAs(&matches[i], decoding)
	}
	return redactor.RedactString(read, matches, strategy)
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

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// The PDF document-information reader (#1157) discloses four losses. Each string below is the real
// wording of the producer in internal/preprocessors/meta-extractors/meta-extract-pdflib, and each
// must land under "coverage cut short": some of the file was read, so "no body text" would assert a
// failure that did not happen. The last row is what an AES-256 file reports once the text extractor
// and the metadata preprocessor have both spoken; the router joins them with "; ".
func TestPDF1157WarningsAreCoverageCutShort(t *testing.T) {
	for _, tc := range []struct{ name, reason string }{
		{"encrypted, information not decryptable", "pdf metadata may be incomplete: the file is encrypted and its document information could not be decrypted"},
		{"xmp stream not decodable", "pdf metadata may be incomplete: the XMP metadata stream could not be decoded"},
		{"xmp packet over the size limit", "pdf metadata may be incomplete: the XMP metadata packet is larger than the 2097152 bytes read, so only the first 2097152 were parsed"},
		{"xmp packet over the value limit", "pdf metadata may be incomplete: the XMP metadata packet holds more values than the 4096 read, so only the first 4096 were reported"},
		{"joined with the text extractor's own warning", "Text Extractor: no text extracted from .pdf: error opening PDF: malformed PDF: 256-bit encryption key, so document content was NOT scanned; pdf_metadata: pdf metadata may be incomplete: the file is encrypted and its document information could not be decrypted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyExtractionWarning(tc.reason); got != causeCutShort {
				t.Errorf("classifyExtractionWarning = %v, want causeCutShort", got)
			}
		})
	}
}

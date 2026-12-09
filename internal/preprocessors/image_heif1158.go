// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"github.com/awslabs/ferret-scan/v2/internal/coverage"
	meta_extract_exiflib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-exiflib"
)

// withHEIFWarning1158 carries a HEIF item-table caveat onto the processed content, so a HEIC whose
// meta box, item table or Exif/XMP item could not be fully read is not reported as clean (#1158).
//
// Deliberately NOT an Error: the file was read and may already have produced findings, so failing it
// would discard them. Only ExtractionWarning survives the router's combine step, the route the audio
// and video extractors use. The cause is coverage-cut-short for the same reason as theirs: part of
// the file WAS examined, so "no body text" would tell an operator to expect nothing from it.
func withHEIFWarning1158(content *ProcessedContent, exifData *meta_extract_exiflib.ExifData) *ProcessedContent {
	if content != nil && exifData != nil && exifData.ExtractionWarning != "" {
		content.ExtractionWarning = exifData.ExtractionWarning
		content.ExtractionCause = coverage.CauseCutShort
	}
	return content
}

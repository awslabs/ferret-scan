// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package intellectualproperty

import (
	"path/filepath"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// provenanceCeiling is the confidence a marker found in a software-provenance
// metadata field is held to (#1087). 55 is MEDIUM's lower half: the finding is
// still reported and still redacted (docs/proposals/CONFIDENCE_CONTRACT.md §7c,
// demote never drop), it just stops reading HIGH.
const provenanceCeiling = 55.0

// confidenceCeilingKey must match validators.ConfidenceCeilingKey. It is
// duplicated rather than imported, as in the other validators, so this package
// does not depend on the bridge.
const confidenceCeilingKey = "confidence_ceiling"

// provenanceKeyMetadata names the field that triggered the cap in a finding's
// metadata.
const provenanceKeyMetadata = "provenance_key"

// Software-provenance labels per format, lowercased. They name the tool that
// produced the file, not the document's own author: an Office "Creator" is a
// person, so it is deliberately absent.
var (
	pdfProvenanceLabels   = map[string]string{"creator": "Creator", "producer": "Producer"}
	officeProvenanceLabel = map[string]string{"application": "Application", "appversion": "AppVersion", "applicationversion": "ApplicationVersion"}
	imageProvenanceLabels = map[string]string{"software": "Software", "creatortool": "CreatorTool", "xmp_creatortool": "XMP_CreatorTool", "xmp:creatortool": "XMP:CreatorTool"}
)

var officeExts = map[string]bool{
	".docx": true, ".docm": true, ".xlsx": true, ".xlsm": true, ".pptx": true, ".pptm": true,
	".doc": true, ".xls": true, ".ppt": true, ".odt": true, ".ods": true, ".odp": true, ".ott": true,
}

var imageExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".tif": true, ".tiff": true, ".gif": true,
	".bmp": true, ".webp": true, ".heic": true,
}

// provenanceLabels returns the provenance labels for the file's format, or nil
// when the format has none (so a plain-text file is never touched).
func provenanceLabels(path string) map[string]string {
	ext := strings.ToLower(filepath.Ext(path))
	switch {
	case ext == ".pdf":
		return pdfProvenanceLabels
	case officeExts[ext]:
		return officeProvenanceLabel
	case imageExts[ext]:
		return imageProvenanceLabels
	}
	return nil
}

// provenanceKey returns the canonical provenance label when line is a
// "Label: value" metadata line whose label is one of labels.
//
// shortcut: a text-prefix test, so a body line forged as "Producer: ..." in a
// .pdf is demoted too. That is accepted (#1087): the lever only takes a marker
// from HIGH/MEDIUM to 55 and the finding stays in the report and the redaction.
func provenanceKey(line string, labels map[string]string) (string, bool) {
	label, _, ok := strings.Cut(strings.TrimSpace(line), ":")
	if !ok {
		return "", false
	}
	key, ok := labels[strings.ToLower(strings.TrimSpace(label))]
	return key, ok
}

// capProvenanceMatches publishes a ceiling of 55 on every match whose source line
// is a software-provenance metadata field, and applies it. The ceiling is
// published so the bridge's later document-context boost cannot lift the finding
// back over it.
func capProvenanceMatches(matches []detector.Match, originalPath string) {
	labels := provenanceLabels(originalPath)
	if labels == nil {
		return
	}
	for i := range matches {
		m := &matches[i]
		key, ok := provenanceKey(m.Context.FullLine, labels)
		if !ok {
			continue
		}
		if m.Metadata == nil {
			m.Metadata = map[string]any{}
		}
		if c, ok := m.Metadata[confidenceCeilingKey].(float64); !ok || c <= 0 || c > provenanceCeiling {
			m.Metadata[confidenceCeilingKey] = provenanceCeiling
		}
		m.Metadata[provenanceKeyMetadata] = key
		if m.Confidence > provenanceCeiling {
			m.Confidence = provenanceCeiling
		}
	}
}

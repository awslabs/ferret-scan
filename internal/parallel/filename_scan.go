// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package parallel

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
)

// Filename scanning: sensitive values in file and directory names.
//
// Before this, only extracted content was validated. Measured on a tree whose
// only sensitive values were in names — a clean-content
// 449-87-4100_export.txt and jordan@example.com.txt — the scan reported
// 0 findings, exited 0, and --pre-commit-mode passed silently, so the gate
// whose job is to stop sensitive data being committed waved through a file
// whose NAME is an SSN. Worse, once such a file had any content finding, its
// name was printed verbatim in every report format while the matched content
// was [HIDDEN] (the formatter half of that leak is MaskSensitivePath in
// internal/formatters).
//
// Each path component (every directory name and the basename) is run through
// the same validator set as content, with two filename-specific adjustments:
//
//   - Underscores become spaces before validation. Filename word separators
//     are not content word separators: "449-87-4100_export" is not detected
//     as an SSN at all, while "449-87-4100 export" is. The substitution is
//     one byte for one byte, so reported columns still index the real name.
//   - Only structured-identifier validators report. A name is a deliberate,
//     short string: person-name, address and date validators fire on
//     ordinary directory names ("jordan", "2026-12-21-reports") at rates
//     that would train operators to ignore the gate. Phone, bank-account
//     and medical-ID validators are excluded for the same reason: they
//     match bare digit runs, and directory names are full of those
//     (timestamps, build IDs, temp dirs) — measured as a HIGH phone
//     finding on a test temp path. SSN, email, card, secret and
//     government-ID validators keep their content precision here.
//   - Only the basename and its immediate parent directory are scanned.
//     Ancestors above the scan root are not the operator's disclosure to
//     answer for, and scanning them reports the same finding on every
//     file in the tree. Deeper sensitive directory names are still masked
//     in reports by MaskSensitivePath.
//
// Confidence: a validated structured identifier in a name carries no
// surrounding-context penalty — there is no surrounding context to lack, the
// name IS the disclosure — so these findings floor at HIGH (90), which is
// what makes --pre-commit-mode block on them by default. A validator's own
// confidence_ceiling still caps the floor: a test-pattern value (an
// example.com address, a 4111… card) stays at its capped band exactly as it
// does in content.
//
// Results are cached per component on the pool: every file under one
// directory shares its directory components, and re-validating them per file
// would multiply validator work by tree size for identical answers.

// filenameValidators is the structured-identifier allowlist, keyed by the
// Validator name a match carries.
var filenameValidators = map[string]bool{
	"ssn":            true,
	"email":          true,
	"creditcard":     true,
	"secrets":        true,
	"nationalid":     true,
	"passport":       true,
	"driverslicense": true,
	"vin":            true,
}

// scanFilenameComponents validates every component of filePath and returns
// findings attributed to filePath. Directory-component findings carry
// metadata the collector uses to report each sensitive directory once per
// run instead of once per file beneath it.
func (wp *WorkerPool) scanFilenameComponents(ctx context.Context, validators []detector.Validator, filePath string) []detector.Match {
	cleaned := filepath.Clean(filePath)
	parts := strings.Split(cleaned, string(filepath.Separator))
	var out []detector.Match
	seen := make(map[string]bool)
	start := len(parts) - 2
	if start < 0 {
		start = 0
	}
	for i := start; i < len(parts); i++ {
		part := parts[i]
		if part == "" || part == "." || part == ".." {
			continue
		}
		kind := "directory"
		if i == len(parts)-1 {
			kind = "file"
		}
		for _, m := range wp.validateComponent(ctx, validators, part) {
			key := kind + "\x00" + part + "\x00" + m.Validator + "\x00" + m.Type + "\x00" + m.Text
			if seen[key] {
				continue
			}
			seen[key] = true
			m.Filename = filePath
			m.LineNumber = 1
			m.Context = detector.ContextInfo{}
			if m.Metadata == nil {
				m.Metadata = make(map[string]interface{})
			}
			m.Metadata["location"] = "filename"
			m.Metadata["filename_component"] = part
			m.Metadata["filename_component_kind"] = kind
			if kind == "directory" {
				m.Metadata["filename_component_path"] = strings.Join(parts[:i+1], string(filepath.Separator))
			}
			out = append(out, m)
		}
	}
	return out
}

// validateComponent runs the validator set over one path component, cached.
func (wp *WorkerPool) validateComponent(ctx context.Context, validators []detector.Validator, component string) []detector.Match {
	if cached, ok := wp.filenameCache.Load(component); ok {
		return cloneMatches(cached.([]detector.Match))
	}
	normalized := strings.ReplaceAll(component, "_", " ")
	// Through RunValidators, not a bare ValidateContent loop: a stalled
	// validator must cut this short exactly as it cuts content validation
	// short, or the filename scan reintroduces the hang the runner exists
	// to prevent.
	matches, err := RunValidators(ctx, validators, &preprocessors.ProcessedContent{
		Text:         normalized,
		OriginalPath: component,
		Filename:     component,
	}, nil)
	var out []detector.Match
	for _, m := range matches {
		if !filenameValidators[strings.ToLower(m.Validator)] {
			continue
		}
		m.Confidence = filenameConfidence(m)
		out = append(out, m)
	}
	if err == nil {
		wp.filenameCache.Store(component, cloneMatches(out))
	}
	return out
}

// filenameConfidence floors a structured filename finding at HIGH, capped by
// any confidence_ceiling the validator itself set (test-pattern values).
func filenameConfidence(m detector.Match) float64 {
	conf := m.Confidence
	if conf < 90 {
		conf = 90
	}
	if ceiling, ok := m.Metadata["confidence_ceiling"].(float64); ok && ceiling > 0 && conf > ceiling {
		conf = ceiling
	}
	return conf
}

func cloneMatches(in []detector.Match) []detector.Match {
	if len(in) == 0 {
		return nil
	}
	out := make([]detector.Match, len(in))
	for i, m := range in {
		out[i] = m
		if m.Metadata != nil {
			meta := make(map[string]interface{}, len(m.Metadata))
			for k, v := range m.Metadata {
				meta[k] = v
			}
			out[i].Metadata = meta
		}
	}
	return out
}

// isFilenameMatch reports whether a match came from the filename scan rather
// than from extracted content. The redactor must never see these: their spans
// index a path component, not the document, so redacting them would rewrite
// unrelated content bytes.
func isFilenameMatch(m detector.Match) bool {
	loc, _ := m.Metadata["location"].(string)
	return loc == "filename"
}

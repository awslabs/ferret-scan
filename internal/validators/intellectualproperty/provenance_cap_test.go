// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package intellectualproperty

import (
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// #1087: a copyright or confidentiality marker inside a software-provenance
// metadata field (PDF Creator/Producer, Office Application/AppVersion, image
// Software/CreatorTool) is capped at 55 with the ceiling published; the same
// marker in body text, or in a field that is not provenance, is unchanged.
func TestProvenanceFieldCapsAtMedium(t *testing.T) {
	const vendor = "Acme PDF Library 5.2.1 Copyright (c) 2026 Acme Inc"
	cases := []struct {
		name, path, content string
		wantKey             string // "" means not capped
	}{
		{"pdf creator", "a.pdf", "Title: x\nCreator: " + vendor + "\n", "Creator"},
		{"pdf producer confidential", "a.PDF", "Producer: Confidential - Acme Corp\n", "Producer"},
		{"pdf creator copyright sign", "a.pdf", "Creator: (c) 2024 Acme\n", "Creator"},
		{"office application", "a.docx", "Application: Confidential Acme Writer (c) 2024 Acme\n", "Application"},
		{"office appversion", "a.xlsx", "AppVersion: Copyright (c) 2024 Acme Inc\n", "AppVersion"},
		{"image software", "a.jpg", "Software: " + vendor + "\n", "Software"},
		{"image xmp creatortool", "a.png", "XMP_CreatorTool: " + vendor + "\n", "XMP_CreatorTool"},
		// Controls: unchanged.
		{"pdf body text", "a.pdf", vendor + "\n", ""},
		{"pdf body sentence mentioning producer", "a.pdf", "The Producer said: " + vendor + "\n", ""},
		{"office creator is a person", "a.docx", "Creator: " + vendor + "\n", ""},
		{"pdf field that is not provenance", "a.pdf", "Title: " + vendor + "\n", ""},
		{"text file with provenance-shaped line", "a.txt", "Creator: " + vendor + "\n", ""},
		{"no extension", "stdin", "Creator: " + vendor + "\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms, err := NewValidator().ValidateContent(tc.content, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if len(ms) == 0 {
				t.Fatal("no finding: the marker must still be reported (demote, never drop)")
			}
			for _, m := range ms {
				ceiling, hasCeiling := m.Metadata[confidenceCeilingKey].(float64)
				key, _ := m.Metadata[provenanceKeyMetadata].(string)
				if tc.wantKey == "" {
					if hasCeiling || key != "" {
						t.Errorf("uncapped control got ceiling=%v key=%q", m.Metadata[confidenceCeilingKey], key)
					}
					if m.Confidence <= provenanceCeiling {
						t.Errorf("control confidence %.0f; the test needs a value above the cap to mean anything", m.Confidence)
					}
					continue
				}
				if !hasCeiling || ceiling != provenanceCeiling {
					t.Errorf("ceiling = %v, want %v", m.Metadata[confidenceCeilingKey], provenanceCeiling)
				}
				if key != tc.wantKey {
					t.Errorf("provenance_key = %q, want %q", key, tc.wantKey)
				}
				if m.Confidence > provenanceCeiling {
					t.Errorf("confidence = %.0f, want <= %.0f", m.Confidence, provenanceCeiling)
				}
			}
		})
	}
}

// A finding already below the cap keeps its lower score; the cap never raises.
func TestProvenanceCapNeverRaises(t *testing.T) {
	for _, in := range []float64{20, 55, 90} {
		ms := []detector.Match{{Confidence: in, Context: detector.ContextInfo{FullLine: "Creator: Acme"}}}
		capProvenanceMatches(ms, "a.pdf")
		want := min(in, provenanceCeiling)
		if ms[0].Confidence != want {
			t.Errorf("in %.0f: got %.0f, want %.0f", in, ms[0].Confidence, want)
		}
	}
}

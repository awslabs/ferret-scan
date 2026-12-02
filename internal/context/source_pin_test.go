// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"strings"
	"testing"
)

// Tests for #1100: a programming-language file is typed "Source" from its path, so the share of
// key/value-looking lines can no longer flip it to Configuration (+15 on every secrets finding).

// shareContent returns a document of configLines lines that match the Configuration pattern and
// otherLines lines that are config lines of no pattern (prose), so the Configuration share is
// configLines/(configLines+otherLines).
func shareContent(configLines, otherLines int) string {
	var b strings.Builder
	for i := 0; i < configLines; i++ {
		b.WriteString("key = value\n")
	}
	for i := 0; i < otherLines; i++ {
		b.WriteString("plain words here\n")
	}
	return b.String()
}

func TestSourcePathIsNotFlippedByAnUnrelatedEdit(t *testing.T) {
	sd := NewStructureDetector()
	below, above := shareContent(29, 71), shareContent(31, 69) // 0.29 and 0.31 around the 0.3 threshold

	// Control: without a source extension the heuristic flips on the edit, which is the bug's mechanism.
	if got, _ := sd.DetectStructure(below, "notes.txt"); got != "Unknown" {
		t.Fatalf("control: share 0.29 typed %s, want Unknown", got)
	}
	if got, _ := sd.DetectStructure(above, "notes.txt"); got != "Configuration" {
		t.Fatalf("control: share 0.31 typed %s, want Configuration", got)
	}

	for _, path := range []string{"internal/validators/secrets/validator_test.go", "a.py", "A.GO", "src/app.tsx", "x/Main.java"} {
		for _, c := range []string{below, above, "a,b,c\n1,2,3\n4,5,6\n"} {
			if got, conf := sd.DetectStructure(c, path); got != "Source" || conf != 0.9 {
				t.Errorf("DetectStructure(%q) = %s %.1f, want Source 0.9", path, got, conf)
			}
		}
	}
}

func TestSourcePinLeavesOtherPathsAlone(t *testing.T) {
	sd := NewStructureDetector()
	cfg := shareContent(10, 0)
	for _, c := range []struct{ path, want string }{
		{"settings.ini", "Configuration"}, {"deploy.sh", "Configuration"}, {"app.yaml", "Configuration"},
		{"main.tf", "Configuration"}, {"noextension", "Configuration"}, {"golang.txt", "Configuration"},
		{"data.json", "JSON"}, {"data.csv", "CSV"}, {"data.xml", "XML"},
	} {
		if got, _ := sd.DetectStructure(cfg, c.path); got != c.want {
			t.Errorf("DetectStructure(%q) = %s, want %s", c.path, got, c.want)
		}
	}
}

func TestSourceTypeCarriesNoAdjustment(t *testing.T) {
	ca := NewContextAnalyzer()
	got := ca.AnalyzeContext(shareContent(31, 69), "x.go")
	if got.DocumentType != "Source" {
		t.Fatalf("DocumentType = %s, want Source", got.DocumentType)
	}
	if adj := ca.GetConfidenceAdjustment(got, "secrets"); adj != 0 {
		t.Errorf("GetConfidenceAdjustment = %v, want 0", adj)
	}
}

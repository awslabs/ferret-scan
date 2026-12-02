// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"strings"
	"testing"
)

// Tests for #1100: a long programming-language file is typed Configuration only above
// sourceConfigurationShare, so a few lines more or fewer of `key = value` cannot flip it and move
// the confidence of every secrets finding in it by 15.

// shareContent returns a document of configLines lines that match the Configuration pattern and
// otherLines lines of plain words, so the Configuration share is configLines/(configLines+otherLines).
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

func TestSourceConfigurationBar(t *testing.T) {
	sd := NewStructureDetector()
	for _, c := range []struct {
		name           string
		cfg, other     int
		path, wantType string
	}{
		// The flip of #1100: 0.29 and 0.31 either side of 0.30. A .txt flips, a .go does not.
		{"txt below 0.30", 29, 71, "notes.txt", "Unknown"},
		{"txt above 0.30", 31, 69, "notes.txt", "Configuration"},
		{"go below 0.30", 29, 71, "a_test.go", "Unknown"},
		{"go above 0.30", 31, 69, "a_test.go", "Unknown"},
		{"go at 0.50", 50, 50, "a_test.go", "Unknown"},
		{"go just under the bar", 59, 41, "a_test.go", "Unknown"},
		// At the bar and above it a source file is Configuration, as it was.
		{"go at the bar", 60, 40, "settings.go", "Configuration"},
		{"py all assignments", 40, 0, "settings.py", "Configuration"},
		{"ts extension, upper case", 40, 0, "Settings.TS", "Configuration"},
		// A short file keeps the 0.30 bar: its share is what the author wrote.
		{"short go at 0.33", 3, 6, "a.go", "Configuration"},
		{"short py at 0.50", 4, 4, "a.py", "Configuration"},
		{"19 lines at 0.5", 9, 10, "a.go", "Configuration"},
		{"20 lines at 0.5", 10, 10, "a.go", "Unknown"},
		// Paths that are not source keep the 0.30 bar whatever the share.
		{"shell script", 40, 60, "deploy.sh", "Configuration"},
		{"ini", 40, 60, "app.ini", "Configuration"},
		{"no extension", 40, 60, "Makefile", "Configuration"},
		{"txt about go", 40, 60, "golang.txt", "Configuration"},
	} {
		got, _ := sd.DetectStructure(shareContent(c.cfg, c.other), c.path)
		if got != c.wantType {
			t.Errorf("%s: DetectStructure(%s) = %s, want %s", c.name, c.path, got, c.wantType)
		}
	}
}

func TestSourceExtensionsKeepOtherTypes(t *testing.T) {
	sd := NewStructureDetector()
	for _, path := range []string{"data.csv", "data.json", "data.xml"} {
		if got, _ := sd.DetectStructure(shareContent(40, 0), path); got == "Configuration" || got == "Unknown" {
			t.Errorf("%s typed %s: its extension hint was lost", path, got)
		}
	}
}

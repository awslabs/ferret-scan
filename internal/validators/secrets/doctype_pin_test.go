// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"strings"
	"testing"
)

// #1100: appending unrelated helper functions to a long Go test file moved its document-type guess
// to Configuration (+15 on every candidate in it) and lifted 34 fixtures from MEDIUM to HIGH. A
// long source file needs a Configuration share of 0.60, not 0.30, so the confidences of a .go file
// do not move with a few key/value-looking lines more or fewer.

// doctypeLayout is a document of 100 lines in which configLines match the Configuration pattern, with one credential candidate. The filler lines are `k = v` or plain words.
func doctypeLayout(configLines int) string {
	var b strings.Builder
	b.WriteString("client_secret = \"Zq8vN3xT5rLw2YpB7mKd\"\n")
	for i := 1; i < configLines; i++ {
		b.WriteString("name = value\n")
	}
	for i := 0; i < 100-configLines; i++ {
		b.WriteString("plain words here\n")
	}
	return b.String()
}

func doctypeConfidences(t *testing.T, content, path string) []float64 {
	t.Helper()
	matches, err := NewValidator().ValidateContent(content, path)
	if err != nil {
		t.Fatal(err)
	}
	var out []float64
	for _, m := range matches {
		out = append(out, m.Confidence)
	}
	return out
}

func TestDoctypeGuessDoesNotMoveSourceFindings(t *testing.T) {
	below, above := doctypeLayout(29), doctypeLayout(31) // Configuration share 0.29 and 0.31

	// Control: on a path with no language the guess flips and so does the confidence.
	cb, ca := doctypeConfidences(t, below, "notes.txt"), doctypeConfidences(t, above, "notes.txt")
	if len(cb) == 0 || len(cb) != len(ca) || cb[0] >= ca[0] {
		t.Fatalf("control: notes.txt confidences %v then %v, want the second higher (Configuration +15)", cb, ca)
	}

	for _, path := range []string{"validator_test.go", "helper.py", "app.ts"} {
		gb, ga := doctypeConfidences(t, below, path), doctypeConfidences(t, above, path)
		if len(gb) == 0 || len(gb) != len(ga) {
			t.Fatalf("%s: findings %v then %v", path, gb, ga)
		}
		for i := range gb {
			if gb[i] != ga[i] {
				t.Errorf("%s: confidence %v became %v after an unrelated edit", path, gb[i], ga[i])
			}
		}
	}
}

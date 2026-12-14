// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import "testing"

// TestEveryWordLabelHasAShape: an everyday-word label (label.word) counts in lower case only before a
// value in its shaped form, so each one in the table names that form; one with none would count only
// in capitals, which labelEndingAt also guarantees (TestWordLabelWithoutAShapeCountsOnlyInCapitals).
func TestEveryWordLabelHasAShape(t *testing.T) {
	words := 0
	for _, typ := range Types {
		for _, l := range labelsByType[typ] {
			if !l.word {
				continue
			}
			words++
			if l.shaped == nil {
				t.Errorf("%s: the word label %q has no shaped form", typ, l.text)
			}
		}
	}
	if words == 0 {
		t.Fatal("no word label in the table: the test reads nothing")
	}
}

// TestWordLabelWithoutAShapeCountsOnlyInCapitals: a word label with no shaped form is read in
// capitals and never in lower case, whatever the value looks like. Values are built from the
// check-digit functions.
func TestWordLabelWithoutAShapeCountsOnlyInCapitals(t *testing.T) {
	const typ = "TEST_WORD_LABEL_1219"
	labelsByType[typ] = []label{{text: "run", abbr: true, word: true}}
	t.Cleanup(func() { delete(labelsByType, typ) })
	dotted := dotRUT(rut("12345678"))
	if _, ok := labelEndingAt("run", ": ", dotted, typ); ok {
		t.Errorf("a lower-case word label with no shaped form named %q", dotted)
	}
	if _, ok := labelEndingAt("RUN", ": ", dotted, typ); !ok {
		t.Errorf("the word label in capitals did not name %q", dotted)
	}
}

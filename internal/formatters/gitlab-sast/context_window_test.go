// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package gitlabsast

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/formatters"
	"github.com/awslabs/ferret-scan/v2/internal/formatters/shared"
)

// The context window of a long line (#1230, leftover 3). With --show-match the description carries the
// finding's line, bounded to shared.ContextSnippetCap bytes around the finding. The window used to be
// placed by searching the line for the value, so every finding of a value repeated on a long line
// showed the FIRST occurrence: measured on the issue's 2,488-byte one-line JSON file, both
// vulnerabilities' windows were bytes 1 to 1,024, and the second address sits at byte 2,302.

func contextWindowDescriptions(t *testing.T, matches []detector.Match) []string {
	t.Helper()
	out, err := NewFormatter().Format(matches, nil, formatters.FormatterOptions{
		ConfidenceLevel: map[string]bool{"high": true, "medium": true, "low": true},
		ShowMatch:       true,
	})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	var report struct {
		Vulnerabilities []struct {
			ID          string `json:"id"`
			Description string `json:"description"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	var descriptions []string
	for _, v := range report.Vulnerabilities {
		descriptions = append(descriptions, v.Description)
	}
	return descriptions
}

func positioned(line, value string, at int) detector.Match {
	return detector.Match{
		Text: value, Type: "EMAIL", Confidence: 90, LineNumber: 1, Filename: "events.json", Validator: "email",
		StartColumn: at + 1, EndColumn: at + len(value) + 1,
		Context: detector.ContextInfo{FullLine: line},
	}
}

func TestEachVulnerabilityShowsItsOwnOccurrence(t *testing.T) {
	value := "shared002" + "@" + "example.com"
	filler := strings.Repeat(`{"id":0,"note":"xxxxxxxxxxxxxxxxxxxx"},`, 60)
	actor, target := `"actor":{"email":"`+value, `"target":{"email":"`+value
	line := `{"events":[{` + actor + `"}},` + filler + `{` + target + `"}}]}`
	first, second := strings.Index(line, value), strings.LastIndex(line, value)
	if second-first < 2*shared.ContextSnippetCap {
		t.Fatal("the two occurrences must be further apart than two windows")
	}

	descriptions := contextWindowDescriptions(t, []detector.Match{
		positioned(line, value, first), positioned(line, value, second),
	})
	if len(descriptions) != 2 {
		t.Fatalf("%d vulnerabilities, want 2", len(descriptions))
	}
	var sawActor, sawTarget int
	for _, d := range descriptions {
		hasActor, hasTarget := strings.Contains(d, actor), strings.Contains(d, target)
		if hasActor == hasTarget {
			t.Errorf("a window shows the first occurrence %v and the second %v; each must show exactly "+
				"its own", hasActor, hasTarget)
		}
		if hasActor {
			sawActor++
		}
		if hasTarget {
			sawTarget++
		}
	}
	if sawActor != 1 || sawTarget != 1 {
		t.Errorf("windows of the first occurrence: %d, of the second: %d; want one each", sawActor, sawTarget)
	}
}

// TestAShortLineKeepsTheWholeLine is the decoy: a line within the cap is shown whole for every finding
// on it, whatever its column.
func TestAShortLineKeepsTheWholeLine(t *testing.T) {
	value := "shared002" + "@" + "example.com"
	line := "From " + value + " to " + value + " and back"
	descriptions := contextWindowDescriptions(t, []detector.Match{
		positioned(line, value, strings.Index(line, value)), positioned(line, value, strings.LastIndex(line, value)),
	})
	for _, d := range descriptions {
		if !strings.Contains(d, "\n"+line+"\n") {
			t.Errorf("the short line is not shown whole:\n%s", d)
		}
	}
}

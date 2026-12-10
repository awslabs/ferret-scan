// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package suppressions

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// The worked example in docs/suppression-system.md prints one finding's hash. A reader who checks the
// formula by hand should get the printed value, so this recomputes it with the real code (#1122): a
// change to the formula, or to the example's inputs, fails here until the page is updated.
//
// The page marks the hash with `<!-- worked-hash: <64 hex> -->`; its inputs are listed in the text
// beside it and rebuilt below.
var workedHashMarker = regexp.MustCompile(`<!-- worked-hash: ([0-9a-f]{64}) -->`)

func TestTheWorkedHashInTheDocsIsTheHashTheCodeComputes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "suppression-system.md")) // #nosec G304 -- a fixed path in this repository
	if err != nil {
		t.Fatal(err)
	}
	found := workedHashMarker.FindAllStringSubmatch(string(raw), -1)
	if len(found) != 1 {
		t.Fatalf("the page has %d worked-hash markers, want exactly 1 (a missing marker would make this test vacuous)", len(found))
	}
	const line = "Contact: jane.doe@example.com"
	m := detector.Match{Type: "EMAIL", Text: "jane.doe@example.com", Filename: "notes/contacts.txt", LineNumber: 3,
		Context: detector.LineContext(line, len("Contact: "), len(line))}
	got := NewSuppressionManager(filepath.Join(t.TempDir(), "suppressions.yaml")).generateFindingHash(m)
	if got != found[0][1] {
		t.Errorf("the page prints %s for the worked example, the code computes %s", found[0][1], got)
	}
}

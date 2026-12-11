// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/tabular"
)

// TestHeaderPathAnalysesOnlyTablesThatNameALabel: the column-header path costs a document whose first
// line names no national ID nothing beyond one fold of that line, and a table at most one
// tabular.Analyze however many rows it has. Values are built from the check-digit functions so no
// source line holds a label beside a valid value.
func TestHeaderPathAnalysesOnlyTablesThatNameALabel(t *testing.T) {
	calls := 0
	analyzeTable = func(content string) *tabular.Table {
		calls++
		return tabular.Analyze(content)
	}
	t.Cleanup(func() { analyzeTable = tabular.Analyze })

	value := sin("12345678")
	rows := strings.Repeat("Jan,Ops,"+value[:3]+" "+value[3:6]+" "+value[6:]+"\n", 1000)
	cases := []struct {
		name, doc string
		calls     int
		findings  int
	}{
		{"no label in the first line", "name,dept,ref\n" + rows, 0, 0},
		{"prose", strings.Repeat("The meeting is at 10 on the 3rd floor.\n", 1000), 0, 0},
		{"a header that names a type", "name,dept,social insurance number\n" + rows, 1, 1000},
	}
	for _, c := range cases {
		calls = 0
		ms, err := NewValidator().ValidateContent(c.doc, "x.csv")
		if err != nil {
			t.Fatal(err)
		}
		if calls != c.calls || len(ms) != c.findings {
			t.Errorf("%s: %d tabular.Analyze calls and %d findings, want %d and %d", c.name, calls, len(ms),
				c.calls, c.findings)
		}
	}
}

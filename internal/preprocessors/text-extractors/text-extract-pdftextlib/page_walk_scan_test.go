// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package textextractpdftextlib_test

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	textextractpdftextlib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/text-extractors/text-extract-pdftextlib"
)

// TestIssue1113PagesReportTheControlsFindings is the issue's first acceptance criterion: the page set
// the TeX way (TJ gaps, Td line moves) and the page with its spaces in the strings report the control
// page's (type, confidence) set. Measured on main f8edf75b: control 6 findings, the glyphs page 5 with
// three of them at other confidences, the kerned page none.
func TestIssue1113PagesReportTheControlsFindings(t *testing.T) {
	dir := t.TempDir()
	scan := func(style string) []string {
		path := filepath.Join(dir, style+".pdf")
		if err := os.WriteFile(path, textextractpdftextlib.Issue1113PDFForTest(style), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := core.ScanFile(core.ScanConfig{FilePath: path, EnablePreprocessors: true, LogWriter: io.Discard})
		if err != nil {
			t.Fatalf("ScanFile(%s): %v", style, err)
		}
		var out []string
		for _, m := range res.Matches {
			out = append(out, fmt.Sprintf("%s %.0f", m.Type, m.Confidence))
		}
		sort.Strings(out)
		return out
	}

	control := scan("control")
	for _, typ := range []string{"SSN", "VISA", "NPI"} {
		if !strings.Contains(strings.Join(control, "|"), typ+" ") {
			t.Fatalf("the control page reports %q, without %s; the fixture no longer shows what it is for", control, typ)
		}
	}
	for _, style := range []string{"kerned", "glyphs"} {
		if got := scan(style); strings.Join(got, "|") != strings.Join(control, "|") {
			t.Errorf("the %s page reports\n  %q\nthe control page reports\n  %q", style, got, control)
		}
	}
}

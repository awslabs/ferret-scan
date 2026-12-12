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

// scanPDF scans one PDF as the CLI does, every check and the preprocessors on, and returns its
// findings as sorted "TYPE confidence" strings.
func scanPDF(t *testing.T, dir, name string, data []byte) []string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := core.ScanFile(core.ScanConfig{FilePath: path, EnablePreprocessors: true, LogWriter: io.Discard})
	if err != nil {
		t.Fatalf("ScanFile(%s): %v", name, err)
	}
	var out []string
	for _, m := range res.Matches {
		out = append(out, fmt.Sprintf("%s %.0f", m.Type, m.Confidence))
	}
	sort.Strings(out)
	return out
}

// TestIssue1113PagesReportTheControlsFindings is the issue's first acceptance criterion: the page set
// the TeX way (TJ gaps, Td line moves) and the page with its spaces in the strings report the control
// page's (type, confidence) set. Measured on main f8edf75b: control 6 findings, the glyphs page 5 with
// three of them at other confidences, the kerned page none.
func TestIssue1113PagesReportTheControlsFindings(t *testing.T) {
	dir := t.TempDir()
	scan := func(style string) []string {
		return scanPDF(t, dir, style+".pdf", textextractpdftextlib.Issue1113PDFForTest(style))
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

// TestRunsOnOneVisualLineReportAsTheirControl: pages whose runs sit on one visual line, a little
// above or below each other, report what the same text with its spaces in the strings reports. With
// such a move written as a new line, as an earlier version of the walk did, the label-and-value page
// reported SSN 60 and the published hook's arguments exited 0 on it, where main reports SSN 100 and
// they exit 1, and the page of words placed one by one reported 1 finding against its control's 4.
func TestRunsOnOneVisualLineReportAsTheirControl(t *testing.T) {
	ssn := strings.Join([]string{"234", "56", "7801"}, "-")
	page := func(ops string) []byte {
		return textextractpdftextlib.SinglePagePDFForTest("BT /F1 12 Tf 72 720 Td " + ops + " ET\n")
	}
	words := func(jitter []float64, spaced bool) []byte {
		return textextractpdftextlib.SinglePagePDFForTest(textextractpdftextlib.WordsPlacedOneByOneForTest(jitter, spaced))
	}
	jitter := []float64{0, 0.31, -0.22, 0.4, -0.35, 0.18}
	dir := t.TempDir()
	for _, c := range []struct {
		name          string
		pdf, control  []byte
		wantHighCheck string
	}{
		{"label-value", page("(Employee SSN:) Tj 90 0.3 Td (" + ssn + ") Tj"), page("(Employee SSN: " + ssn + ") Tj"), "SSN"},
		{"footnote-mark-td", page("(Employee SSN " + ssn + ") Tj 150 5 Td (1) Tj 8 -5 Td ( on file) Tj"),
			page("(Employee SSN " + ssn + " 1 on file) Tj"), "SSN"},
		{"footnote-mark-ts", page("(Employee SSN " + ssn + ") Tj 5 Ts (1) Tj 0 Ts ( on file) Tj"),
			page("(Employee SSN " + ssn + " 1 on file) Tj"), "SSN"},
		{"words-placed-one-by-one", words(jitter, false), words(jitter, true), "SSN"},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := scanPDF(t, dir, c.name+"-control.pdf", c.control)
			if !strings.Contains(strings.Join(want, "|"), c.wantHighCheck+" 100") {
				t.Fatalf("the control page reports %q, without %s at 100; the fixture no longer shows what it is for", want, c.wantHighCheck)
			}
			if got := scanPDF(t, dir, c.name+".pdf", c.pdf); strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("the page reports\n  %q\nits control reports\n  %q", got, want)
			}
		})
	}
}

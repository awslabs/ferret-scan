// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors_test

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/olefixture"
)

// The files of #1267, scanned and redacted the way the CLI does it (core.ScanFile, core.RedactFile).
// External package for the reason the #1262 test gives: core wires the preprocessors to the checks.

var body1267 = []string{
	"Site inspection report for the second quarter",
	"Author: this line is a sentence in the body",
	"Author: Tobias Achterberg",
	"Contact the site manager before the visit",
	"Comments",
	"Employee SSN: 449-87-4100 on file.",
	"Nothing else was found during the visit to the site.",
}

func legacy1267(t *testing.T, dir, file, stream string, props bool) string {
	t.Helper()
	streams := []olefixture.Stream{{Name: stream, Data: []byte(strings.Join(body1267, "\r") + "\r")}}
	if props {
		streams = append(streams,
			olefixture.Stream{Name: olefixture.StreamSummaryInformation, Data: olefixture.SummaryInformation(map[uint32]string{
				olefixture.PropTitle: "Site inspection", olefixture.PropAuthor: "Priya Raman"})},
			olefixture.Stream{Name: olefixture.StreamDocSummaryInformation, Data: olefixture.DocSummaryInformationWithVectors(
				map[uint32]string{olefixture.PropCompany: "Northwind Facilities Ltd"}, nil)},
		)
	}
	path := filepath.Join(dir, file)
	if err := os.WriteFile(path, olefixture.MustBuild(streams), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var kinds1267 = []struct{ file, stream string }{
	{"report.doc", olefixture.StreamWordDocument},
	{"report.xls", olefixture.StreamWorkbook},
	{"report.ppt", olefixture.StreamPowerPoint},
}

func findings1267(t *testing.T, path string) []string {
	t.Helper()
	res, err := core.ScanFile(core.ScanConfig{FilePath: path, EnablePreprocessors: true, LogWriter: io.Discard})
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	var out []string
	for _, m := range res.Matches {
		out = append(out, strings.Join([]string{itoa1267(m.LineNumber), m.Type, m.Text}, "|"))
	}
	sort.Strings(out)
	return out
}

func itoa1267(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa1267(n/10) + string(rune('0'+n%10))
}

// No finding of the METADATA check comes from the text, the properties are reported at the lines
// they have, and the other checks' finding on the text (the number) is at its line in the text.
func TestLegacyBodyGivesNoMetadataFinding(t *testing.T) {
	for _, tc := range kinds1267 {
		t.Run("no properties/"+tc.file, func(t *testing.T) {
			got := findings1267(t, legacy1267(t, t.TempDir(), tc.file, tc.stream, false))
			// Line 1 is "LegacyBodyText: <first line>", so the number, the sixth line, is on line 6.
			want := []string{"6|SSN|449-87-4100"}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("findings %q, want %q", got, want)
			}
		})
		t.Run("properties/"+tc.file, func(t *testing.T) {
			got := findings1267(t, legacy1267(t, t.TempDir(), tc.file, tc.stream, true))
			// The properties are written first (Title, Author, Company: 3 lines), and the text starts on
			// the line after them, so the number is on line 3+6.
			want := []string{
				"2|AUTHOR_INFO|Priya Raman",
				"3|COMPANY_INFO|Northwind Facilities Ltd",
				"9|SSN|449-87-4100",
			}
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("findings %q, want %q", got, want)
			}
		})
	}
}

// A redaction of a legacy file masks its properties and the number, and leaves the sentences and
// headings of the text as they were. A scan of the copy reports none of the first scan's values.
func TestLegacyBodyIsLeftInTheRedactedCopy(t *testing.T) {
	for _, strategy := range []string{"simple", "format_preserving"} {
		for _, tc := range kinds1267 {
			t.Run(strategy+"/"+tc.file, func(t *testing.T) {
				dir := t.TempDir()
				path := legacy1267(t, dir, tc.file, tc.stream, true)
				res, err := core.RedactFile(core.RedactConfig{
					FilePath: path, OutputDir: filepath.Join(dir, "out"), Strategy: strategy, LogWriter: io.Discard,
				})
				if err != nil {
					t.Fatalf("RedactFile: %v", err)
				}
				if res.RedactedFilePath == "" {
					t.Fatal("no copy written")
				}
				data, err := os.ReadFile(res.RedactedFilePath) // #nosec G304 -- test-controlled temp path
				if err != nil {
					t.Fatal(err)
				}
				text := string(data)
				for _, kept := range []string{
					body1267[0], body1267[1], body1267[2], body1267[3], body1267[4], body1267[6],
				} {
					if !strings.Contains(text, kept) {
						t.Errorf("the copy lost the text %q", kept)
					}
				}
				for _, gone := range []string{"449-87-4100"} {
					if strings.Contains(text, gone) {
						t.Errorf("the copy still holds %q", gone)
					}
				}
				for _, m := range res.Matches {
					if m.Type == "MANAGER_INFO" || m.Type == "DOCUMENT_COMMENTS" {
						t.Errorf("a finding of the text: %s %q", m.Type, m.Text)
					}
				}
				for _, line := range findings1267(t, res.RedactedFilePath) {
					for _, first := range []string{"449-87-4100", "Priya Raman", "Northwind Facilities Ltd"} {
						if strings.Contains(line, first) {
							t.Errorf("a scan of the copy reports %q again", line)
						}
					}
				}
			})
		}
	}
}

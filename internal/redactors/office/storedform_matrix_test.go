// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office_test

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/embedded"
)

// A part that stores a reported value in another form must be rewritten, or its container refused,
// never copied through (#1251).
//
// Measured on main f8edf75b: the container decided whether to rewrite a part by searching the part's
// bytes for the reported text, so a value the part stores in another form (a GPS position computed
// from EXIF fractions, UTF-16LE text of a legacy attachment, a deflated PNG chunk, a PDF inside an
// attached document) was not found, the part was copied through unchanged, the copy was written at
// exit 0, and a scan of the copy reported the value again at 100. Each row below redacts a container
// holding the part under every strategy and then scans what was written.

// containersFor names the containers a row's part is placed in: the three OOXML packages always,
// and the three OpenDocument ones for pictures, which they keep in a Pictures/ folder.
func containersFor(r storedFormRow) []string {
	cs := []string{"docx", "xlsx", "pptx"}
	if !r.attachment && embedded.Kind(r.ext) == "image" {
		cs = append(cs, "odt", "ods", "odp")
	}
	return cs
}

// placeIn returns the file name and bytes of a container of kind c holding the row's part where a
// producer puts that kind of part.
func placeIn(t testing.TB, r storedFormRow, c string) (string, []byte) {
	t.Helper()
	base := "image1" + r.ext
	folder := "media"
	if r.attachment {
		base, folder = "attached"+r.ext, "embeddings"
	}
	part := r.part(t)
	name := r.name + "__in." + c
	switch c {
	case "docx":
		return name, docxWith(t, "", member{"word/" + folder + "/" + base, part})
	case "xlsx":
		return name, xlsxWith(t, member{"xl/" + folder + "/" + base, part})
	case "pptx":
		return name, pptxWith(t, "", member{"ppt/" + folder + "/" + base, part})
	case "odt":
		return name, odfWith(t, "text", member{"Pictures/photo" + r.ext, part})
	case "ods":
		return name, odfWith(t, "spreadsheet", member{"Pictures/photo" + r.ext, part})
	case "odp":
		return name, odfWith(t, "presentation", member{"Pictures/photo" + r.ext, part})
	}
	t.Fatalf("unknown container %q", c)
	return "", nil
}

// TestEveryAdmittedPartKindHasAStoredFormRow fails when a part kind is admitted and nobody has said
// how it stores what the scan reports from it. Admitting a kind means adding at least one row: a
// field whose stored form differs (it must then be rewritten or refused), or a control saying none
// does and why.
func TestEveryAdmittedPartKindHasAStoredFormRow(t *testing.T) {
	have := map[string]bool{}
	for _, r := range storedFormRows() {
		have[r.ext] = true
	}
	for _, ext := range embedded.AdmittedExts() {
		if !have[ext] {
			t.Errorf("embedded part kind %s is admitted and has no row in storedFormRows: say how a %s part "+
				"stores each value the scan reports from it, and what redaction must do with it", ext, ext)
		}
	}
}

func TestStoredFormMatrixRedactsAndRescansClean(t *testing.T) {
	cfg := config.LoadConfigOrDefault("")
	for _, r := range storedFormRows() {
		for i, c := range containersFor(r) {
			// Every strategy in the first container, and the default in the others: what a strategy
			// changes is whether the part's own redactor can rewrite it, which the container does not
			// affect, and the full product doubles the run under -race for nothing it would catch.
			strategies := allStrategies
			if i > 0 {
				strategies = []string{"format_preserving"}
			}
			for _, s := range strategies {
				t.Run(r.name+"/"+c+"/"+s, func(t *testing.T) {
					dir := t.TempDir()
					name, data := placeIn(t, r, c)
					in := filepath.Join(dir, name)
					if err := os.WriteFile(in, data, 0o600); err != nil {
						t.Fatal(err)
					}
					// The row says whether a byte search of the part finds the value; check it, so a
					// fixture that drifts (a deflate that stores a short text as literals, say) cannot turn
					// a stored-form row into a control without anyone noticing.
					if got := bytesHold(r.part(t), r.value, 0); got == r.differs {
						t.Fatalf("fixture: a byte search of the part finds the value = %v, but the row says the stored "+
							"form differs = %v", got, r.differs)
					}
					out := filepath.Join(dir, "redacted")
					res, err := core.RedactFile(core.RedactConfig{FilePath: in, OutputDir: out, Strategy: s, Config: cfg})
					written := filesUnder(t, out)

					if slices.Contains(r.refused, s) {
						if err == nil {
							t.Fatalf("no redactor rewrites this part under %s, yet the container was written (%v); "+
								"the copy still holds the value", s, written)
						}
						if len(written) > 0 {
							t.Fatalf("refused with %v, but files were left in the output directory: %v", err, written)
						}
						return
					}
					if err != nil {
						t.Fatalf("RedactFile: %v", err)
					}
					if !reported(res.Matches, r.value) {
						t.Fatalf("the fixture is vacuous: the scan did not report %q from it (reported %s)",
							r.value, describe(res.Matches))
					}
					if len(written) != 1 {
						t.Fatalf("want one redacted copy, got %v", written)
					}
					again, err := core.ScanFile(core.ScanConfig{FilePath: written[0], EnablePreprocessors: true, Config: cfg})
					if err != nil {
						t.Fatalf("scanning the copy: %v", err)
					}
					if reported(again.Matches, r.value) {
						t.Errorf("the copy was written and a scan of it reports the value again (%s): the part was "+
							"copied through although the scan read the value out of it", describe(again.Matches))
					}
				})
			}
		}
	}
}

// bytesHold reports whether value occurs in content as bytes, or in a member of content when it is a
// zip, at any depth: the question main's skip asked of a part.
func bytesHold(content []byte, value string, depth int) bool {
	if bytes.Contains(content, []byte(value)) {
		return true
	}
	if depth > embedded.MaxDepth || !bytes.HasPrefix(content, []byte("PK")) {
		return false
	}
	zr, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return false
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		inner, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		_ = rc.Close()
		if err == nil && bytesHold(inner, value, depth+1) {
			return true
		}
	}
	return false
}

// reported says whether a match's text holds the value.
func reported(ms []detector.Match, value string) bool {
	for _, m := range ms {
		if strings.Contains(m.Text, value) {
			return true
		}
	}
	return false
}

func describe(ms []detector.Match) string {
	var parts []string
	for _, m := range ms {
		parts = append(parts, m.Type)
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

func filesUnder(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	return out
}

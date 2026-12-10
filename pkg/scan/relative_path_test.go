// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// #1198: an Office file addressed by a path that climbs above the working directory used to lose
// its document properties and every embedded part, and the result said it was fully examined.
// These tests run the issue's table through every file entry point of pkg/scan: the finding set of
// `../name` must equal the finding set of the absolute path, the names reported must be the ones
// the caller passed, and the redacted copy must be a copy of the same file.
//
// pkg/redact has no file entry point: its Engine takes text (Request.Text), so there is no path
// to resolve there.

// relDocx is a Word file with an address in its body AND an author in docProps/core.xml, so
// the two readers (body text, document properties) each contribute findings. A reader lost to a
// refused path shows as fewer findings.
func relDocx(t *testing.T, dir, name string, withAuthor bool) string {
	t.Helper()
	const w = "http://schemas.openxmlformats.org/"
	parts := [][2]string{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="` + w + `package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
			`<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="` + w + `package/2006/relationships">` +
			`<Relationship Id="rId1" Type="` + w + `officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
			`<Relationship Id="rId2" Type="` + w + `package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`},
		{"word/document.xml", `<w:document xmlns:w="` + w + `wordprocessingml/2006/main"><w:body>` +
			`<w:p><w:r><w:t xml:space="preserve">Contact user00001@example.com for the record.</w:t></w:r></w:p></w:body></w:document>`},
	}
	author := ""
	if withAuthor {
		author = `<dc:creator>Jordan Whitfield</dc:creator><cp:lastModifiedBy>Jordan Whitfield</cp:lastModifiedBy>`
	}
	parts = append(parts, [2]string{"docProps/core.xml", `<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="` + w +
		`package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">` + author + `</cp:coreProperties>`})
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		f, err := zw.Create(p[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(p[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// relFixture lays out dir/{in.docx, plain.docx, notes.txt} and makes dir/sub the working
// directory, so `../name` names each file.
func relFixture(t *testing.T) (dir string, names []string) {
	t.Helper()
	dir = t.TempDir()
	relDocx(t, dir, "in.docx", true)
	relDocx(t, dir, "plain.docx", false)
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("Contact user00001@example.com for the record.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(sub)
	return dir, []string{"in.docx", "plain.docx", "notes.txt"}
}

func findingKeys(r *Result) []string {
	var keys []string
	for _, f := range r.Findings {
		keys = append(keys, f.Type+"|"+f.Text)
	}
	sort.Strings(keys)
	return keys
}

func scanOpts() FileOptions {
	return FileOptions{DisableConfigDiscovery: true, LogWriter: io.Discard}
}

func TestScanFileRelativePathMatchesAbsolutePath(t *testing.T) {
	dir, names := relFixture(t)

	// The document-properties reader is what the refused path used to lose: the control that the
	// fixture exercises it is that in.docx gives more findings than plain.docx by absolute path.
	abs := func(n string) *Result {
		res, err := ScanFile(context.Background(), filepath.Join(dir, n), scanOpts())
		if err != nil {
			t.Fatalf("ScanFile(abs %s): %v", n, err)
		}
		return res
	}
	if a, b := len(abs("in.docx").Findings), len(abs("plain.docx").Findings); a <= b {
		t.Fatalf("fixture: in.docx has %d findings, plain.docx %d; the author must add findings or the test proves nothing", a, b)
	}

	for _, n := range names {
		want := abs(n)
		for _, given := range []string{
			"../" + n,
			"../../" + filepath.Base(dir) + "/" + n,
			"./../" + n,
		} {
			got, err := ScanFile(context.Background(), given, scanOpts())
			if err != nil {
				t.Fatalf("ScanFile(%q): %v", given, err)
			}
			if !reflect.DeepEqual(findingKeys(got), findingKeys(want)) {
				t.Errorf("ScanFile(%q): findings %v, absolute path gives %v", given, findingKeys(got), findingKeys(want))
			}
			if got.Incomplete != want.Incomplete || len(got.NotExamined) != len(want.NotExamined) {
				t.Errorf("ScanFile(%q): Incomplete=%v NotExamined=%d, absolute path gives %v and %d",
					given, got.Incomplete, len(got.NotExamined), want.Incomplete, len(want.NotExamined))
			}
			// What the result reports as the file is the string the caller passed.
			for _, f := range got.Findings {
				if f.Filename != given && !hasPrefixSep(f.Filename, given) {
					t.Errorf("ScanFile(%q): finding file name %q is not the path passed", given, f.Filename)
				}
			}
		}
	}
}

// hasPrefixSep reports whether name is given followed by an embedded-part suffix.
func hasPrefixSep(name, given string) bool {
	return len(name) > len(given) && name[:len(given)] == given && name[len(given)] == ' '
}

// A path that stays at or below the working directory is passed on exactly as given: the file
// name in the result is the relative spelling, as before.
func TestScanFileInsideWorkingDirectoryIsUnchanged(t *testing.T) {
	dir := t.TempDir()
	relDocx(t, dir, "in.docx", true)
	t.Chdir(dir)
	res, err := ScanFile(context.Background(), "in.docx", scanOpts())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range res.Findings {
		if f.Filename != "in.docx" {
			t.Errorf("file name %q, want the relative spelling in.docx", f.Filename)
		}
	}
}

func TestRedactFileRelativePathMatchesAbsolutePath(t *testing.T) {
	dir, names := relFixture(t)
	for _, n := range names {
		want, err := RedactFile(filepath.Join(dir, n), RedactFileOptions{OutputDir: filepath.Join(dir, "out-abs"), DisableConfigDiscovery: true, LogWriter: io.Discard})
		if err != nil {
			t.Fatalf("RedactFile(abs %s): %v", n, err)
		}
		for _, entry := range []func(string, RedactFileOptions) (*RedactFileResult, error){
			RedactFile,
			func(p string, o RedactFileOptions) (*RedactFileResult, error) {
				return RedactFileContext(context.Background(), p, o)
			},
		} {
			given := "../" + n
			out := filepath.Join(dir, "out-rel-"+n)
			got, err := entry(given, RedactFileOptions{OutputDir: out, DisableConfigDiscovery: true, LogWriter: io.Discard})
			if err != nil {
				t.Fatalf("RedactFile(%q): %v", given, err)
			}
			if got.RedactionCount != want.RedactionCount {
				t.Errorf("RedactFile(%q): RedactionCount %d, absolute path gives %d", given, got.RedactionCount, want.RedactionCount)
			}
			if got.Coverage != nil {
				t.Errorf("RedactFile(%q): Coverage %+v, want nil (the absolute path is complete)", given, got.Coverage)
			}
			if _, err := os.Stat(got.RedactedFilePath); err != nil {
				t.Errorf("RedactFile(%q): redacted copy not on disk: %v", given, err)
			}
			if filepath.Ext(got.RedactedFilePath) != filepath.Ext(n) {
				t.Errorf("RedactFile(%q): copy %q has another type than %q", given, got.RedactedFilePath, n)
			}
		}
	}
}

// CanProcessFile only inspects the path's extension and mode; a `../` path is classified as the
// absolute one is.
func TestCanProcessFileRelativePath(t *testing.T) {
	dir, names := relFixture(t)
	for _, n := range names {
		okAbs, _ := CanProcessFile(filepath.Join(dir, n))
		okRel, _ := CanProcessFile("../" + n)
		if okAbs != okRel {
			t.Errorf("CanProcessFile(%q) = %v, absolute path gives %v", "../"+n, okRel, okAbs)
		}
	}
}

func TestPathAliasRestore(t *testing.T) {
	a := pathAlias{given: "../in.docx", resolved: "/w/in.docx"}
	for in, want := range map[string]string{
		"/w/in.docx":               "../in.docx",
		"/w/in.docx -> image1.jpg": "../in.docx -> image1.jpg",
		"/w/in.docx.bak":           "/w/in.docx.bak",
		"/elsewhere/in.docx":       "/elsewhere/in.docx",
		"":                         "",
		"/w/in.docx -> a -> b.jpg": "../in.docx -> a -> b.jpg",
	} {
		if got := a.restore(in); got != want {
			t.Errorf("restore(%q) = %q, want %q", in, got, want)
		}
	}
	same := pathAlias{given: "in.docx", resolved: "in.docx"}
	if got := same.restore("in.docx -> x"); got != "in.docx -> x" {
		t.Errorf("an unresolved path must pass through, got %q", got)
	}
}

func TestPathEscapesBase(t *testing.T) {
	for p, want := range map[string]bool{
		"..":              true,
		"../a":            true,
		"./../a":          true,
		"a/../../b":       true,
		"a/../b":          false,
		"a":               false,
		"my..report.docx": false,
		"../":             true,
		"..hidden":        false,
		"a/..b/c":         false,
	} {
		if got := pathEscapesBase(p); got != want {
			t.Errorf("pathEscapesBase(%q) = %v, want %v", p, got, want)
		}
	}
	if abs := filepath.Join(string(filepath.Separator), "a", "..", "..", "b"); pathEscapesBase(abs) {
		t.Errorf("pathEscapesBase(%q): an absolute path is cleaned to a path with no leading ..", abs)
	}
}

// A coverage record names the file as the caller passed it, not the resolved path.
func TestRedactFileIncompleteNamesThePathPassed(t *testing.T) {
	dir, _ := relFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	const given = "../notes.txt"
	res, err := RedactFileContext(ctx, given, RedactFileOptions{OutputDir: filepath.Join(dir, "out"), DisableConfigDiscovery: true, LogWriter: io.Discard})
	if err == nil || res == nil || res.Coverage == nil || len(res.Coverage.NotExamined) == 0 {
		t.Fatalf("a cancelled context must give an incomplete result; res=%+v err=%v", res, err)
	}
	if got := res.Coverage.NotExamined[0].Path; got != given {
		t.Errorf("NotExamined path %q, want %q", got, given)
	}
	if strings.Contains(err.Error(), dir) || strings.Contains(res.Coverage.IncompleteReason, dir) {
		t.Errorf("the resolved directory leaked into the report: err=%q reason=%q", err, res.Coverage.IncompleteReason)
	}
}

func TestPathAliasRestoreResult(t *testing.T) {
	a := pathAlias{given: "../in.docx", resolved: "/w/in.docx"}
	r := &Result{
		Findings:         []Finding{{Filename: "/w/in.docx -> image1.jpg", ClusterMembers: []Finding{{Filename: "/w/in.docx"}}}},
		NotExamined:      []NotExaminedFile{{Path: "/w/in.docx", Detail: "x /w/in.docx y"}},
		IncompleteReason: "coverage cut short: /w/in.docx",
	}
	a.restoreResult(r)
	if r.Findings[0].Filename != "../in.docx -> image1.jpg" || r.Findings[0].ClusterMembers[0].Filename != "../in.docx" ||
		r.NotExamined[0].Path != "../in.docx" || r.NotExamined[0].Detail != "x ../in.docx y" ||
		r.IncompleteReason != "coverage cut short: ../in.docx" {
		t.Errorf("restoreResult left the resolved path in %+v", r)
	}
}

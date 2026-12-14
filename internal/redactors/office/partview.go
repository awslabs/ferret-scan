// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/awslabs/ferret-scan/v2/internal/embedded"
	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/router"
)

// The scan's view of an embedded part (#1251).
//
// The container decides whether to rewrite a part by asking whether a reported value is in it, and it
// asked only the part's BYTES. The scan does not report bytes: it reports what its reader extracts, and
// for some fields the two differ. A picture's position is computed from binary fractions and printed as
// decimal degrees, the text of an attached legacy document is UTF-16LE on disk and UTF-8 in a finding,
// a PNG zTXt chunk is deflated, and a PDF inside an attached document is compressed. Measured on main
// f8edf75b: each of those values was reported at 100, the part was copied through unchanged, the copy
// was written at exit 0 with nothing on stderr, and a scan of the copy reported the value again. The
// comments in embedded.go record four earlier leaks of the same kind, each closed by one more spelling.
//
// So the question is also put to the reader the scan ran, in the form the scan reports, which is the
// same form by construction for any later field too: the container is read back through the scan's own
// router (the default preprocessors, as the CLI registers them), and the text that router attributes to
// each part is searched for the reported values. The byte views stay, so a part is rewritten whenever
// main rewrote it and also whenever the scan's text of it holds a reported value.

// The router the CLI builds for a run with redaction on (cmd/main.go): every default preprocessor, the
// plain-text one told that redaction is on. One for the package, built on first use: the router is
// safe for concurrent files, and the scan shares one across its workers in the same way.
var (
	scanRouterOnce sync.Once
	scanRouter     *router.FileRouter
)

// readAsScanned reads the file at path the way the scan reads it.
//
// A variable so a test can put a reader that fails in its place (a failure must refuse the container,
// never let it be written unjudged). Nothing else assigns it.
var readAsScanned = func(path string) (*preprocessors.ProcessedContent, error) {
	scanRouterOnce.Do(func() {
		fr := router.NewFileRouter(false)
		router.RegisterDefaultPreprocessors(fr)
		fr.InitializePreprocessors(router.CreateRouterConfig(true))
		scanRouter = fr
	})
	return scanRouter.ProcessFile(path, nil)
}

// errNoScannerView reports that the scan's reader could not read a document back. Its text reaches the
// operator, so it names no path: the router's own errors carry temp paths.
var errNoScannerView = errors.New("the scan's reader could not read it back to check it for reported values")

// errNoRewrittenView reports that a part's redacted bytes could not be read back through the scan's reader,
// or could not be handed to it at all, so whether the part still holds a reported value is not known. No
// path in its text, for the reason above.
var errNoRewrittenView = errors.New("its redacted bytes could not be read back through the scan's reader to check them for reported values")

// scannerPartView is the text the scan's reader extracts from each embedded part of one container,
// keyed by the source label the reader gives the part's sections.
type scannerPartView struct {
	container string
	byLabel   map[string][]string
}

// scannerViewOfParts reads the container at path through the scan's reader, once, and keeps the text of
// every section the reader attributes to an embedded part.
//
// The reader labels a part's sections "<container> -> <part's base name>", and labels a part nested
// deeper after the part of THIS container it sits in, so the text kept for a part covers everything
// inside it: the PDF inside an attached .docx is part of that .docx's text. textOf builds the label with
// the reader's own helper, so the two cannot drift.
//
// One read of the whole container rather than one per part, because the router bounds a read by one
// traversal budget (embedded.BudgetBytes) and by embedded.MaxDepth. Reading part by part would start a
// fresh budget for each, and a container of many small archives would multiply the bytes written to
// temp by their number: the amplification #474 removed from the read side.
//
// The read goes at least as deep, with at least as much budget, as the scan's own read of this
// container did, since it starts at depth 0 with a full budget. So a part with no text here had none in
// the scan either, nothing was reported from it, and the byte views are the whole answer for it.
func scannerViewOfParts(path string) (*scannerPartView, error) {
	pc, err := readAsScanned(path)
	if err != nil || pc == nil || !pc.Success {
		return nil, errNoScannerView
	}
	v := &scannerPartView{container: path, byLabel: make(map[string][]string)}
	for _, s := range pc.Sections {
		if s.Text != "" {
			v.byLabel[s.SourceFile] = append(v.byLabel[s.SourceFile], s.Text)
		}
	}
	return v, nil
}

// textOf returns the scan's text of one part, empty when the reader produced none.
//
// Two labels, because the reader uses the base name when the part's result carries sections (always,
// for a part with text) and the full entry name otherwise. Two parts with one base name in different
// folders share a label and each gets the text of both, which can only rewrite more, never less.
func (v *scannerPartView) textOf(partName string) string {
	helper := preprocessors.NewRouterIntegrationHelper()
	base := helper.CreateEmbeddedMediaPath(v.container, filepath.Base(partName))
	full := helper.CreateEmbeddedMediaPath(v.container, partName)
	texts := v.byLabel[base]
	if full != base {
		texts = append(append([]string(nil), texts...), v.byLabel[full]...)
	}
	return strings.Join(texts, "\n")
}

// scannerResidueInPart returns the reported values the scan's reader still extracts from a part's
// REDACTED bytes, or nil.
//
// The check after redaction asked the bytes as well, so a part rewritten for a value in another form
// could come back with the value still in that form and pass. A part that is itself an archive is not
// read again here: the only redactor that writes one is this Office redactor, which has already put each
// of that archive's parts through these same checks.
//
// A rewritten part the reader cannot read back, or cannot be handed, is an error for the caller to refuse
// on, as a container the reader cannot read back is before redaction (scannerViewOfParts): nobody could
// judge it, and a scan of a copy holding it would report that part as not examined. No redactor here
// writes such a part. Every type one rewrites has a reader that opens a file of that type on its own, and
// every part one rewrote was read back on its own when measured (#1251): 398 times in the stored-form
// matrix and the documents of the issue, 15 in the public corpus' 107 Office and OpenDocument files, and
// 406 in its pictures, audio, video and documents attached one by one to a .docx, under the three
// strategies. Only a test's stand-in redactor has written one, text in place of a picture.
func scannerResidueInPart(partName string, content []byte, values []string) ([]string, error) {
	if len(values) == 0 || len(content) == 0 || isZipArchive(content) {
		return nil, nil
	}
	dir, err := os.MkdirTemp("", "ferret-partview-*")
	if err != nil {
		return nil, errNoRewrittenView
	}
	defer func() { _ = os.RemoveAll(dir) }()

	// The extension the scan gave the same part when it read it (meta-extract-officelib names its temp
	// file with embedded.SafeExt), so the router picks the same preprocessors. SafeExt returns a dot and
	// [a-z0-9] only, so the path cannot leave dir.
	ext, _ := embedded.SafeExt(partName)
	p := filepath.Join(dir, "part"+ext)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		return nil, errNoRewrittenView
	}
	pc, err := readAsScanned(p)
	if err != nil || pc == nil || !pc.Success {
		return nil, errNoRewrittenView
	}
	hits := survivingValues(pc.Text, values)
	out := make([]string, 0, len(hits))
	for _, i := range hits {
		out = append(out, values[i])
	}
	return out, nil
}

// isZipArchive reports whether content opens as a zip archive. ErrInsecurePath comes with a usable
// reader (see storedPackage), so a producer's odd entry names do not make an archive look like a leaf.
func isZipArchive(content []byte) bool {
	if !bytes.HasPrefix(content, []byte("PK")) {
		return false
	}
	_, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	return err == nil || errors.Is(err, zip.ErrInsecurePath)
}

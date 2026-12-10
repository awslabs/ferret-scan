// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"github.com/awslabs/ferret-scan/v2/internal/embedded"
)

// A picture stored in a PDF is an image XObject: a stream whose dictionary says /Subtype /Image. With
// /Filter /DCTDecode and no other filter the stream bytes ARE the JPEG file, Exif and XMP blocks
// included, so the picture can be handed to the image metadata reader as an embedded part, the way the
// Office reader hands over word/media/image1.jpg. Before #1197 nothing read it: the same JPEG reported
// GPS 100 on its own and inside a .docx, and nothing inside a .pdf, with no note.
//
// Out of scope, and never an error: a JPEG behind a second filter ([/FlateDecode /DCTDecode]), a
// JPEG 2000 stream (/JPXDecode), an inline image (BI ... ID ... EI in a content stream) and every other
// raster form. Their bytes are not a picture file the image reader takes.

const (
	// maxPictureBytes bounds one picture, the same 50 MB the Office reader puts on one embedded part
	// (meta_extract_officelib.MaxEmbeddedMediaSize; TestPictureLimitsAreTheOfficeReaders pins it).
	maxPictureBytes = 50 * 1024 * 1024
	// maxPictures bounds how many pictures one PDF contributes, the Office reader's part-count limit
	// (maxEmbeddedParts, 4096). The corpus PDFs hold at most 80. Past the limit the walk goes on so the
	// note can state the file's real total.
	maxPictures = 4096
	// maxPictureNotes bounds how many pictures one PDF names in its note, as maxEmbeddedNotes does for
	// a container: the rest are counted in one more line.
	maxPictureNotes = 8
	// maxFormDepth bounds how deep the walk follows Form XObjects inside Form XObjects.
	maxFormDepth = 16
	// maxPictureNameBytes bounds the resource-name part of a picture's name.
	maxPictureNameBytes = 64
	// maxPDFPictureFileBytes is the size ExtractMetadata refuses above; a larger file is not read here.
	maxPDFPictureFileBytes = 100 * 1024 * 1024
)

// Picture is one picture of a PDF written to a temporary file for the image reader.
type Picture struct {
	TempFilePath string
	// OriginalName names the picture from the file's own structure: the page it is first drawn on and
	// the resource names that lead to it, "page1-Im1.jpg", or "page3-Fm1-Im0.jpg" for a picture drawn
	// by a form. It is unique within the file.
	OriginalName string
}

// pictureKind says what an image XObject's stream holds.
type pictureKind int

const (
	pictureJPEG        pictureKind = iota // /DCTDecode alone and the bytes start with a JPEG SOI
	pictureOtherFilter                    // a JPEG behind a second filter, JPEG 2000, or any other raster
)

// pdfPicture is one image XObject the walk found, before any limit is applied.
type pdfPicture struct {
	name string
	kind pictureKind
	raw  []byte // the stream bytes, set for pictureJPEG only
}

// Payload-free note wording, one per limit. Each names the picture by its structural name and never
// carries a byte of it. A note is written only for a picture that holds a metadata block the image
// reader reads (embedded.PictureHoldsMetadata): a scanned PDF of 1,000 pages without Exif cut by a limit loses
// nothing the reader would have reported, and saying so on every such file would be noise (#1197 item 5).
const (
	pictureHoldsMetadata = "it holds an Exif, XMP or IPTC block"
	noteUnreadablePDF    = "pdf pictures were not examined: the file's image objects could not be read, and it holds an Exif, XMP or IPTC block"
)

// ExtractPicturesForProcessing writes every JPEG picture of the PDF at filePath to a temporary file for
// the image reader, and returns one note for each picture holding a metadata block that a limit kept
// from being examined.
//
// The bounds are the Office reader's: maxPictureBytes per picture, embedded.BudgetBytes for the whole
// PDF, maxPictures in number, and traversal, the budget of the top-level file this PDF belongs to
// (nil when there is no router to ask). atDepthLimit says the router will not descend into a part of
// this file: nothing is written, and only the notes are returned.
//
// The caller removes the files with CleanupPictures.
func ExtractPicturesForProcessing(ctx context.Context, filePath string, traversal *embedded.Budget, atDepthLimit bool) ([]Picture, []string, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, nil, err
	}
	if info.Size() > maxPDFPictureFileBytes {
		// ExtractMetadata refuses this file and says so; nothing here would be read either.
		return nil, nil, nil
	}
	data, err := os.ReadFile(filepath.Clean(filePath)) // #nosec G304 -- a path the router already vetted
	if err != nil {
		return nil, nil, err
	}
	pictures, findErr := findPictures(ctx, data)
	if findErr != nil {
		// The parser could not walk the file, so its pictures are unknown. Say so only when the bytes
		// hold a metadata block a picture would carry, under the same rule as every note here.
		if bytesHoldReadableMetadata(data) {
			return nil, []string{noteUnreadablePDF}, nil
		}
		return nil, nil, nil
	}
	out, notes := materializePictures(pictures, officeLimits, newPictureBudget(traversal), atDepthLimit, writePictureTemp)
	return out, notes, nil
}

// CleanupPictures removes the temporary files of ExtractPicturesForProcessing.
func CleanupPictures(pictures []Picture) {
	for _, p := range pictures {
		_ = os.Remove(p.TempFilePath)
	}
}

// findPictures walks every page's resources, and the resources of every Form XObject drawn on it, and
// returns each image XObject once, in page order and then resource-name order.
//
// A library panic is recovered and returned as an error, as parseInfo does for the other PDF parser.
func findPictures(ctx context.Context, data []byte) (pictures []pdfPicture, err error) {
	defer func() {
		if r := recover(); r != nil {
			pictures, err = nil, fmt.Errorf("pdf picture walk panicked: %v", r)
		}
	}()
	conf := model.NewStatelessConfiguration()
	conf.Offline = true
	pdf, err := api.ReadContext(ctx, bytes.NewReader(data), conf)
	if err != nil {
		return nil, err
	}
	if err := pdf.EnsurePageCount(); err != nil {
		return nil, err
	}
	w := &pictureWalk{pdf: pdf, seen: map[int]bool{}, names: map[string]bool{}}
	for page := 1; page <= pdf.PageCount; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_, _, inherited, err := pdf.PageDict(ctx, page, true)
		if err != nil || inherited == nil {
			// A page that will not resolve is one page lost, not the file: its neighbours are walked.
			continue
		}
		w.resources(inherited.Resources, "page"+strconv.Itoa(page), 0)
	}
	return w.found, nil
}

// pictureWalk is the state of one findPictures walk.
type pictureWalk struct {
	pdf   *model.Context
	seen  map[int]bool    // object numbers already walked: a picture or form drawn twice is read once
	names map[string]bool // names already given, so every picture's name is unique
	found []pdfPicture
}

// resources walks the /XObject entries of one resource dictionary, in sorted name order so the walk
// and every name it gives are the same on every run.
func (w *pictureWalk) resources(res types.Dict, path string, depth int) {
	if res == nil || depth > maxFormDepth {
		return
	}
	xobjects, err := w.pdf.DereferenceDict(res["XObject"])
	if err != nil || xobjects == nil {
		return
	}
	keys := make([]string, 0, len(xobjects))
	for k := range xobjects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ref, ok := xobjects[k].(types.IndirectRef)
		if !ok {
			continue // an XObject is a stream, and a stream is always an indirect object
		}
		nr := ref.ObjectNumber.Value()
		if w.seen[nr] {
			continue
		}
		w.seen[nr] = true
		sd, _, err := w.pdf.DereferenceStreamDict(ref)
		if err != nil || sd == nil {
			continue
		}
		subtype := sd.Dict.NameEntry("Subtype")
		if subtype == nil {
			continue
		}
		switch *subtype {
		case "Form":
			inner, err := w.pdf.DereferenceDict(sd.Dict["Resources"])
			if err == nil {
				w.resources(inner, path+"-"+safePictureName(k), depth+1)
			}
		case "Image":
			p := pdfPicture{name: w.uniqueName(path + "-" + safePictureName(k)), kind: pictureOtherFilter}
			if len(sd.FilterPipeline) == 1 && sd.FilterPipeline[0].Name == "DCTDecode" && embedded.IsJPEG(sd.Raw) {
				p.kind, p.raw = pictureJPEG, sd.Raw
			}
			w.found = append(w.found, p)
		}
	}
}

// uniqueName returns base + ".jpg", or base + "-N.jpg" with the smallest N that is free. Two different
// resource names can become one after safePictureName, and a name must point at one picture.
func (w *pictureWalk) uniqueName(base string) string {
	name := base + ".jpg"
	for n := 2; w.names[name]; n++ {
		name = base + "-" + strconv.Itoa(n) + ".jpg"
	}
	w.names[name] = true
	return name
}

// safePictureName keeps a resource name's letters, digits, '.', '_' and '-', replaces every other byte
// with '_', and cuts it to maxPictureNameBytes. The name reaches every output format and a file path's
// base name, so a separator or a control byte must not survive.
func safePictureName(n string) string {
	if len(n) > maxPictureNameBytes {
		n = n[:maxPictureNameBytes]
	}
	b := []byte(n)
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "_"
	}
	return string(b)
}

// bytesHoldReadableMetadata reports whether a file the parser could not walk holds a JPEG metadata
// segment anywhere in its bytes: an APP1 or APP13 marker and a two-byte length followed by one of the
// signatures embedded.PictureHoldsMetadata looks for. It decides only whether to write the note, never
// a finding.
func bytesHoldReadableMetadata(data []byte) bool {
	for _, sig := range embedded.MetadataSignatures() {
		for from := 0; from < len(data); {
			i := bytes.Index(data[from:], sig)
			if i < 0 {
				break
			}
			at := from + i
			if at >= 4 && data[at-4] == 0xFF && (data[at-3] == 0xE1 || data[at-3] == 0xED) {
				return true
			}
			from = at + 1
		}
	}
	return false
}

// pictureBudget is the byte accounting of one PDF's pictures: this PDF's own allowance and the budget
// of the top-level file it belongs to, as the Office reader's extractionBudget.
type pictureBudget struct {
	remaining int64
	traversal *embedded.Budget
}

func newPictureBudget(traversal *embedded.Budget) *pictureBudget {
	return &pictureBudget{remaining: embedded.BudgetBytes, traversal: traversal}
}

// reserve claims n bytes against both budgets before anything is written, or returns why it cannot.
// The size of a picture is known exactly (its bytes are in memory), so nothing is settled afterwards
// unless the write fails.
func (b *pictureBudget) reserve(n int64) error {
	if n > b.remaining {
		return fmt.Errorf("would exceed the %d-byte total embedded extraction budget for this document (%w)",
			embedded.BudgetBytes, embedded.ErrBudgetExhausted)
	}
	if !b.traversal.Reserve(n) {
		return fmt.Errorf("would exceed the %d-byte embedded extraction budget for this file and everything nested inside it (%w)",
			b.traversal.Limit(), embedded.ErrBudgetExhausted)
	}
	b.remaining -= n
	return nil
}

// release returns a reservation whose picture was not written.
func (b *pictureBudget) release(n int64) {
	b.remaining += n
	b.traversal.Release(n)
}

// writePictureTemp writes one picture to a temporary file and returns its path.
func writePictureTemp(raw []byte) (string, error) {
	f, err := os.CreateTemp("", "pdf_picture_*.jpg")
	if err != nil {
		return "", err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// pictureLimits are the two limits a picture is admitted under besides the byte budgets.
type pictureLimits struct {
	count int   // pictures written for one PDF
	bytes int64 // bytes of one picture
}

// officeLimits are the Office reader's: see maxPictures and maxPictureBytes.
var officeLimits = pictureLimits{count: maxPictures, bytes: maxPictureBytes}

// materializePictures applies the limits to the pictures found and writes the admitted ones with
// write, in walk order. It returns the written pictures and the notes for the pictures holding
// metadata that a limit kept out.
func materializePictures(found []pdfPicture, lim pictureLimits, budget *pictureBudget, atDepthLimit bool, write func([]byte) (string, error)) ([]Picture, []string) {
	var (
		out       []Picture
		notes     []string
		refused   int // pictures holding metadata refused one by one, named up to maxPictureNotes
		beyond    int // pictures holding metadata past maxPictures
		atLimit   int // pictures holding metadata not read because of the nesting limit
		jpegsSeen int
	)
	refuse := func(name, why string) {
		refused++
		if refused <= maxPictureNotes {
			notes = append(notes, fmt.Sprintf("pdf picture %q was not examined: %s and %s", name, pictureHoldsMetadata, why))
		}
	}
	for _, p := range found {
		if p.kind != pictureJPEG {
			continue
		}
		jpegsSeen++
		switch {
		case atDepthLimit:
			if embedded.PictureHoldsMetadata(p.raw) {
				atLimit++
			}
			continue
		case jpegsSeen > lim.count:
			if embedded.PictureHoldsMetadata(p.raw) {
				beyond++
			}
			continue
		case int64(len(p.raw)) > lim.bytes:
			if embedded.PictureHoldsMetadata(p.raw) {
				refuse(p.name, fmt.Sprintf("is %d bytes, over the %d-byte embedded cap", len(p.raw), lim.bytes))
			}
			continue
		}
		n := int64(len(p.raw))
		if err := budget.reserve(n); err != nil {
			if embedded.PictureHoldsMetadata(p.raw) {
				refuse(p.name, err.Error())
			}
			continue
		}
		path, err := write(p.raw)
		if err != nil {
			budget.release(n)
			if embedded.PictureHoldsMetadata(p.raw) {
				refuse(p.name, "could not be written for the image reader")
			}
			continue
		}
		out = append(out, Picture{TempFilePath: path, OriginalName: p.name})
	}
	if refused > maxPictureNotes {
		notes = append(notes, fmt.Sprintf("and %d more pdf picture(s) holding an Exif, XMP or IPTC block were not examined",
			refused-maxPictureNotes))
	}
	if beyond > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d pdf picture(s) holding an Exif, XMP or IPTC block beyond the %d-picture limit were not examined (file holds %d pictures)",
			beyond, lim.count, jpegsSeen))
	}
	if atLimit > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d pdf picture(s) holding an Exif, XMP or IPTC block were not examined: container nesting limit (%d) reached",
			atLimit, embedded.MaxDepth))
	}
	return out, notes
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"

	"github.com/awslabs/ferret-scan/v2/internal/embedded"
	meta_extract_officelib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-officelib"
)

// #1197: a picture stored in a PDF image XObject is handed to the image reader as an embedded part.

// walk returns "name kind" for every image XObject findPictures returns, in its order.
func walk(t *testing.T, pdf []byte) []string {
	t.Helper()
	found, err := findPictures(context.Background(), pdf)
	if err != nil {
		t.Fatalf("findPictures: %v", err)
	}
	var out []string
	for _, p := range found {
		kind := "jpeg"
		if p.kind != pictureJPEG {
			kind = "other"
		}
		out = append(out, p.name+" "+kind)
	}
	return out
}

func TestFindPicturesReadsTheDCTStreamOfInPDF(t *testing.T) {
	found, err := findPictures(context.Background(), inPDF())
	if err != nil {
		t.Fatalf("findPictures: %v", err)
	}
	if len(found) != 1 || found[0].name != "page1-Im1.jpg" || found[0].kind != pictureJPEG {
		t.Fatalf("found %+v, want one JPEG named page1-Im1.jpg", found)
	}
	if !bytes.Equal(found[0].raw, photo()) {
		t.Errorf("the stream bytes are not the JPEG file: %d bytes, want %d", len(found[0].raw), len(photo()))
	}
}

func TestPictureNamesComeFromPagesAndResources(t *testing.T) {
	d := &pdfDoc{}
	a := d.add(imageObject("/DCTDecode", photo()))
	b := d.add(imageObject("/DCTDecode", testJPEG))
	inner := d.add(imageObject("/DCTDecode", jpegWith(exifAPP1("A"))))
	form := d.add(formObject(map[string]int{"Im0": inner}))
	odd := d.add(imageObject("/DCTDecode", testJPEG))
	clash := d.add(imageObject("/DCTDecode", testJPEG))
	pdf := d.build(
		// Two pages call different pictures Im1; page 2 draws page 1's picture again as X9.
		pdfPage{xobjects: map[string]int{"Im1": a}},
		pdfPage{xobjects: map[string]int{"Im1": b, "X9": a, "Fm1": form}},
		// A name with bytes a file name must not carry, and one that sanitizes to the same name.
		pdfPage{xobjects: map[string]int{"Im#2F1": odd, "Im_1": clash}},
	)
	got := strings.Join(walk(t, pdf), ", ")
	want := "page1-Im1.jpg jpeg, page2-Fm1-Im0.jpg jpeg, page2-Im1.jpg jpeg, page3-Im_1.jpg jpeg, page3-Im_1-2.jpg jpeg"
	if got != want {
		t.Errorf("walk =\n  %s\nwant\n  %s", got, want)
	}
}

func TestSafePictureName(t *testing.T) {
	for in, want := range map[string]string{
		"Im1":                   "Im1",
		"Image-7.a_b":           "Image-7.a_b",
		"a/b\\c":                "a_b_c",
		"..":                    "..",
		"":                      "_",
		"x\x00y\nz":             "x_y_z",
		"é":                     "__",
		strings.Repeat("a", 70): strings.Repeat("a", maxPictureNameBytes),
	} {
		if got := safePictureName(in); got != want {
			t.Errorf("safePictureName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPicturesThisReaderDoesNotTakeAreNotRead(t *testing.T) {
	d := &pdfDoc{}
	second := d.add(imageObject("[/FlateDecode /DCTDecode]", deflate(photo())))
	jpx := d.add(imageObject("/JPXDecode", []byte("\x00\x00\x00\x0cjP  \r\n\x87\nExif\x00\x00")))
	raster := d.add(imageObject("/FlateDecode", deflate(make([]byte, 64))))
	notJPEG := d.add(imageObject("/DCTDecode", []byte("not a jpeg at all")))
	// The chain says the bytes are to be inflated first, so they are not the picture file even when
	// they start like one.
	mislabelled := d.add(imageObject("[/FlateDecode /DCTDecode]", photo()))
	inline := "q 8 0 0 8 0 0 cm BI /W 8 /H 8 /CS /G /BPC 8 /F /DCT ID " + string(photo()) + " EI Q\n"
	pdf := d.build(pdfPage{
		xobjects: map[string]int{"Ia": second, "Ib": jpx, "Ic": raster, "Id": notJPEG, "Ie": mislabelled},
		content:  inline,
	})
	got := strings.Join(walk(t, pdf), ", ")
	want := "page1-Ia.jpg other, page1-Ib.jpg other, page1-Ic.jpg other, page1-Id.jpg other, page1-Ie.jpg other"
	if got != want {
		t.Fatalf("walk = %s, want %s", got, want)
	}
	found, _ := findPictures(context.Background(), pdf)
	written, notes := materializePictures(found, officeLimits, newPictureBudget(nil), false, failWrite(t))
	if len(written) != 0 || len(notes) != 0 {
		t.Errorf("written=%v notes=%v; a picture of a kind this reader does not take is neither read nor noted", written, notes)
	}
}

// failWrite is a writer that must not be called.
func failWrite(t *testing.T) func([]byte) (string, error) {
	return func([]byte) (string, error) {
		t.Helper()
		t.Fatal("a picture was written")
		return "", nil
	}
}

// fakeWrite records each picture instead of writing a file.
type fakeWrite struct{ n int }

func (f *fakeWrite) write([]byte) (string, error) {
	f.n++
	return "picture" + strconv.Itoa(f.n), nil
}

// jpegs returns n JPEG pictures; every one holds an Exif block when withMeta is set.
func jpegs(n int, withMeta bool) []pdfPicture {
	out := make([]pdfPicture, n)
	for i := range out {
		raw := testJPEG
		if withMeta {
			raw = photo()
		}
		out[i] = pdfPicture{name: fmt.Sprintf("page%d-Im1.jpg", i+1), kind: pictureJPEG, raw: raw}
	}
	return out
}

func TestPictureCountLimitIsDisclosedOnlyForPicturesHoldingMetadata(t *testing.T) {
	lim := pictureLimits{count: 600, bytes: maxPictureBytes}
	for _, tc := range []struct {
		name     string
		withMeta bool
		notes    []string
	}{
		{"with Exif", true, []string{"400 pdf picture(s) holding an Exif, XMP or IPTC block beyond the 600-picture limit " +
			"were not examined (file holds 1000 pictures)"}},
		{"without metadata", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &fakeWrite{}
			written, notes := materializePictures(jpegs(1000, tc.withMeta), lim, newPictureBudget(nil), false, w.write)
			if len(written) != 600 || w.n != 600 {
				t.Errorf("written %d (writer called %d times), want 600", len(written), w.n)
			}
			if strings.Join(notes, "|") != strings.Join(tc.notes, "|") {
				t.Errorf("notes = %q, want %q", notes, tc.notes)
			}
		})
	}
}

func TestPictureSizeLimitIsDisclosedOnlyForPicturesHoldingMetadata(t *testing.T) {
	lim := pictureLimits{count: maxPictures, bytes: int64(len(photo())) - 1}
	found := []pdfPicture{
		{name: "page1-Im1.jpg", kind: pictureJPEG, raw: photo()},
		{name: "page1-Im2.jpg", kind: pictureJPEG, raw: append(append([]byte{}, testJPEG...), make([]byte, 400)...)},
		{name: "page1-Im3.jpg", kind: pictureJPEG, raw: testJPEG},
	}
	w := &fakeWrite{}
	written, notes := materializePictures(found, lim, newPictureBudget(nil), false, w.write)
	if len(written) != 1 || written[0].OriginalName != "page1-Im3.jpg" {
		t.Errorf("written = %+v, want only page1-Im3.jpg", written)
	}
	want := fmt.Sprintf(`pdf picture "page1-Im1.jpg" was not examined: it holds an Exif, XMP or IPTC block and is %d bytes, `+
		`over the %d-byte embedded cap`, len(photo()), lim.bytes)
	if len(notes) != 1 || notes[0] != want {
		t.Errorf("notes = %q, want [%q]", notes, want)
	}
}

func TestPictureBudgetsAreChargedAndDisclosed(t *testing.T) {
	t.Run("this PDF's own budget", func(t *testing.T) {
		b := newPictureBudget(nil)
		b.remaining = int64(len(photo()))
		w := &fakeWrite{}
		written, notes := materializePictures(jpegs(3, true), officeLimits, b, false, w.write)
		if len(written) != 1 || b.remaining != 0 {
			t.Errorf("written %d, remaining %d; want 1 and 0", len(written), b.remaining)
		}
		if len(notes) != 2 || !strings.Contains(notes[0], `"page2-Im1.jpg" was not examined`) ||
			!strings.Contains(notes[0], "total embedded extraction budget for this document") {
			t.Errorf("notes = %q", notes)
		}
	})
	t.Run("the top-level file's budget", func(t *testing.T) {
		traversal := embedded.NewBudget()
		if !traversal.Reserve(embedded.BudgetBytes - int64(len(photo()))) {
			t.Fatal("could not pre-spend the traversal budget")
		}
		w := &fakeWrite{}
		written, notes := materializePictures(jpegs(2, true), officeLimits, newPictureBudget(traversal), false, w.write)
		if len(written) != 1 || traversal.Remaining() != 0 {
			t.Errorf("written %d, traversal remaining %d; want 1 and 0", len(written), traversal.Remaining())
		}
		if len(notes) != 1 || !strings.Contains(notes[0], "for this file and everything nested inside it") {
			t.Errorf("notes = %q", notes)
		}
	})
	t.Run("a write that fails returns its reservation", func(t *testing.T) {
		traversal := embedded.NewBudget()
		b := newPictureBudget(traversal)
		_, notes := materializePictures(jpegs(1, true), officeLimits, b, false, func([]byte) (string, error) {
			return "", errors.New("disk full")
		})
		if b.remaining != embedded.BudgetBytes || traversal.Remaining() != embedded.BudgetBytes {
			t.Errorf("remaining %d, traversal %d; a picture not written must not stay charged",
				b.remaining, traversal.Remaining())
		}
		want := `pdf picture "page1-Im1.jpg" was not examined: it holds an Exif, XMP or IPTC block and could not be written for the image reader`
		if len(notes) != 1 || notes[0] != want {
			t.Errorf("notes = %q, want [%q]", notes, want)
		}
	})
}

func TestPictureNotesAreBounded(t *testing.T) {
	lim := pictureLimits{count: maxPictures, bytes: 10}
	_, notes := materializePictures(jpegs(20, true), lim, newPictureBudget(nil), false, failWrite(t))
	if len(notes) != maxPictureNotes+1 {
		t.Fatalf("%d notes, want %d named and one count", len(notes), maxPictureNotes+1)
	}
	if want := "and 12 more pdf picture(s) holding an Exif, XMP or IPTC block were not examined"; notes[maxPictureNotes] != want {
		t.Errorf("last note = %q, want %q", notes[maxPictureNotes], want)
	}
}

func TestPicturesAtTheNestingLimitAreNotWritten(t *testing.T) {
	found := append(jpegs(2, true), jpegs(3, false)...)
	written, notes := materializePictures(found, officeLimits, newPictureBudget(nil), true, failWrite(t))
	want := "2 pdf picture(s) holding an Exif, XMP or IPTC block were not examined: container nesting limit (3) reached"
	if len(written) != 0 || len(notes) != 1 || notes[0] != want {
		t.Errorf("written=%v notes=%q, want none written and [%q]", written, notes, want)
	}
}

func TestAThousandSmallPicturesAreAllWrittenAndRemoved(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()) // os.CreateTemp on Unix
	t.Setenv("TMP", os.Getenv("TMPDIR"))
	d := &pdfDoc{}
	var pages []pdfPage
	for i := 0; i < 1000; i++ {
		pages = append(pages, pdfPage{xobjects: map[string]int{"Im1": d.add(imageObject("/DCTDecode", photo()))}})
	}
	path := filepath.Join(t.TempDir(), "thousand.pdf")
	if err := os.WriteFile(path, d.build(pages...), 0o600); err != nil {
		t.Fatal(err)
	}
	pictures, notes, err := ExtractPicturesForProcessing(context.Background(), path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pictures) != 1000 || len(notes) != 0 {
		t.Fatalf("%d pictures, notes %q; want 1000 under the %d-picture limit and no note", len(pictures), notes, maxPictures)
	}
	if pictures[999].OriginalName != "page1000-Im1.jpg" {
		t.Errorf("last picture %q", pictures[999].OriginalName)
	}
	for _, p := range pictures[:3] {
		if b, err := os.ReadFile(p.TempFilePath); err != nil || !bytes.Equal(b, photo()) {
			t.Errorf("%s: %v, %d bytes", p.OriginalName, err, len(b))
		}
	}
	CleanupPictures(pictures)
	for _, p := range pictures {
		if _, err := os.Stat(p.TempFilePath); !os.IsNotExist(err) {
			t.Fatalf("%s was not removed: %v", p.TempFilePath, err)
		}
	}
}

func TestAFileTheParserCannotWalkIsNotedOnlyWhenItHoldsMetadata(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name  string
		data  []byte
		notes []string
	}{
		{"holds an Exif block", append([]byte("%PDF-1.4\ngarbage "), photo()...), []string{noteUnreadablePDF}},
		{"holds an Exif signature without a marker", []byte("%PDF-1.4\ngarbage Exif\x00\x00 more"), nil},
		{"holds nothing", []byte("%PDF-1.4\ngarbage"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".pdf")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			pictures, notes, err := ExtractPicturesForProcessing(context.Background(), path, nil, false)
			if err != nil || len(pictures) != 0 || strings.Join(notes, "|") != strings.Join(tc.notes, "|") {
				t.Errorf("pictures=%v notes=%q err=%v; want notes %q", pictures, notes, err, tc.notes)
			}
		})
	}
}

func TestACancelledWalkReadsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if found, err := findPictures(ctx, inPDF()); err == nil || len(found) != 0 {
		t.Errorf("found %d pictures, err %v; a cancelled walk must stop", len(found), err)
	}
}

// countdownCtx reports itself cancelled once Err has been asked more than after times (after 0:
// never), and counts the questions.
type countdownCtx struct {
	context.Context
	calls, after int64
}

func (c *countdownCtx) Err() error {
	if n := atomic.AddInt64(&c.calls, 1); c.after > 0 && n > c.after {
		return context.Canceled
	}
	return nil
}

// TestAWalkCancelledAfterTheParseStopsWithAnError: a deadline that passes once the parser has read the
// file but before the pages are walked must end the walk with an error, which the caller turns into
// the "could not be read" note. Without the check between pages, every page's lookup fails on the
// context, the loop moves on, and the walk returns no picture and no error: a silent miss.
func TestAWalkCancelledAfterTheParseStopsWithAnError(t *testing.T) {
	data := inPDF()
	parse := &countdownCtx{Context: context.Background()}
	if _, err := api.ReadContext(parse, bytes.NewReader(data), model.NewStatelessConfiguration()); err != nil {
		t.Fatal(err)
	}
	ctx := &countdownCtx{Context: context.Background(), after: parse.calls}
	found, err := findPictures(ctx, data)
	if !errors.Is(err, context.Canceled) || len(found) != 0 {
		t.Errorf("found %d pictures, err %v; want the cancellation", len(found), err)
	}
}

var safeName = regexp.MustCompile(`^page[0-9]+(-[A-Za-z0-9._-]+)+\.jpg$`)

// FuzzPDFPictures drives the walk, the metadata test and the limits over arbitrary bytes. Seeds are
// the fixtures above, whole and cut.
func FuzzPDFPictures(f *testing.F) {
	d := &pdfDoc{}
	a := d.add(imageObject("/DCTDecode", photo()))
	form := d.add(formObject(map[string]int{"Im0": d.add(imageObject("/DCTDecode", jpegWith(exifAPP1("A"))))}))
	second := d.add(imageObject("[/FlateDecode /DCTDecode]", deflate(photo())))
	jpx := d.add(imageObject("/JPXDecode", []byte("\x00\x00\x00\x0cjP  \r\n\x87\n")))
	several := d.build(pdfPage{xobjects: map[string]int{"Im1": a, "Fm1": form}},
		pdfPage{xobjects: map[string]int{"Im#2F1": second, "Ij": jpx, "X9": a}})
	for _, seed := range [][]byte{inPDF(), several, inPDF()[:len(inPDF())/2], several[:len(several)-40],
		[]byte("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF")} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		found, err := findPictures(ctx, b)
		if err != nil {
			_ = bytesHoldReadableMetadata(b)
			return
		}
		names := map[string]bool{}
		for _, p := range found {
			if !safeName.MatchString(p.name) || names[p.name] {
				t.Fatalf("picture name %q", p.name)
			}
			names[p.name] = true
			if p.kind == pictureJPEG && !embedded.IsJPEG(p.raw) {
				t.Fatalf("%s is read as a JPEG and its bytes do not start with one", p.name)
			}
		}
		w := &fakeWrite{}
		written, notes := materializePictures(found, pictureLimits{count: 2, bytes: 1 << 12}, newPictureBudget(nil), false, w.write)
		if len(written) > 2 || len(notes) > maxPictureNotes+2 {
			t.Fatalf("%d written, %d notes", len(written), len(notes))
		}
	})
}

// TestPictureLimitsAreTheOfficeReaders pins the two limits to the Office reader's, as #1197 asks
// ("under the budgets the Office reader uses"): the per-part size from its exported constant, the
// part count from what its own disclosure says when a package holds one part too many.
func TestPictureLimitsAreTheOfficeReaders(t *testing.T) {
	if maxPictureBytes != meta_extract_officelib.MaxEmbeddedMediaSize {
		t.Errorf("maxPictureBytes = %d, the Office reader's MaxEmbeddedMediaSize = %d",
			maxPictureBytes, meta_extract_officelib.MaxEmbeddedMediaSize)
	}
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TMP", os.Getenv("TMPDIR"))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i <= maxPictures; i++ {
		if _, err := zw.Create(fmt.Sprintf("word/media/image%d.bin", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "parts.docx")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	media, notes, err := meta_extract_officelib.ExtractEmbeddedMediaForProcessing(path, nil)
	meta_extract_officelib.CleanupEmbeddedMedia(media)
	if err != nil {
		t.Fatal(err)
	}
	limit := regexp.MustCompile(`beyond the (\d+)-part limit`)
	for _, n := range notes {
		if m := limit.FindStringSubmatch(n); m != nil {
			if m[1] != strconv.Itoa(maxPictures) {
				t.Errorf("the Office reader's part limit is %s, maxPictures = %d", m[1], maxPictures)
			}
			return
		}
	}
	t.Errorf("no part-limit note for %d parts: %q", maxPictures+1, notes)
}

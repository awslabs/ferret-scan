// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// The decision to skip a part, and the check after rewriting one, ask the scan's own reader as well
// as the part's bytes (#1251, partview.go). These tests pin the cases the end-to-end matrix in
// storedform_matrix_test.go cannot produce on demand: a reader that fails, a redactor that returns a
// value in another form, and the cost of asking.

// withReader replaces the scan's reader for one test.
func withReader(t *testing.T, read func(string) (*preprocessors.ProcessedContent, error)) {
	t.Helper()
	saved := readAsScanned
	readAsScanned = read
	t.Cleanup(func() { readAsScanned = saved })
}

// TestAPartTheScansReaderCannotJudgeRefusesTheContainer: when the reader cannot read the document
// back, a part whose bytes hold no reported value is not skipped on that account. The container is
// refused, so a copy is never written with a part nobody could judge.
func TestAPartTheScansReaderCannotJudgeRefusesTheContainer(t *testing.T) {
	dir := t.TempDir()
	in := writeOuter(t, dir, "outer.docx", map[string][]byte{
		"word/media/image1.png": []byte("picture bytes holding nothing that was reported"),
	})
	withReader(t, func(string) (*preprocessors.ProcessedContent, error) {
		return nil, errors.New("reader unavailable")
	})
	or := NewOfficeRedactor(nil, nil)
	fd := &fakeDispatcher{out: []byte("unused")}
	or.SetEmbeddedRedactor(fd)

	out := filepath.Join(dir, "out.docx")
	_, err := or.RedactDocument(in, out, embMatches(), redactors.RedactionFormatPreserving)
	if err == nil {
		t.Fatal("the scan's reader failed, so nothing could say whether the picture holds a reported value, " +
			"and the container was written anyway")
	}
	if !strings.Contains(err.Error(), "word/media/image1.png") || !strings.Contains(err.Error(), errNoScannerView.Error()) {
		t.Errorf("the refusal should name the part and say the reader could not read it back: %v", err)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Error("a file was written although a part could not be judged")
	}
	if len(fd.calls) != 0 {
		t.Errorf("a part nobody could judge was dispatched: %v", fd.calls)
	}
}

// TestAValueStillReadFromARewrittenPartRefusesTheContainer: the check after redaction asks the
// reader too. A redactor that hands back the value in another form (here UTF-16LE text, which the
// plain-text reader decodes) passes the byte check, and must not pass this one.
func TestAValueStillReadFromARewrittenPartRefusesTheContainer(t *testing.T) {
	dir := t.TempDir()
	in := writeOuter(t, dir, "outer.docx", map[string][]byte{
		"word/embeddings/note.txt": []byte("Contact SSN " + embSSN),
	})
	wide := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune("Contact SSN " + embSSN)) {
		wide = append(wide, byte(u), byte(u>>8))
	}
	or := NewOfficeRedactor(nil, nil)
	or.SetEmbeddedRedactor(&fakeDispatcher{out: wide})

	out := filepath.Join(dir, "out.docx")
	_, err := or.RedactDocument(in, out, embMatches(), redactors.RedactionFormatPreserving)
	if err == nil {
		t.Fatal("the redacted part still holds the value as UTF-16LE text, which the scan reads back, " +
			"and the container was written")
	}
	if !strings.Contains(err.Error(), "still read from it after redaction") {
		t.Errorf("the refusal should say the value is still read from the part: %v", err)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Error("a file was written although a rewritten part still yields the value")
	}
}

// TestTheScansReaderIsAskedOnlyWhenThePartsBytesLeaveTheQuestionOpen pins the cost: no read when
// nothing is reported, none when every part's bytes already hold a value, and one read of the
// container however many parts need it.
func TestTheScansReaderIsAskedOnlyWhenThePartsBytesLeaveTheQuestionOpen(t *testing.T) {
	cases := []struct {
		name   string
		extras map[string][]byte
		want   int
	}{
		{"every part's bytes hold the value", map[string][]byte{
			"word/media/image1.png":    []byte("EXIF " + embSSN),
			"word/embeddings/note.txt": []byte("note " + embSSN),
		}, 0},
		{"two parts need the reader", map[string][]byte{
			"word/media/image1.png": []byte("picture one"),
			"word/media/image2.png": []byte("picture two"),
		}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			in := writeOuter(t, dir, "outer.docx", tc.extras)
			calls := 0
			withReader(t, func(path string) (*preprocessors.ProcessedContent, error) {
				if path == in { // the container read, not the check of a rewritten part
					calls++
				}
				return &preprocessors.ProcessedContent{Success: true}, nil
			})
			or := NewOfficeRedactor(nil, nil)
			or.SetEmbeddedRedactor(&fakeDispatcher{out: []byte("rewritten")})
			if _, err := or.RedactDocument(in, filepath.Join(dir, "out.docx"), embMatches(), redactors.RedactionFormatPreserving); err != nil {
				t.Fatalf("RedactDocument: %v", err)
			}
			if calls != tc.want {
				t.Errorf("the container was read %d time(s), want %d", calls, tc.want)
			}
		})
	}

	t.Run("nothing reported", func(t *testing.T) {
		dir := t.TempDir()
		in := writeOuter(t, dir, "outer.docx", map[string][]byte{"word/media/image1.png": []byte("picture")})
		calls := 0
		withReader(t, func(string) (*preprocessors.ProcessedContent, error) {
			calls++ // any read at all
			return &preprocessors.ProcessedContent{Success: true}, nil
		})
		or := NewOfficeRedactor(nil, nil)
		or.SetEmbeddedRedactor(&fakeDispatcher{out: []byte("rewritten")})
		if _, err := or.RedactDocument(in, filepath.Join(dir, "out.docx"), nil, redactors.RedactionFormatPreserving); err != nil {
			t.Fatalf("RedactDocument: %v", err)
		}
		if calls != 0 {
			t.Errorf("the reader was asked %d time(s) for a document with nothing reported", calls)
		}
	})
}

// TestAPartIsRewrittenWhenOnlyTheScansTextOfItHoldsTheValue is the decision itself, with a reader
// standing in for the scan's: the part's bytes hold nothing, the reader's text of it does, so the
// part is dispatched; its neighbour, of which the reader says nothing, is skipped.
func TestAPartIsRewrittenWhenOnlyTheScansTextOfItHoldsTheValue(t *testing.T) {
	dir := t.TempDir()
	in := writeOuter(t, dir, "outer.docx", map[string][]byte{
		"word/media/image1.jpg": []byte("binary picture, position stored as fractions"),
		"word/media/image2.jpg": []byte("an unrelated picture"),
	})
	withReader(t, func(path string) (*preprocessors.ProcessedContent, error) {
		label := preprocessors.NewRouterIntegrationHelper().CreateEmbeddedMediaPath(path, "image1.jpg")
		return &preprocessors.ProcessedContent{Success: true, Sections: []preprocessors.ContentSection{
			{SourceFile: path, Text: "Container body text."},
			{SourceFile: label, Text: "Comment: SSN " + embSSN},
		}}, nil
	})
	or := NewOfficeRedactor(nil, nil)
	fd := &fakeDispatcher{out: []byte("rewritten picture")}
	or.SetEmbeddedRedactor(fd)
	if _, err := or.RedactDocument(in, filepath.Join(dir, "out.docx"), embMatches(), redactors.RedactionFormatPreserving); err != nil {
		t.Fatalf("RedactDocument: %v", err)
	}
	if len(fd.calls) != 1 || fd.calls[0] != "word/media/image1.jpg" {
		t.Errorf("dispatched %v, want only word/media/image1.jpg: the scan's text of it holds the value and of "+
			"image2 it holds nothing", fd.calls)
	}
}

// TestTextOfAPartJoinsBothLabelsTheReaderUses: the base-name label, the full-name one, and two parts
// that share a base name each getting the text of both.
func TestTextOfAPartJoinsBothLabelsTheReaderUses(t *testing.T) {
	h := preprocessors.NewRouterIntegrationHelper()
	v := &scannerPartView{container: "/x/outer.docx", byLabel: map[string][]string{
		h.CreateEmbeddedMediaPath("/x/outer.docx", "image1.png"):            {"from the base-name label"},
		h.CreateEmbeddedMediaPath("/x/outer.docx", "word/media/image1.png"): {"from the full-name label"},
	}}
	got := v.textOf("word/media/image1.png")
	if !strings.Contains(got, "base-name") || !strings.Contains(got, "full-name") {
		t.Errorf("textOf = %q, want the text of both labels", got)
	}
	if other := v.textOf("word/embeddings/image1.png"); !strings.Contains(other, "base-name") {
		t.Errorf("a part sharing the base name should get its label's text, got %q", other)
	}
	if none := v.textOf("word/media/image9.png"); none != "" {
		t.Errorf("a part the reader said nothing about should have no text, got %q", none)
	}
}

// TestTheCheckAfterRedactionThatCannotRunRefusesTheContainer: the check after redaction writes the
// redacted bytes to a temporary file for the scan's reader. When no temporary directory can be made,
// nothing was checked, so the container is refused, with the reason, rather than written.
func TestTheCheckAfterRedactionThatCannotRunRefusesTheContainer(t *testing.T) {
	dir := t.TempDir()
	in := writeOuter(t, dir, "outer.docx", map[string][]byte{
		"word/embeddings/note.txt": []byte("Contact SSN " + embSSN),
	})
	out := filepath.Join(dir, "out.docx")
	or := NewOfficeRedactor(nil, nil)
	fd := &fakeDispatcher{out: []byte("Contact SSN [REDACTED]")}
	or.SetEmbeddedRedactor(fd)

	// Every name os.TempDir reads (TMPDIR on Unix and macOS, TMP then TEMP on Windows) points at a
	// directory that does not exist. Nothing else in this redaction writes a temporary file: the part's
	// bytes hold the value, so the container is not read back before redaction, and the stand-in
	// redactor works in memory.
	missing := filepath.Join(dir, "no-such-dir")
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, missing)
	}
	if d, err := os.MkdirTemp("", "probe-*"); err == nil {
		_ = os.RemoveAll(d)
		t.Fatalf("a temporary directory can still be made (%s), so this test cannot stop the check from running", d)
	}

	_, err := or.RedactDocument(in, out, embMatches(), redactors.RedactionFormatPreserving)
	if err == nil {
		t.Fatal("the check after redaction could not run, and the container was written anyway")
	}
	if !strings.Contains(err.Error(), "word/embeddings/note.txt") || !strings.Contains(err.Error(), errNoRewrittenView.Error()) {
		t.Errorf("the refusal should name the part and say its redacted bytes could not be read back: %v", err)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Error("a file was written although the rewritten part was never checked")
	}
	if len(fd.calls) != 1 {
		t.Errorf("the part should have been dispatched once (its bytes hold the value), got %v", fd.calls)
	}
}

// TestARewrittenPartTheReaderCannotReadBackRefusesTheContainer: a rewritten part the scan's reader
// cannot read back is refused, as a part is before redaction when the container cannot be read back.
// The stand-in redactor writes text in place of the picture, which the image reader does not open. The
// control is the same document with a picture written back as a picture: it is written.
func TestARewrittenPartTheReaderCannotReadBackRefusesTheContainer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outFor  func(string) []byte
		refused bool
	}{
		{"text in place of a picture", func(string) []byte { return []byte("clean") }, true},
		{"control: a picture written back as a picture", rewrittenAsItsOwnType, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			in := writeOuter(t, dir, "outer.docx", map[string][]byte{
				"word/media/image1.jpg": []byte("EXIF holding " + embSSN),
			})
			out := filepath.Join(dir, "out.docx")
			or := NewOfficeRedactor(nil, nil)
			or.SetEmbeddedRedactor(&fakeDispatcher{outFor: tc.outFor})
			_, err := or.RedactDocument(in, out, embMatches(), redactors.RedactionFormatPreserving)
			_, statErr := os.Stat(out)
			if !tc.refused {
				if err != nil || statErr != nil {
					t.Fatalf("a picture rewritten as a picture should be written: err=%v, stat=%v", err, statErr)
				}
				return
			}
			if err == nil {
				t.Fatal("the scan's reader cannot read the rewritten picture back, and the container was written")
			}
			if !strings.Contains(err.Error(), "word/media/image1.jpg") || !strings.Contains(err.Error(), errNoRewrittenView.Error()) {
				t.Errorf("the refusal should name the part and say its redacted bytes could not be read back: %v", err)
			}
			if statErr == nil {
				t.Error("a file was written although the rewritten part could not be read back")
			}
		})
	}
}

// rewrittenAsItsOwnType is what a stand-in redactor hands back for a part: a 1 x 1 picture for a
// picture, which the image reader opens as a real redactor's output, and text for anything else.
func rewrittenAsItsOwnType(partName string) []byte {
	pictureOnce.Do(func() {
		img := image.NewGray(image.Rect(0, 0, 1, 1))
		img.Set(0, 0, color.Gray{Y: 0x80})
		var j, p bytes.Buffer
		if err := jpeg.Encode(&j, img, nil); err != nil {
			panic(err)
		}
		if err := png.Encode(&p, img); err != nil {
			panic(err)
		}
		pictureJPEG, picturePNG = j.Bytes(), p.Bytes()
	})
	switch strings.ToLower(filepath.Ext(partName)) {
	case ".jpg", ".jpeg":
		return pictureJPEG
	case ".png":
		return picturePNG
	}
	return []byte("clean")
}

var (
	pictureOnce             sync.Once
	pictureJPEG, picturePNG []byte
)

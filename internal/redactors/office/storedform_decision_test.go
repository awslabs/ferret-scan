// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package office

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

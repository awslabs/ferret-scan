// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// covJPEGWithEXIF builds a JPEG whose only content is an Exif APP1 segment holding Make and Model.
func covJPEGWithEXIF(make_, model string) []byte {
	le := binary.LittleEndian
	ascii := func(s string) []byte { return append([]byte(s), 0) }
	mk, md := ascii(make_), ascii(model)

	const ifdOff = 8
	dataOff := uint32(ifdOff + 2 + 2*12 + 4)
	entry := func(tag uint16, val []byte, off uint32) []byte {
		e := make([]byte, 12)
		le.PutUint16(e[0:], tag)
		le.PutUint16(e[2:], 2) // ASCII
		le.PutUint32(e[4:], uint32(len(val)))
		le.PutUint32(e[8:], off)
		return e
	}
	tiff := []byte{'I', 'I', 0x2a, 0, ifdOff, 0, 0, 0, 2, 0}
	tiff = append(tiff, entry(0x010F, mk, dataOff)...)
	tiff = append(tiff, entry(0x0110, md, dataOff+uint32(len(mk)))...)
	tiff = append(tiff, 0, 0, 0, 0) // no next IFD
	tiff = append(tiff, mk...)
	tiff = append(tiff, md...)

	payload := append([]byte("Exif\x00\x00"), tiff...)
	app1 := []byte{0xFF, 0xE1, byte((len(payload) + 2) >> 8), byte(len(payload) + 2)}
	return append(append([]byte{0xFF, 0xD8}, append(app1, payload...)...), 0xFF, 0xD9)
}

var covPNGSignature = []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}

func TestCovImagePreprocessorBasics(t *testing.T) {
	imp := NewImageMetadataPreprocessor()
	if imp.GetName() != "image_metadata" {
		t.Errorf("GetName = %q", imp.GetName())
	}
	for p, want := range map[string]bool{"a.JPG": true, "a.png": true, "a.webp": true, "a.pdf": false} {
		if imp.CanProcess(p) != want {
			t.Errorf("CanProcess(%q) = %v", p, !want)
		}
	}
	if len(imp.GetSupportedExtensions()) != 11 {
		t.Errorf("extensions = %v", imp.GetSupportedExtensions())
	}
}

func TestCovImagePreprocessorProcess(t *testing.T) {
	var log bytes.Buffer
	imp := NewImageMetadataPreprocessor()
	imp.SetObserver(debugObserver(&log))

	t.Run("jpeg with EXIF", func(t *testing.T) {
		got, err := imp.Process(covFile(t, "photo.jpg", covJPEGWithEXIF("Acme Cameras", "Model X1")))
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		for _, want := range []string{`Make: "Acme Cameras"`, `Model: "Model X1"`} {
			if !strings.Contains(got.Text, want) {
				t.Errorf("text lacks %q:\n%s", want, got.Text)
			}
		}
		if got.ProcessorType != "image_metadata" || got.Format != "image_metadata" {
			t.Errorf("content = %+v", got)
		}
		if !strings.Contains(log.String(), "Camera info present (Make + Model): [HIDDEN]") ||
			strings.Contains(log.String(), "Acme Cameras") {
			t.Errorf("log = %q", log.String())
		}
	})

	t.Run("png without EXIF gets minimal metadata", func(t *testing.T) {
		png := append(append([]byte{}, covPNGSignature...), make([]byte, 24)...)
		got, err := imp.Process(covFile(t, "plain.png", png))
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if !strings.Contains(got.Text, "FileExtension: PNG") || !strings.Contains(got.Text, "MetadataNote: No EXIF data") {
			t.Errorf("text = %q", got.Text)
		}
	})

	t.Run("empty image is an error", func(t *testing.T) {
		var got *ProcessedContent
		var err error
		captureLogOutput(t, func() { got, err = imp.Process(covFile(t, "empty.jpg", nil)) })
		if err == nil || got.Success || got.ProcessorType != "image_metadata" {
			t.Errorf("got=%+v err=%v", got, err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		var got *ProcessedContent
		var err error
		captureLogOutput(t, func() { got, err = imp.Process(filepath.Join(t.TempDir(), "gone.jpg")) })
		var mpe *MediaProcessingError
		if !errors.As(err, &mpe) || mpe.GetErrorType() != ErrorTypeFileSize || got.Success {
			t.Errorf("got=%+v err=%v", got, err)
		}
	})
}

func TestCovImageFallbackDecisions(t *testing.T) {
	imp := NewImageMetadataPreprocessor()
	// A text file named .jpg: the extractor rejects it and the fallback does not paper over that.
	var err error
	captureLogOutput(t, func() {
		_, err = imp.extractImageMetadataWithFallback(covFile(t, "fake.jpg", []byte("this is not an image at all")))
	})
	if err == nil {
		t.Error("a text file named .jpg must not yield metadata")
	}
	// A real image header with no EXIF is recovered as minimal metadata.
	m, err := imp.extractImageMetadataWithFallback(covFile(t, "ok.png", append(append([]byte{}, covPNGSignature...), make([]byte, 24)...)))
	if err != nil || m.Tags["FileExtension"] != "PNG" {
		t.Errorf("m=%+v err=%v", m, err)
	}
	// Nothing at the path: the extractor's open error is returned.
	if _, err := imp.extractImageMetadataWithFallback(filepath.Join(t.TempDir(), "gone.jpg")); err == nil {
		t.Error("a missing file must fail")
	}
}

func TestCovIsValidImageFormat(t *testing.T) {
	imp := NewImageMetadataPreprocessor()
	cases := []struct {
		name string
		head []byte
		want bool
	}{
		{"jpeg", []byte{0xFF, 0xD8, 0xFF, 0xE0}, true},
		{"png", append(append([]byte{}, covPNGSignature...), 0, 0), true},
		{"gif", []byte("GIF89a"), true},
		{"bmp", []byte("BM\x00\x00"), true},
		{"tiff little endian", []byte{0x49, 0x49, 0x2A, 0x00}, true},
		{"tiff big endian", []byte{0x4D, 0x4D, 0x00, 0x2A}, true},
		{"webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), true},
		{"riff but not webp", []byte("RIFF\x00\x00\x00\x00WAVEfmt "), false},
		{"text", []byte("hello world, not an image"), false},
		{"one byte", []byte{0xFF}, false},
		{"png signature cut short", covPNGSignature[:5], false},
	}
	for _, c := range cases {
		if got := imp.isValidImageFormat(covFile(t, "f.bin", c.head)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if imp.isValidImageFormat(filepath.Join(t.TempDir(), "gone")) {
		t.Error("a missing file is not a valid image")
	}
	if imp.isValidImageFormat(covFile(t, "empty", nil)) {
		t.Error("an empty file is not a valid image")
	}
}

func TestCovImageErrorClassificationAndContext(t *testing.T) {
	imp := NewImageMetadataPreprocessor()
	cases := []struct {
		msg  string
		want ErrorType
	}{
		{"image is corrupted", ErrorTypeFileCorrupted},
		{"invalid image header", ErrorTypeFileCorrupted},
		{"unsupported image format", ErrorTypeUnsupportedFormat},
		{"no EXIF data found", ErrorTypeExtractionFailed},
		{"no such file", ErrorTypeFileAccess},
		{"anything else", ErrorTypeUnknown},
	}
	for _, tc := range cases {
		if got := imp.classifyImageError(errors.New(tc.msg)); got != tc.want {
			t.Errorf("classifyImageError(%q) = %q, want %q", tc.msg, got, tc.want)
		}
	}
	if imp.classifyImageError(nil) != ErrorTypeUnknown {
		t.Error("nil classifies as unknown")
	}

	ctxCases := []struct {
		typ     ErrorType
		msg     string
		wantSug string
	}{
		{ErrorTypeFileCorrupted, "m", "corrupted or truncated"},
		{ErrorTypeUnsupportedFormat, "m", "Image format .png may not support EXIF"},
		{ErrorTypeExtractionFailed, "no exif data found", "no EXIF metadata (this is normal"},
		{ErrorTypeExtractionFailed, "other", "non-standard metadata"},
		{ErrorTypeFileSize, "m", "too large"},
		{ErrorTypeTimeout, "m", ""},
	}
	for _, tc := range ctxCases {
		e := NewMediaProcessingError("/d/a.PNG", "image", tc.typ, tc.msg, nil)
		imp.addImageErrorContext(e, "/d/a.PNG")
		if e.GetContext()["file_extension"] != ".png" {
			t.Errorf("%q: file_extension = %v", tc.typ, e.GetContext()["file_extension"])
		}
		sug, _ := e.GetContext()["suggestion"].(string)
		if tc.wantSug == "" && sug != "" || !strings.Contains(sug, tc.wantSug) {
			t.Errorf("%q/%q: suggestion = %q, want %q", tc.typ, tc.msg, sug, tc.wantSug)
		}
	}
}

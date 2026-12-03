// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	audiolib "github.com/awslabs/ferret-scan/v2/internal/preprocessors/meta-extractors/meta-extract-audiolib"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/coverage"
)

// Fixtures in this file are built from bytes in the test and written under t.TempDir().

func covFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func covSynch(n int) []byte {
	return []byte{byte(n >> 21 & 0x7f), byte(n >> 14 & 0x7f), byte(n >> 7 & 0x7f), byte(n & 0x7f)}
}

// covMP3 builds an ID3v2.3 tag with a title and an artist plus audio padding.
func covMP3(title, artist string) []byte {
	frame := func(id, text string) []byte {
		data := append([]byte{0}, text...)
		f := append([]byte(id), 0, 0, 0, byte(len(data)), 0, 0)
		return append(f, data...)
	}
	body := append(frame("TIT2", title), frame("TPE1", artist)...)
	body = append(body, make([]byte, 16)...)
	out := append([]byte("ID3\x03\x00\x00"), covSynch(len(body))...)
	return append(append(out, body...), make([]byte, 64)...)
}

func covBox(typ string, payload ...[]byte) []byte {
	var body []byte
	for _, p := range payload {
		body = append(body, p...)
	}
	out := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint32(out, uint32(8+len(body)))
	copy(out[4:], typ)
	return append(out, body...)
}

func TestCovAudioPreprocessorBasics(t *testing.T) {
	amp := NewAudioMetadataPreprocessor()
	if amp.GetName() != "audio_metadata" {
		t.Errorf("GetName = %q", amp.GetName())
	}
	for path, want := range map[string]bool{"a.mp3": true, "a.FLAC": true, "a.wav": true, "a.m4a": true, "a.ogg": false, "a": false} {
		if got := amp.CanProcess(path); got != want {
			t.Errorf("CanProcess(%q) = %v, want %v", path, got, want)
		}
	}
	if exts := amp.GetSupportedExtensions(); len(exts) != 4 {
		t.Errorf("GetSupportedExtensions = %v", exts)
	}
}

func TestCovAudioPreprocessorProcess(t *testing.T) {
	var log bytes.Buffer
	amp := NewAudioMetadataPreprocessor()
	amp.SetObserver(debugObserver(&log))

	t.Run("tagged mp3", func(t *testing.T) {
		got, err := amp.Process(covFile(t, "song.mp3", covMP3("Example Title", "Example Artist")))
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if !strings.Contains(got.Text, "Example Title") || !strings.Contains(got.Text, "Example Artist") {
			t.Errorf("text = %q", got.Text)
		}
		if got.ProcessorType != "audio_metadata" || got.Format != "audio_metadata" || got.Filename != "song.mp3" {
			t.Errorf("content = %+v", got)
		}
		// The debug log names the structure but never the values (BSC4).
		if !strings.Contains(log.String(), "Successfully extracted audio metadata from MP3 file: song.mp3") {
			t.Errorf("log = %q", log.String())
		}
		if strings.Contains(log.String(), "Example Title") || strings.Contains(log.String(), "Example Artist") {
			t.Errorf("tag values leaked into the debug log: %q", log.String())
		}
		if !strings.Contains(log.String(), "[HIDDEN]") {
			t.Errorf("track info line missing: %q", log.String())
		}
	})

	t.Run("mp3 without tags falls back to minimal metadata", func(t *testing.T) {
		got, err := amp.Process(covFile(t, "bare.mp3", make([]byte, 400)))
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		for _, want := range []string{"FileExtension: MP3", "MetadataNote: No audio metadata tags available"} {
			if !strings.Contains(got.Text, want) {
				t.Errorf("text lacks %q:\n%s", want, got.Text)
			}
		}
	})

	t.Run("empty mp3 yields one of the two fallback outcomes", func(t *testing.T) {
		// Both tag probes fail on an empty file, but the seek error text is the OS's own: on Linux it
		// contains "invalid" and the fallback treats it as a hard error; on Windows it does not and the
		// fallback returns minimal metadata. The test pins the contract both outcomes share.
		var got *ProcessedContent
		var err error
		captureLogOutput(t, func() { got, err = amp.Process(covFile(t, "empty.mp3", nil)) })
		if got == nil || got.ProcessorType != "audio_metadata" {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if err != nil {
			if got.Success {
				t.Errorf("an error must come with an unsuccessful content: %+v", got)
			}
		} else if !got.Success || !strings.Contains(got.Text, "MetadataNote") {
			t.Errorf("a success must carry the minimal metadata: %+v", got)
		}
	})

	t.Run("unsupported extension is refused", func(t *testing.T) {
		var got *ProcessedContent
		var err error
		captureLogOutput(t, func() { got, err = amp.Process(covFile(t, "x.ogg", []byte("OggS"))) })
		var mpe *MediaProcessingError
		if !errors.As(err, &mpe) || mpe.GetErrorType() != ErrorTypeUnsupportedFormat {
			t.Fatalf("err = %v", err)
		}
		if got.Success || got.ProcessorType != "audio_metadata" {
			t.Errorf("content = %+v", got)
		}
		if !strings.Contains(err.Error(), "unsupported audio format: .ogg") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		var got *ProcessedContent
		var err error
		captureLogOutput(t, func() { got, err = amp.Process(filepath.Join(t.TempDir(), "gone.mp3")) })
		var mpe *MediaProcessingError
		if !errors.As(err, &mpe) || mpe.GetErrorType() != ErrorTypeFileSize || got.Success {
			t.Errorf("got=%+v err=%v", got, err)
		}
	})

	t.Run("an extraction warning is carried and classified as cut short", func(t *testing.T) {
		// fLaC, a STREAMINFO block, then a last VORBIS_COMMENT block declaring 100 bytes of which 4 exist.
		flac := append([]byte("fLaC"), 0x00, 0x00, 0x00, 34)
		flac = append(flac, make([]byte, 34)...)
		flac = append(flac, 0x84, 0, 0, 100, 1, 2, 3, 4)
		got, err := amp.Process(covFile(t, "cut.flac", flac))
		if err != nil || !got.Success {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if got.ExtractionWarning == "" || got.ExtractionCause != coverage.CauseCutShort {
			t.Errorf("warning=%q cause=%v", got.ExtractionWarning, got.ExtractionCause)
		}
	})
}

func TestCovAudioErrorClassificationAndContext(t *testing.T) {
	amp := NewAudioMetadataPreprocessor()
	cases := []struct {
		msg  string
		want ErrorType
	}{
		{"file is corrupted", ErrorTypeFileCorrupted},
		{"invalid audio stream", ErrorTypeFileCorrupted},
		{"unsupported audio format: .ogg", ErrorTypeUnsupportedFormat},
		{"unsupported format", ErrorTypeUnsupportedFormat},
		{"context deadline exceeded", ErrorTypeTimeout},
		{"read timeout", ErrorTypeTimeout},
		{"file too large", ErrorTypeFileSize},
		{"file size exceeds", ErrorTypeFileSize},
		{"tag extraction failed", ErrorTypeFormatCorrupted},
		{"no metadata present", ErrorTypeExtractionFailed},
		{"no tags", ErrorTypeExtractionFailed},
		{"no such file or directory", ErrorTypeFileAccess},
		{"anything else", ErrorTypeUnknown},
	}
	for _, tc := range cases {
		if got := amp.classifyAudioError(errors.New(tc.msg)); got != tc.want {
			t.Errorf("classifyAudioError(%q) = %q, want %q", tc.msg, got, tc.want)
		}
	}
	if amp.classifyAudioError(nil) != ErrorTypeUnknown {
		t.Error("nil error classifies as unknown")
	}

	ctxCases := []struct {
		typ     ErrorType
		msg     string
		wantSug string
	}{
		{ErrorTypeFileCorrupted, "m", "damaged headers"},
		{ErrorTypeUnsupportedFormat, "m", "Audio format .mp3 is not supported"},
		{ErrorTypeTimeout, "m", "timed out"},
		{ErrorTypeExtractionFailed, "no metadata here", "no metadata tags (this is normal"},
		{ErrorTypeExtractionFailed, "other", "non-standard tags"},
		{ErrorTypeFileSize, "m", "too large"},
		{ErrorTypeFormatCorrupted, "m", "corrupted metadata headers"},
		{ErrorTypeFileAccess, "m", ""},
	}
	for _, tc := range ctxCases {
		e := NewMediaProcessingError("/d/a.MP3", "audio", tc.typ, tc.msg, nil)
		amp.addAudioErrorContext(e, "/d/a.MP3")
		if e.GetContext()["file_extension"] != ".mp3" {
			t.Errorf("%q: file_extension = %v", tc.typ, e.GetContext()["file_extension"])
		}
		sug, _ := e.GetContext()["suggestion"].(string)
		if tc.wantSug == "" && sug != "" || !strings.Contains(sug, tc.wantSug) {
			t.Errorf("%q/%q: suggestion = %q, want it to contain %q", tc.typ, tc.msg, sug, tc.wantSug)
		}
	}
}

func TestCovAudioMinimalMetadataMimeTypes(t *testing.T) {
	amp := NewAudioMetadataPreprocessor()
	for ext, mime := range map[string]string{".mp3": "audio/mpeg", ".FLAC": "audio/flac", ".wav": "audio/wav", ".m4a": "audio/mp4", ".xyz": "audio/unknown"} {
		m, err := amp.createMinimalAudioMetadata("/d/track" + ext)
		if err != nil || m.MimeType != mime {
			t.Errorf("%s: mime=%q err=%v, want %q", ext, m.MimeType, err, mime)
		}
		if filepath.Base(m.Properties["FilePath"]) != "track"+ext {
			t.Errorf("%s: FilePath = %q", ext, m.Properties["FilePath"])
		}
	}
}

func TestCovAudioExtractFallbackReturnsHardErrors(t *testing.T) {
	amp := NewAudioMetadataPreprocessor()
	// A path that does not exist: the extractor's file-access error is returned, not papered over.
	_, err := amp.extractAudioMetadataWithFallback(context.Background(), filepath.Join(t.TempDir(), "gone.mp3"))
	var ape *audiolib.AudioProcessingError
	if !errors.As(err, &ape) || ape.ErrorType != "file_access" {
		t.Errorf("err = %v, want a file_access processing error", err)
	}
	// An unsupported extension is reported as such by the extractor, and the fallback keeps it.
	_, err = amp.extractAudioMetadataWithFallback(context.Background(), covFile(t, "a.ogg", []byte("x")))
	if !errors.As(err, &ape) || ape.ErrorType != "unsupported_format" {
		t.Errorf("err = %v, want an unsupported_format processing error", err)
	}
	// A cancelled context makes the extractor report a tag_extraction failure, which the fallback
	// answers with minimal file-level metadata instead of an error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m, err := amp.extractAudioMetadataWithFallback(ctx, covFile(t, "c.mp3", covMP3("T", "A")))
	if err != nil || m.Properties["MetadataNote"] == "" || m.Title != "" {
		t.Errorf("m=%+v err=%v", m, err)
	}
}

func TestCovVideoPreprocessor(t *testing.T) {
	vmp := NewVideoMetadataPreprocessor()
	if vmp.GetName() != "video_metadata" || !vmp.CanProcess("a.MOV") || vmp.CanProcess("a.mp3") {
		t.Error("name / CanProcess")
	}
	if len(vmp.GetSupportedExtensions()) != 5 {
		t.Errorf("extensions = %v", vmp.GetSupportedExtensions())
	}
	var log bytes.Buffer
	obs := debugObserver(&log)
	vmp.SetObserver(obs)
	vmp.SetRouter(&failingRouter{})
	if vmp.GetObserver() != obs || vmp.GetRouter() == nil {
		t.Error("SetObserver / SetRouter must reach the base")
	}

	ftyp := covBox("ftyp", []byte("mp42"), make([]byte, 4), []byte("mp42"))
	moov := covBox("moov", covBox("mvhd", make([]byte, 100)), covBox("udta", covBox("\xa9nam", []byte("\x00\x05\x00\x00Clip"))))
	good := append(append(ftyp, moov...), covBox("mdat", []byte("media"))...)

	got, err := vmp.Process(covFile(t, "clip.mp4", good))
	if err != nil || !got.Success {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if got.ProcessorType != "video_metadata" || got.Format != "video_metadata" || !strings.Contains(got.Text, "MimeType: video/mp4") {
		t.Errorf("content = %+v", got)
	}
	if !strings.Contains(log.String(), "File system info - Name: clip.mp4") {
		t.Errorf("log = %q", log.String())
	}

	t.Run("missing file", func(t *testing.T) {
		var res *ProcessedContent
		var perr error
		captureLogOutput(t, func() { res, perr = vmp.Process(filepath.Join(t.TempDir(), "gone.mp4")) })
		if perr == nil || res.Success || res.Format != "video_metadata" {
			t.Errorf("res=%+v err=%v", res, perr)
		}
	})
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package audiolib

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"
)

func covAtom(typ string, payload ...[]byte) []byte {
	var body []byte
	for _, p := range payload {
		body = append(body, p...)
	}
	out := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint32(out, uint32(8+len(body)))
	copy(out[4:], typ)
	return append(out, body...)
}

// covItunes builds an ilst item: <type> { data { 8-byte data header, text } }.
func covItunes(typ, text string) []byte {
	return covAtom(typ, covAtom("data", make([]byte, 8), []byte(text)))
}

func covM4A(moovChildren ...[]byte) []byte {
	ftyp := covAtom("ftyp", []byte("M4A "), make([]byte, 4), []byte("isom"))
	free := covAtom("free", make([]byte, 6))
	return append(append(ftyp, free...), covAtom("moov", moovChildren...)...)
}

// covMvhd builds a version-0 mvhd payload: creation, modification, timescale, duration, padding.
func covMvhd(creation, timescale, duration uint32) []byte {
	p := make([]byte, 100)
	binary.BigEndian.PutUint32(p[4:], creation)
	binary.BigEndian.PutUint32(p[12:], timescale)
	binary.BigEndian.PutUint32(p[16:], duration)
	return covAtom("mvhd", p)
}

func covOpen(t *testing.T, b []byte) *os.File {
	t.Helper()
	f, err := os.Open(covWrite(t, "x.bin", b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestCovM4AExtractITunesTags(t *testing.T) {
	ilst := covAtom("ilst",
		covItunes("\xa9nam", "Example Title"),
		covItunes("\xa9ART", "Example Artist"),
		covItunes("\xa9alb", "Example Album"),
		covItunes("\xa9day", "2018-06-01"),
		covItunes("\xa9gen", "Jazz"),
		covItunes("\xa9cmt", "reach me at jane.doe@example.com"),
		covItunes("\xa9wrt", "Example Composer"),
		covItunes("\xa9cpy", "(c) Example"),
		covItunes("aART", "Example Album Artist"),
		covItunes("\xa9grp", "Group"),
		covItunes("\xa9lyr", "la la la"),
		covItunes("\xa9too", "Encoder 1.0"),
		covItunes("\xa9enc", "Ripper"),
		covItunes("desc", "short description"),
		covItunes("ldes", "long description"),
		covItunes("----", "freeform"),
		covItunes("cprt", "Copyright from cprt"),
		covItunes("tvsh", "Show Name"),
		covItunes("\x01abc", "odd type"),
	)
	meta := covAtom("meta", make([]byte, 4), covAtom("hdlr", make([]byte, 24)), covAtom("free", make([]byte, 5)), ilst)
	udta := covAtom("udta", covAtom("date", []byte("2020-01-02")), covAtom("\xa9nam", []byte("legacy")), meta)
	trak := covAtom("trak", make([]byte, 40))
	// 1_000_000_000 seconds after 1904-01-01 is a creation time the extractor must convert to Unix time.
	creation := uint32(2082844800 + 1_500_000_000)
	file := covM4A(covMvhd(creation, 1000, 90_000), trak, udta)

	path := covWrite(t, "voice memo.m4a", file)
	m, err := (&M4AExtractor{}).ExtractMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.MimeType != "audio/mp4" || m.Codec != "AAC" || m.Filename != "voice memo.m4a" {
		t.Errorf("basics = %q %q %q", m.MimeType, m.Codec, m.Filename)
	}
	if m.Duration != 90*time.Second {
		t.Errorf("Duration = %v, want 90s", m.Duration)
	}
	if want := time.Unix(1_500_000_000, 0); !m.RecordingDate.Equal(want) {
		t.Errorf("RecordingDate = %v, want %v", m.RecordingDate, want)
	}
	scalar := map[string][2]string{
		"Title": {m.Title, "Example Title"}, "Artist": {m.Artist, "Example Artist"},
		"Album": {m.Album, "Example Album"}, "Genre": {m.Genre, "Jazz"},
		"Comment":  {m.Comment, "reach me at jane.doe@example.com"},
		"Composer": {m.Composer, "Example Composer"}, "Copyright": {m.Copyright, "(c) Example"},
		"AlbumArtist": {m.AlbumArtist, "Example Album Artist"},
	}
	for name, c := range scalar {
		if c[0] != c[1] {
			t.Errorf("%s = %q, want %q", name, c[0], c[1])
		}
	}
	if m.Year != 2018 {
		t.Errorf("Year = %d, want 2018", m.Year)
	}
	props := map[string]string{
		"Grouping": "Group", "Lyrics": "la la la", "EncodingTool": "Encoder 1.0", "EncodedBy": "Ripper",
		"Description": "short description", "LongDescription": "long description",
		"CustomField": "freeform", "tvsh": "Show Name", `\x01abc`: "odd type", "date": "2020-01-02",
	}
	for k, want := range props {
		if got := m.Properties[k]; got != want {
			t.Errorf("Properties[%q] = %q, want %q", k, got, want)
		}
	}
}

func TestCovM4AExtractFallsBackToTheFilenameForTheTitle(t *testing.T) {
	m, err := (&M4AExtractor{}).ExtractMetadata(covWrite(t, "Recording 7.m4a", covM4A(covMvhd(0, 0, 0))))
	if err != nil {
		t.Fatal(err)
	}
	if m.Title != "Recording 7" {
		t.Errorf("Title = %q, want the filename without extension", m.Title)
	}
	if m.Duration != 0 || !m.RecordingDate.IsZero() {
		t.Errorf("zero mvhd must not invent a duration or date: %v %v", m.Duration, m.RecordingDate)
	}
}

func TestCovM4AExtractErrors(t *testing.T) {
	e := &M4AExtractor{}
	if _, err := e.ExtractMetadata(t.TempDir() + "/gone.m4a"); err == nil {
		t.Error("missing file must fail")
	} else {
		var ape *AudioProcessingError
		if !errors.As(err, &ape) || ape.ErrorType != "file_access" {
			t.Errorf("err = %v", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := e.ExtractMetadataWithContext(ctx, covWrite(t, "c.m4a", covM4A(covMvhd(0, 1, 1))))
	var ape *AudioProcessingError
	if !errors.As(err, &ape) || ape.ErrorType != "tag_extraction" || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled err = %v", err)
	}

	// A truncated mvhd is reported as a container parse failure.
	bad := covM4A(covAtom("mvhd", make([]byte, 4)))
	if _, err := e.ExtractMetadata(covWrite(t, "bad.m4a", bad)); !errors.As(err, &ape) || ape.ErrorType != "tag_extraction" {
		t.Errorf("short mvhd err = %v", err)
	}
}

func TestCovM4AContainerBoxSizes(t *testing.T) {
	e := &M4AExtractor{}
	tests := []struct {
		name string
		file []byte
	}{
		{"zero size box", append(covAtom("ftyp", []byte("M4A ")), make([]byte, 8)...)},
		{"box smaller than its header", func() []byte {
			b := covAtom("free")
			binary.BigEndian.PutUint32(b, 4)
			return b
		}()},
		{"64-bit size too small", func() []byte {
			b := make([]byte, 16)
			binary.BigEndian.PutUint32(b, 1)
			copy(b[4:], "mdat")
			binary.BigEndian.PutUint64(b[8:], 10)
			return b
		}()},
		{"truncated header", []byte{0, 0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := e.parseM4AContainer(context.Background(), covOpen(t, tt.file), &AudioMetadata{}); err != nil {
				t.Errorf("err = %v, want a clean stop", err)
			}
		})
	}

	// A 64-bit-sized mdat is skipped by its adjusted size and the moov after it still parses.
	ext := make([]byte, 16, 16+4)
	binary.BigEndian.PutUint32(ext, 1)
	copy(ext[4:], "mdat")
	binary.BigEndian.PutUint64(ext[8:], 16+4)
	file := append(append(ext, 1, 2, 3, 4), covAtom("moov", covMvhd(0, 10, 50))...)
	m := &AudioMetadata{}
	if err := e.parseM4AContainer(context.Background(), covOpen(t, file), m); err != nil {
		t.Fatal(err)
	}
	if m.Duration != 5*time.Second {
		t.Errorf("Duration = %v, want 5s (moov after a 64-bit mdat)", m.Duration)
	}
}

func TestCovM4AParseHelpers(t *testing.T) {
	e := &M4AExtractor{}

	t.Run("parseInt", func(t *testing.T) {
		for in, want := range map[string]int{"": 0, "2021": 2021, "12ab": 12, "x9": 0, "007": 7} {
			if got := parseInt(in); got != want {
				t.Errorf("parseInt(%q) = %d, want %d", in, got, want)
			}
		}
	})

	t.Run("cleanBoxType", func(t *testing.T) {
		for in, want := range map[string]string{
			"\xa9nam": "Title", "\xa9ART": "Artist", "\xa9alb": "Album", "\xa9day": "Date",
			"\xa9gen": "Genre", "\xa9cmt": "Comment", "\xa9wrt": "Composer", "\xa9cpy": "Copyright",
			"\xa9too": "EncodingTool", "\xa9enc": "EncodedBy", "\xa9grp": "Grouping", "\xa9lyr": "Lyrics",
			"aART": "AlbumArtist", "----": "CustomField", "tvsh": "tvsh", "\x01ab\x7f": `\x01ab\x7f`,
		} {
			if got := e.cleanBoxType(in); got != want {
				t.Errorf("cleanBoxType(%q) = %q, want %q", in, got, want)
			}
		}
	})

	t.Run("readStringAtom", func(t *testing.T) {
		if got := e.readStringAtom(covOpen(t, []byte("\x00 hello\x01 wörld \n")), 18); got != "hello wörld" {
			t.Errorf("got %q", got)
		}
		f := covOpen(t, []byte("abc"))
		if e.readStringAtom(f, 0) != "" || e.readStringAtom(f, 1025) != "" {
			t.Error("size 0 and size over 1024 must return the empty string")
		}
		if e.readStringAtom(covOpen(t, nil), 4) != "" {
			t.Error("EOF must return the empty string")
		}
	})

	t.Run("parseTrakBox skips its payload", func(t *testing.T) {
		f := covOpen(t, make([]byte, 64))
		if err := e.parseTrakBox(context.Background(), f, 40, &AudioMetadata{}); err != nil {
			t.Fatal(err)
		}
		if pos, _ := f.Seek(0, 1); pos != 40 {
			t.Errorf("position = %d, want 40", pos)
		}
	})

	t.Run("readItunesTag", func(t *testing.T) {
		tag := covAtom("data", make([]byte, 8), []byte(" value\x00 "))
		if got := e.readItunesTag(covOpen(t, tag), uint32(len(tag))); got != "value" {
			t.Errorf("got %q", got)
		}
		skipped := append(covAtom("name", []byte("zz")), tag...)
		if got := e.readItunesTag(covOpen(t, skipped), uint32(len(skipped))); got != "value" {
			t.Errorf("after a non-data box: got %q", got)
		}
		if got := e.readItunesTag(covOpen(t, tag), 0); got != "" {
			t.Errorf("size 0: got %q", got)
		}
		if got := e.readItunesTag(covOpen(t, tag), 10241); got != "" {
			t.Errorf("size over the 10KB cap: got %q", got)
		}
		noData := covAtom("name", []byte("zz"))
		f := covOpen(t, append(noData, make([]byte, 8)...))
		if got := e.readItunesTag(f, uint32(len(noData))); got != "" {
			t.Errorf("no data box: got %q", got)
		}
		if pos, _ := f.Seek(0, 1); pos != int64(len(noData)) {
			t.Errorf("position after a miss = %d, want the end of the tag (%d)", pos, len(noData))
		}
	})
}

func TestCovM4AParseBoxGuards(t *testing.T) {
	e := &M4AExtractor{}
	ctx := context.Background()

	if err := e.parseMetaBox(ctx, covOpen(t, nil), 3, &AudioMetadata{}); err == nil {
		t.Error("a meta box under 4 bytes must fail")
	}
	if err := e.parseMetaBox(ctx, covOpen(t, nil), 8, &AudioMetadata{}); err == nil {
		t.Error("an unreadable meta header must fail")
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for name, run := range map[string]func() error{
		"udta": func() error { return e.parseUdtaBox(cancelled, covOpen(t, make([]byte, 32)), 32, &AudioMetadata{}) },
		"meta": func() error { return e.parseMetaBox(cancelled, covOpen(t, make([]byte, 32)), 32, &AudioMetadata{}) },
		"ilst": func() error { return e.parseIlstBox(cancelled, covOpen(t, make([]byte, 32)), 32, &AudioMetadata{}) },
		"moov": func() error { return e.parseMoovBox(cancelled, covOpen(t, make([]byte, 32)), 32, &AudioMetadata{}) },
	} {
		if err := run(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v, want context.Canceled", name, err)
		}
	}

	// A child box that claims to run past its parent stops the walk without an error or a value.
	over := covAtom("udta", covAtom("xxxx", []byte("v")))
	binary.BigEndian.PutUint32(over[8:], 500)
	m := &AudioMetadata{}
	if err := e.parseUdtaBox(ctx, covOpen(t, over[8:]), uint32(len(over)-8), m); err != nil || len(m.Properties) != 0 {
		t.Errorf("err=%v props=%v", err, m.Properties)
	}
}

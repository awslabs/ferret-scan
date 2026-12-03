// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package audiolib

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Fixtures here are built byte by byte in the test. Nothing is read from disk but files the test
// writes into t.TempDir().

// covSynchsafe encodes n as a 4-byte ID3v2 synchsafe integer.
func covSynchsafe(n uint32) []byte {
	return []byte{byte(n >> 21 & 0x7f), byte(n >> 14 & 0x7f), byte(n >> 7 & 0x7f), byte(n & 0x7f)}
}

// covID3v2Frame builds one frame. synchsafeSize selects the v2.4 size encoding.
func covID3v2Frame(id string, text string, synchsafeSize bool) []byte {
	data := append([]byte{0}, []byte(text)...) // encoding byte 0 = ISO-8859-1
	size := make([]byte, 4)
	if synchsafeSize {
		size = covSynchsafe(uint32(len(data)))
	} else {
		binary.BigEndian.PutUint32(size, uint32(len(data)))
	}
	out := append([]byte(id), size...)
	out = append(out, 0, 0) // frame flags
	return append(out, data...)
}

// covID3v2Tag wraps frames into a tag with major version ver and 16 bytes of padding.
func covID3v2Tag(ver byte, frames ...[]byte) []byte {
	var body []byte
	for _, f := range frames {
		body = append(body, f...)
	}
	body = append(body, make([]byte, 16)...)
	hdr := append([]byte{'I', 'D', '3', ver, 0, 0}, covSynchsafe(uint32(len(body)))...)
	return append(hdr, body...)
}

// covID3v1Tag builds a 128-byte ID3v1 tag.
func covID3v1Tag(title, artist, album, year, comment string) []byte {
	tag := make([]byte, 128)
	copy(tag[0:], "TAG")
	copy(tag[3:33], title)
	copy(tag[33:63], artist)
	copy(tag[63:93], album)
	copy(tag[93:97], year)
	copy(tag[97:127], comment)
	tag[127] = 17
	return tag
}

func covWrite(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCovSynchsafeToUint32(t *testing.T) {
	tests := []struct {
		in   []byte
		want uint32
	}{
		{[]byte{0, 0, 0, 0}, 0},
		{[]byte{0, 0, 0, 0x7f}, 127},
		{[]byte{0, 0, 1, 0}, 128},
		{[]byte{0, 1, 0, 0}, 1 << 14},
		{[]byte{1, 0, 0, 0}, 1 << 21},
		{[]byte{0x7f, 0x7f, 0x7f, 0x7f}, 1<<28 - 1},
		{[]byte{1, 2}, 0}, // too short
		{nil, 0},
	}
	for _, tt := range tests {
		if got := synchsafeToUint32(tt.in); got != tt.want {
			t.Errorf("synchsafeToUint32(%v) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestCovParseYear(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"1999", 1999},
		{"2024-05-17", 2024},
		{"1900", 0}, // exclusive lower bound
		{"1901", 1901},
		{"2999", 2999},
		{"2998-12-31", 2998},
		{"3000", 0},
		{"abcd", 0},
		{"12", 0},
	}
	for _, tt := range tests {
		if got := parseYear(tt.in); got != tt.want {
			t.Errorf("parseYear(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestCovParseTrackNumber(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"7", 7},
		{"3/12", 3},
		{" 5 /9", 5},
		{"0", 0},
		{"-2", 0},
		{"x/3", 0},
	}
	for _, tt := range tests {
		if got := parseTrackNumber(tt.in); got != tt.want {
			t.Errorf("parseTrackNumber(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestCovParseFrameContent(t *testing.T) {
	e := &MP3Extractor{}
	m := &AudioMetadata{Properties: map[string]string{}}
	frames := []struct{ id, text string }{
		{"TIT2", "Song"}, {"TPE1", "Artist"}, {"TALB", "Album"}, {"TPE2", "AlbumArtist"},
		{"TYER", "2001"}, {"TCON", "Rock"}, {"TRCK", "4/10"}, {"COMM", "note"},
		{"TCOM", "Composer"}, {"TPE3", "Conductor"}, {"TPUB", "Publisher"}, {"TCOP", "Copyright"},
		{"TXXX", "custom"},
	}
	for _, f := range frames {
		e.parseFrameContent(f.id, append([]byte{3}, []byte(f.text+"\x00")...), m)
	}
	// An empty frame and an empty unknown frame change nothing.
	e.parseFrameContent("TIT2", nil, m)
	e.parseFrameContent("TZZZ", []byte{0}, m)

	checks := map[string][2]string{
		"Title": {m.Title, "Song"}, "Artist": {m.Artist, "Artist"}, "Album": {m.Album, "Album"},
		"AlbumArtist": {m.AlbumArtist, "AlbumArtist"}, "Genre": {m.Genre, "Rock"},
		"Comment": {m.Comment, "note"}, "Composer": {m.Composer, "Composer"},
		"Conductor": {m.Conductor, "Conductor"}, "Publisher": {m.Publisher, "Publisher"},
		"Copyright": {m.Copyright, "Copyright"},
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s = %q, want %q", name, c[0], c[1])
		}
	}
	if m.Year != 2001 || m.Track != 4 {
		t.Errorf("Year/Track = %d/%d, want 2001/4", m.Year, m.Track)
	}
	if m.Properties["TXXX"] != "custom" {
		t.Errorf("unknown frame not kept: %v", m.Properties)
	}
	if _, ok := m.Properties["TZZZ"]; ok {
		t.Errorf("empty unknown frame must not be stored: %v", m.Properties)
	}

	// TDRC maps to the year as well, and a frame without an encoding byte keeps its first byte.
	m2 := &AudioMetadata{Properties: map[string]string{}}
	e.parseFrameContent("TDRC", []byte("2020-02-02"), m2)
	if m2.Year != 2020 {
		t.Errorf("TDRC year = %d, want 2020", m2.Year)
	}
}

func TestCovParseID3v2Frames(t *testing.T) {
	e := &MP3Extractor{}
	for _, tc := range []struct {
		name    string
		version byte
		synch   bool
	}{{"v2.3 big-endian sizes", 3, false}, {"v2.4 synchsafe sizes", 4, true}} {
		t.Run(tc.name, func(t *testing.T) {
			tag := covID3v2Tag(tc.version,
				covID3v2Frame("TIT2", "Title One", tc.synch),
				covID3v2Frame("TPE1", "Artist One", tc.synch),
			)
			m := &AudioMetadata{Properties: map[string]string{}}
			if err := e.parseID3v2FramesWithContext(context.Background(), tag[10:], m, tc.version); err != nil {
				t.Fatal(err)
			}
			if m.Title != "Title One" || m.Artist != "Artist One" {
				t.Errorf("got title %q artist %q", m.Title, m.Artist)
			}
		})
	}

	t.Run("synchsafe size differs from big-endian above 127", func(t *testing.T) {
		// 200 bytes of text: synchsafe 0x00 0x00 0x01 0x49 vs big-endian 0x00 0x00 0x00 0xC9.
		long := strings.Repeat("a", 200)
		tag := covID3v2Tag(4, covID3v2Frame("TIT2", long, true))
		m := &AudioMetadata{Properties: map[string]string{}}
		if err := e.parseID3v2FramesWithContext(context.Background(), tag[10:], m, 4); err != nil {
			t.Fatal(err)
		}
		if m.Title != long {
			t.Errorf("title length %d, want 200", len(m.Title))
		}
	})

	t.Run("frame larger than the data stops the walk", func(t *testing.T) {
		f := covID3v2Frame("TIT2", "x", false)
		binary.BigEndian.PutUint32(f[4:8], 9999)
		data := append(f, make([]byte, 20)...)
		m := &AudioMetadata{Properties: map[string]string{}}
		if err := e.parseID3v2FramesWithContext(context.Background(), data, m, 3); err != nil {
			t.Fatal(err)
		}
		if m.Title != "" {
			t.Errorf("over-declared frame must not be parsed, got %q", m.Title)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		tag := covID3v2Tag(3, covID3v2Frame("TIT2", "T", false))
		err := e.parseID3v2FramesWithContext(ctx, tag[10:], &AudioMetadata{}, 3)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

func TestCovMP3ReaderMethods(t *testing.T) {
	tag := covID3v2Tag(3, covID3v2Frame("TIT2", "Reader Title", false))
	v1 := covID3v1Tag("T", "A", "B", "1999", "c")
	audio := make([]byte, 64)
	file := append(append(append([]byte{}, tag...), audio...), v1...)
	path := covWrite(t, "r.mp3", file)

	r, err := NewOptimizedMP3Reader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.GetFileSize() != int64(len(file)) {
		t.Errorf("GetFileSize = %d, want %d", r.GetFileSize(), len(file))
	}
	if r.GetPosition() != 0 {
		t.Errorf("initial GetPosition = %d", r.GetPosition())
	}

	h, err := r.ReadID3v2Header()
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != [2]byte{3, 0} || h.Size != uint32(len(tag)-10) {
		t.Errorf("header = %+v, want version 3.0 size %d", h, len(tag)-10)
	}
	if r.GetPosition() != 10 {
		t.Errorf("position after header = %d, want 10", r.GetPosition())
	}

	data, err := r.ReadID3v2Data(h.Size)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != int(h.Size) || r.GetPosition() != int64(10+len(data)) {
		t.Errorf("data %d bytes, position %d", len(data), r.GetPosition())
	}
	if _, err := r.ReadID3v2Data(MaxID3v2Size + 1); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversize tag error = %v", err)
	}

	if err := r.SeekToID3v1(); err != nil {
		t.Fatal(err)
	}
	if r.GetPosition() != int64(len(file)-128) {
		t.Errorf("position after seek = %d, want %d", r.GetPosition(), len(file)-128)
	}
	got, err := r.ReadID3v1Tag()
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Header[:]) != "TAG" || strings.TrimRight(string(got.Title[:]), "\x00") != "T" ||
		string(got.Year[:]) != "1999" || got.Genre != 17 {
		t.Errorf("v1 tag = %+v", got)
	}
	if r.GetPosition() != int64(len(file)) {
		t.Errorf("position after v1 read = %d, want %d", r.GetPosition(), len(file))
	}
	if err := r.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestCovMP3ReaderErrors(t *testing.T) {
	if _, err := NewOptimizedMP3Reader(filepath.Join(t.TempDir(), "missing.mp3")); err == nil ||
		!strings.Contains(err.Error(), "failed to open file") {
		t.Errorf("missing file err = %v", err)
	}

	t.Run("no ID3v2 signature", func(t *testing.T) {
		r, err := NewOptimizedMP3Reader(covWrite(t, "a.mp3", make([]byte, 32)))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := r.ReadID3v2Header(); err == nil || !strings.Contains(err.Error(), "no ID3v2 header") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("empty file", func(t *testing.T) {
		r, err := NewOptimizedMP3Reader(covWrite(t, "e.mp3", nil))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := r.ReadID3v2Header(); err == nil {
			t.Error("expected EOF reading the header of an empty file")
		}
		if _, err := r.ReadID3v2Data(4); err == nil {
			t.Error("expected EOF reading tag data of an empty file")
		}
		if err := r.SeekToID3v1(); err == nil {
			t.Error("expected a seek error: file is shorter than 128 bytes")
		}
		if _, err := r.ReadID3v1Tag(); err == nil {
			t.Error("expected a read error on an empty file")
		}
	})
}

func TestCovMP3Extract(t *testing.T) {
	ctx := context.Background()
	e := &MP3Extractor{}

	t.Run("ID3v2.3 end to end", func(t *testing.T) {
		tag := covID3v2Tag(3,
			covID3v2Frame("TIT2", "Example Song", false),
			covID3v2Frame("TPE1", "Example Artist", false),
			covID3v2Frame("TALB", "Example Album", false),
			covID3v2Frame("TYER", "2019", false),
			covID3v2Frame("TRCK", "2/9", false),
			covID3v2Frame("COMM", "jane.doe@example.com", false),
		)
		path := covWrite(t, "song.mp3", append(tag, make([]byte, 32)...))
		m, err := e.ExtractMetadata(path)
		if err != nil {
			t.Fatal(err)
		}
		if m.Title != "Example Song" || m.Artist != "Example Artist" || m.Album != "Example Album" ||
			m.Year != 2019 || m.Track != 2 || m.Comment != "jane.doe@example.com" {
			t.Errorf("metadata = %+v", m)
		}
		if m.Filename != "song.mp3" || m.MimeType != "audio/mpeg" || m.FileSize != int64(len(tag)+32) {
			t.Errorf("file info = %q %q %d", m.Filename, m.MimeType, m.FileSize)
		}
	})

	t.Run("ID3v1 fallback when there is no ID3v2 tag", func(t *testing.T) {
		file := append(make([]byte, 300), covID3v1Tag("Old Title", "Old Artist", "Old Album", "1985", "old note")...)
		m, err := e.ExtractMetadataWithContext(ctx, covWrite(t, "old.mp3", file))
		if err != nil {
			t.Fatal(err)
		}
		if m.Title != "Old Title" || m.Artist != "Old Artist" || m.Album != "Old Album" ||
			m.Year != 1985 || m.Comment != "old note" {
			t.Errorf("metadata = %+v", m)
		}
	})

	t.Run("neither tag", func(t *testing.T) {
		path := covWrite(t, "none.mp3", make([]byte, 400))
		m, err := e.ExtractMetadata(path)
		var ape *AudioProcessingError
		if !errors.As(err, &ape) || ape.ErrorType != "tag_extraction" || ape.IsRecoverable() {
			t.Fatalf("err = %v", err)
		}
		if m == nil || m.Filename != "none.mp3" {
			t.Errorf("metadata should still carry file info, got %+v", m)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, err := e.ExtractMetadata(filepath.Join(t.TempDir(), "gone.mp3"))
		var ape *AudioProcessingError
		if !errors.As(err, &ape) || ape.ErrorType != "file_access" || !ape.IsRecoverable() {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("oversize file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "big.mp3")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(MaxAudioFileSize + 1); err != nil { // sparse: no data is written
			t.Skipf("cannot create a sparse file here: %v", err)
		}
		f.Close()
		_, err = e.ExtractMetadata(p)
		var ape *AudioProcessingError
		if !errors.As(err, &ape) || ape.ErrorType != "file_size" {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		tag := covID3v2Tag(3, covID3v2Frame("TIT2", "T", false))
		_, err := e.ExtractMetadataWithContext(cctx, covWrite(t, "c.mp3", tag))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want it to wrap context.Canceled", err)
		}
	})

	t.Run("tag larger than the limit falls through to ID3v1", func(t *testing.T) {
		hdr := append([]byte{'I', 'D', '3', 3, 0, 0}, covSynchsafe(MaxID3v2Size+1)...)
		file := append(append(hdr, make([]byte, 200)...), covID3v1Tag("Fallback", "", "", "", "")...)
		m, err := e.ExtractMetadata(covWrite(t, "huge.mp3", file))
		if err != nil {
			t.Fatal(err)
		}
		if m.Title != "Fallback" {
			t.Errorf("Title = %q, want Fallback", m.Title)
		}
	})
}

func TestCovMP3ExtractID3v1KeepsV2Values(t *testing.T) {
	// extractID3v1Optimized only fills fields the ID3v2 pass left empty.
	file := append(make([]byte, 200), covID3v1Tag("V1 Title", "V1 Artist", "V1 Album", "1990", "v1 note")...)
	r, err := NewOptimizedMP3Reader(covWrite(t, "k.mp3", file))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	m := &AudioMetadata{Title: "Keep", Year: 2010}
	if err := (&MP3Extractor{}).extractID3v1Optimized(context.Background(), r, m); err != nil {
		t.Fatal(err)
	}
	if m.Title != "Keep" || m.Year != 2010 || m.Artist != "V1 Artist" || m.Album != "V1 Album" || m.Comment != "v1 note" {
		t.Errorf("metadata = %+v", m)
	}

	// A 128-byte tail without the TAG signature is rejected.
	r2, err := NewOptimizedMP3Reader(covWrite(t, "n.mp3", make([]byte, 256)))
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if err := (&MP3Extractor{}).extractID3v1Optimized(context.Background(), r2, &AudioMetadata{}); err == nil ||
		!strings.Contains(err.Error(), "no ID3v1 tag") {
		t.Errorf("err = %v", err)
	}
}

func TestCovExtractorSupportedFormatsAndCanProcess(t *testing.T) {
	cases := []struct {
		name    string
		can     func(string) bool
		formats func() []string
		want    string
		other   string
	}{
		{"mp3", (&MP3Extractor{}).CanProcess, (&MP3Extractor{}).GetSupportedFormats, ".mp3", "a.flac"},
		{"m4a", (&M4AExtractor{}).CanProcess, (&M4AExtractor{}).GetSupportedFormats, ".m4a", "a.mp3"},
		{"flac", (&FLACExtractor{}).CanProcess, (&FLACExtractor{}).GetSupportedFormats, ".flac", "a.wav"},
		{"wav", (&WAVExtractor{}).CanProcess, (&WAVExtractor{}).GetSupportedFormats, ".wav", "a.m4a"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.formats(); len(got) != 1 || got[0] != c.want {
				t.Errorf("formats = %v, want [%s]", got, c.want)
			}
			if !c.can("track"+c.want) || !c.can("TRACK"+strings.ToUpper(c.want)) {
				t.Error("CanProcess must accept its own extension case-insensitively")
			}
			if c.can(c.other) || c.can("noext") {
				t.Error("CanProcess accepted a foreign extension")
			}
		})
	}

	ae := NewAudioExtractor()
	got := ae.GetSupportedFormats()
	sort.Strings(got)
	if strings.Join(got, ",") != ".flac,.m4a,.mp3,.wav" {
		t.Errorf("AudioExtractor formats = %v", got)
	}
	if !ae.CanProcess("x.MP3") || ae.CanProcess("x.ogg") {
		t.Error("AudioExtractor.CanProcess wrong")
	}
}

func TestCovAudioExtractorDispatch(t *testing.T) {
	ae := NewAudioExtractor()
	tag := covID3v2Tag(3, covID3v2Frame("TIT2", "Dispatched", false))
	m, err := ae.ExtractMetadata(covWrite(t, "d.mp3", tag))
	if err != nil || m.Title != "Dispatched" {
		t.Fatalf("m=%+v err=%v", m, err)
	}

	_, err = ae.ExtractMetadata(covWrite(t, "d.ogg", []byte("x")))
	var ape *AudioProcessingError
	if !errors.As(err, &ape) || ape.ErrorType != "unsupported_format" || ape.IsRecoverable() {
		t.Errorf("unsupported err = %v", err)
	}
	_, err = ae.ExtractMetadata(filepath.Join(t.TempDir(), "gone.mp3"))
	if !errors.As(err, &ape) || ape.ErrorType != "file_access" {
		t.Errorf("missing err = %v", err)
	}
}

func TestCovAudioProcessingError(t *testing.T) {
	cause := errors.New("disk on fire")
	e := NewAudioProcessingError("/x/a.mp3", "file_access", "cannot open", cause)
	if !errors.Is(e, cause) || e.Unwrap() != cause {
		t.Error("Unwrap must expose the cause")
	}
	if got, want := e.Error(), "audio processing failed for /x/a.mp3 (file_access): cannot open - disk on fire"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	plain := NewAudioProcessingError("/x/b.mp3", "file_size", "too big", nil)
	if got, want := plain.Error(), "audio processing failed for /x/b.mp3 (file_size): too big"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if plain.Unwrap() != nil {
		t.Error("Unwrap of a causeless error must be nil")
	}

	if plain.Context == nil {
		t.Fatal("constructor must allocate Context")
	}
	if plain.WithContext("k", 1) != plain || plain.Context["k"] != 1 {
		t.Error("WithContext must record the pair and return the receiver")
	}
	bare := &AudioProcessingError{}
	bare.WithContext("a", "b")
	if bare.Context["a"] != "b" {
		t.Error("WithContext must allocate a nil Context")
	}

	for typ, want := range map[string]bool{
		"file_access": true, "timeout": true, "file_size": false,
		"unsupported_format": false, "tag_extraction": false, "something_else": false,
	} {
		if got := isAudioErrorRecoverable(typ); got != want {
			t.Errorf("isAudioErrorRecoverable(%q) = %v, want %v", typ, got, want)
		}
		if got := NewAudioProcessingError("f", typ, "m", nil).IsRecoverable(); got != want {
			t.Errorf("IsRecoverable for %q = %v, want %v", typ, got, want)
		}
	}
}

func TestCovNoteTruncatedXMPFirstWarningWins(t *testing.T) {
	m := &AudioMetadata{}
	m.noteTruncatedXMP()
	first := m.ExtractionWarning
	if !strings.Contains(first, "XMP packet could not be read in full") {
		t.Fatalf("warning = %q", first)
	}
	m.noteTruncatedXMP()
	if m.ExtractionWarning != first {
		t.Error("a second call must not change the warning")
	}
	other := &AudioMetadata{ExtractionWarning: "earlier"}
	other.noteTruncatedXMP()
	if other.ExtractionWarning != "earlier" {
		t.Errorf("an existing warning was overwritten: %q", other.ExtractionWarning)
	}
}

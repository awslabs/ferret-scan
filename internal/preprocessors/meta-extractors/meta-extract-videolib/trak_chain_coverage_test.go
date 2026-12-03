// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractvideolib

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// covBox builds an ISO base media box: 32-bit size, four-character type, payload.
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

// covTkhd builds a version-0 tkhd payload carrying a width and height (16.16 fixed point).
func covTkhd(w, h uint32) []byte {
	p := make([]byte, 84)
	binary.BigEndian.PutUint32(p[76:], w<<16)
	binary.BigEndian.PutUint32(p[80:], h<<16)
	return covBox("tkhd", p)
}

// covStsd builds an stsd payload (version/flags, entry count, one sample entry of codec).
func covStsdPayload(codec string) []byte {
	entry := covBox(codec, make([]byte, 8))
	return append(make([]byte, 8), entry...)
}

// covTrak nests tkhd and mdia > minf > stbl > stsd(codec) under one trak.
func covTrak(w, h uint32, codec string) []byte {
	stsd := covBox("stsd", covStsdPayload(codec))
	mdia := covBox("mdia", covBox("minf", covBox("stbl", stsd)))
	return covBox("trak", covTkhd(w, h), mdia)
}

func covVideoFile(t *testing.T, name string, ftypBrand string, trak []byte) string {
	t.Helper()
	ftyp := covBox("ftyp", []byte(ftypBrand), make([]byte, 4), []byte(ftypBrand))
	moov := covBox("moov", covBox("mvhd", make([]byte, 100)), trak)
	b := append(append(ftyp, moov...), covBox("mdat", []byte("media"))...)
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCovTrakChainReachesTheSampleDescription(t *testing.T) {
	for _, tc := range []struct {
		codec string
		want  string
	}{
		{"avc1", "H.264/AVC"}, {"avc3", "H.264/AVC"}, {"hvc1", "H.265/HEVC"}, {"hev1", "H.265/HEVC"},
		{"mp4v", "MPEG-4 Visual"}, {"jpeg", "Motion JPEG"}, {"png ", "PNG"},
		{"vp09", "MPEG-4"}, // unknown codec: the ftyp brand's value is kept
	} {
		t.Run(tc.codec, func(t *testing.T) {
			p := covVideoFile(t, "clip.mp4", "mp42", covTrak(1920, 1080, tc.codec))
			m, err := ExtractVideoMetadata(p)
			if err != nil {
				t.Fatal(err)
			}
			if m.Codec != tc.want {
				t.Errorf("Codec = %q, want %q", m.Codec, tc.want)
			}
			if m.Width != 1920 || m.Height != 1080 {
				t.Errorf("size = %dx%d, want 1920x1080", m.Width, m.Height)
			}
		})
	}
}

func TestCovParseStsdBox(t *testing.T) {
	t.Run("short boxes", func(t *testing.T) {
		if err := parseStsdBox(make([]byte, 7), &VideoMetadata{}); err == nil || !strings.Contains(err.Error(), "too small") {
			t.Errorf("7 bytes: err = %v", err)
		}
		if err := parseStsdBox(make([]byte, 12), &VideoMetadata{}); err == nil || !strings.Contains(err.Error(), "entry too small") {
			t.Errorf("no entry header: err = %v", err)
		}
	})
	t.Run("entry size out of range", func(t *testing.T) {
		for name, size := range map[string]uint32{"below header": 4, "past the box": 999} {
			data := covStsdPayload("avc1")
			binary.BigEndian.PutUint32(data[8:], size)
			m := &VideoMetadata{}
			if err := parseStsdBox(data, m); err == nil || !strings.Contains(err.Error(), "invalid stsd entry size") {
				t.Errorf("%s: err = %v", name, err)
			}
			if m.Codec != "" {
				t.Errorf("%s: codec set to %q despite the error", name, m.Codec)
			}
		}
	})
	t.Run("codec precedence", func(t *testing.T) {
		for _, tc := range []struct{ before, codec, want string }{
			{"", "avc1", "H.264/AVC"},
			{"MPEG-4", "avc1", "H.264/AVC"},
			{"", "ap4h", "ap4h"},
			{"QuickTime", "ap4h", "ap4h"},
			{"MPEG-4", "ap4h", "MPEG-4"},
		} {
			m := &VideoMetadata{Codec: tc.before}
			if err := parseStsdBox(covStsdPayload(tc.codec), m); err != nil {
				t.Fatal(err)
			}
			if m.Codec != tc.want {
				t.Errorf("before=%q codec=%q: got %q, want %q", tc.before, tc.codec, m.Codec, tc.want)
			}
		}
	})
}

func TestCovNestedWalkersIgnoreForeignChildrenAndStopOnBadHeaders(t *testing.T) {
	ctx := context.Background()
	stsd := covBox("stsd", covStsdPayload("hvc1"))
	walkers := []struct {
		name  string
		run   func(context.Context, []byte, *VideoMetadata) error
		child []byte // the one child type this walker follows
	}{
		{"mdia", parseMdiaBoxWithContext, covBox("minf", covBox("stbl", stsd))},
		{"minf", parseMinfBoxWithContext, covBox("stbl", stsd)},
		{"stbl", parseStblBoxWithContext, stsd},
	}
	for _, w := range walkers {
		t.Run(w.name, func(t *testing.T) {
			// A sibling the walker does not follow, then the child it does: the walk steps over the
			// sibling by its size and still reaches the child.
			data := append(covBox("free", make([]byte, 12)), w.child...)
			m := &VideoMetadata{}
			if err := w.run(ctx, data, m); err != nil {
				t.Fatal(err)
			}
			if m.Codec != "H.265/HEVC" {
				t.Errorf("Codec = %q, want H.265/HEVC", m.Codec)
			}

			// Nothing to follow: nothing recorded.
			m = &VideoMetadata{}
			if err := w.run(ctx, covBox("free", make([]byte, 12)), m); err != nil || m.Codec != "" {
				t.Errorf("err=%v codec=%q", err, m.Codec)
			}

			// A header that cannot be read (size word below 8) ends the walk without an error.
			bad := covBox("free")
			binary.BigEndian.PutUint32(bad, 3)
			m = &VideoMetadata{}
			if err := w.run(ctx, append(bad, w.child...), m); err != nil || m.Codec != "" {
				t.Errorf("bad header: err=%v codec=%q", err, m.Codec)
			}

			// A trailing fragment shorter than a box header ends the walk.
			if err := w.run(ctx, []byte{0, 0, 0}, &VideoMetadata{}); err != nil {
				t.Errorf("fragment: err = %v", err)
			}

			// A child whose own parse fails is non-fatal.
			broken := covBox("stsd", make([]byte, 3))
			if err := w.run(ctx, wrapLike(w.name, broken), &VideoMetadata{}); err != nil {
				t.Errorf("unreadable child must not fail the walk, got %v", err)
			}

			// A cancelled context stops the walk with the context error.
			cctx, cancel := context.WithCancel(ctx)
			cancel()
			if err := w.run(cctx, w.child, &VideoMetadata{}); !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled: err = %v, want context.Canceled", err)
			}
		})
	}
}

// wrapLike nests leaf the way the named walker expects to find it.
func wrapLike(walker string, leaf []byte) []byte {
	switch walker {
	case "mdia":
		return covBox("minf", covBox("stbl", leaf))
	case "minf":
		return covBox("stbl", leaf)
	}
	return leaf
}

func TestCovNestedWalkersFollowALargesizeChild(t *testing.T) {
	// size == 1 means a 64-bit size follows the type; the walker must read the payload after the
	// 16-byte header, not treat the 1 as a length.
	stsd := covBox("stsd", covStsdPayload("jpeg"))
	large := make([]byte, 16, 16+len(stsd))
	binary.BigEndian.PutUint32(large, 1)
	copy(large[4:], "stbl")
	binary.BigEndian.PutUint64(large[8:], uint64(16+len(stsd)))
	large = append(large, stsd...)

	m := &VideoMetadata{}
	if err := parseMinfBoxWithContext(context.Background(), large, m); err != nil {
		t.Fatal(err)
	}
	if m.Codec != "Motion JPEG" {
		t.Errorf("Codec = %q, want Motion JPEG", m.Codec)
	}
}

func TestCovVideoProcessingError(t *testing.T) {
	cause := errors.New("short read")
	e := NewVideoProcessingError("/v/a.mp4", "parsing", "bad moov", cause)
	if got, want := e.Error(), "video processing failed for /v/a.mp4 (parsing): bad moov - short read"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(e, cause) || e.Unwrap() != cause {
		t.Error("Unwrap must expose the cause")
	}
	plain := NewVideoProcessingError("/v/b.mp4", "file_size", "too big", nil)
	if got, want := plain.Error(), "video processing failed for /v/b.mp4 (file_size): too big"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if plain.Unwrap() != nil {
		t.Error("Unwrap of a causeless error must be nil")
	}
	if plain.Context == nil || plain.WithContext("k", 7) != plain || plain.Context["k"] != 7 {
		t.Error("WithContext must record the pair and return the receiver")
	}
	bare := &VideoProcessingError{}
	bare.WithContext("a", "b")
	if bare.Context["a"] != "b" {
		t.Error("WithContext must allocate a nil Context")
	}
	for typ, want := range map[string]bool{
		"file_access": true, "timeout": true, "file_size": false,
		"unsupported_format": false, "parsing": false, "other": false,
	} {
		if got := isVideoErrorRecoverable(typ); got != want {
			t.Errorf("isVideoErrorRecoverable(%q) = %v, want %v", typ, got, want)
		}
		if got := NewVideoProcessingError("f", typ, "m", nil).IsRecoverable(); got != want {
			t.Errorf("IsRecoverable for %q = %v, want %v", typ, got, want)
		}
	}
}

func TestCovIsValidMetadataValue(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"Example Camera", true},
		{"2024-01-02T03:04:05Z", true},
		{"", false},
		{"a", false},
		{"aaaa", false}, // one repeated character
		{"aaa", true},   // the repeat rule applies above three characters
		{"ab\x00cdefgh", false},
		{"look*here", false},
		{"C:\\xdata", false},
		{"what????", false},
		{"Value is NULL", false},
		{"a null value", false},
		{"\x01\x02\x03\x04\x05abc", false}, // under 70% printable
		{"abcdefg\x01\x02", true},          // 7 of 9 printable is above the floor
		{"abcdefg\x01\x02\x03", true},      // exactly 7 of 10: the floor itself is accepted
		{"abcdef\x01\x02\x03\x04", false},  // 6 of 10 is below it
	}
	for _, tt := range tests {
		if got := isValidMetadataValue(tt.in); got != tt.want {
			t.Errorf("isValidMetadataValue(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestCovPropertyKeyFor(t *testing.T) {
	for in, want := range map[string]string{
		"com.apple.quicktime.creationdate": "QuickTime_creationdate",
		"COM.APPLE.QUICKTIME.model":        "QuickTime_model",
		"com.example.vendor.key":           "com.example.vendor.key",
		"com.apple.quicktime.":             "QuickTime_",
		"":                                 "",
	} {
		if got := propertyKeyFor(in); got != want {
			t.Errorf("propertyKeyFor(%q) = %q, want %q", in, got, want)
		}
	}
}

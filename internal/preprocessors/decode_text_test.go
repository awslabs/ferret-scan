// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package preprocessors

import (
	"bytes"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
	"unsafe"
)

// The #1255 and #1254 contract of DecodeText: one decision per input, on all of it, that reads a
// UTF-8 file with a few bytes that are not valid UTF-8 as UTF-8, keeps a single-byte file
// single-byte, and lets the writer put every byte back. Every value here is synthetic.

// perByte is the reading DecodeText must give a UTF-8 input, computed independently of it: Go's
// string-to-rune conversion turns each byte that is not part of a well-formed character into one
// U+FFFD, and leaves a U+FFFD the input spells (EF BF BD) as it is.
func perByte(raw []byte) string { return string([]rune(string(raw))) }

func fullwidthDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			r += 0xFEE0
		}
		b.WriteRune(r)
	}
	return b.String()
}

const enDash = "\u2013"

// accentedProse is French prose with 13 accented letters a line.
func accentedProse(lines int) []byte {
	line := "Le comit\u00e9 a examin\u00e9 la proc\u00e9dure d\u00e9taill\u00e9e et a not\u00e9 que la " +
		"r\u00e9gularit\u00e9 des d\u00e9p\u00f4ts \u00e9tait \u00e0 v\u00e9rifier pour l'ann\u00e9e enti\u00e8re.\n"
	return []byte(strings.Repeat(line, lines))
}

// withStrayBytes puts one byte that is never valid UTF-8 at the start of each of the first n lines.
func withStrayBytes(text []byte, n int) []byte {
	lines := bytes.SplitAfter(text, []byte("\n"))
	stray := []byte{0xFF, 0xFE, 0xC0, 0xC1, 0xF8}
	var out []byte
	for i, l := range lines {
		if i < n {
			out = append(out, stray[i%len(stray)], ' ')
		}
		out = append(out, l...)
	}
	return out
}

func utf8Inputs() []struct {
	name     string
	raw      []byte
	replaced int
} {
	ssnDash := "SSN 130" + enDash + "07" + enDash + "5728 on file\n"
	return []struct {
		name     string
		raw      []byte
		replaced int
	}{
		{"an SSN with en dashes, one byte on line 1 (the issue's row)",
			[]byte("note \xff for the file\n" + ssnDash), 1},
		{"an SSN in fullwidth digits, one byte on line 1",
			[]byte("note \xff for the file\nSSN " + fullwidthDigits("130-07-5728") + " on file\n"), 1},
		{"a name with accents, one byte on line 1",
			[]byte("note \xff for the file\nAttending physician: Dr. Jos\u00e9 Garc\u00eda signed the form\n"), 1},
		{"prose with one stray byte", withStrayBytes(accentedProse(10), 1), 1},
		{"prose with ten stray bytes", withStrayBytes(accentedProse(10), 10), 10},
		{"prose with a hundred stray bytes", withStrayBytes(accentedProse(100), 100), 100},
		{"a stray byte inside a value", append([]byte("key = wJalrXUtnFEMI/K7MDENG/bPxRfi\xffCYEXAMPLEKEY\n"), accentedProse(2)...), 1},
		{"a run of five bytes", append([]byte("a\xff\xfe\xff\xfe\xffb\n"), accentedProse(1)...), 5},
		{"cut at the start", append([]byte("\x80\xa9"), accentedProse(2)...), 2},
		{"cut at the end", append(accentedProse(2), "end \U0001F600"[:len("end \U0001F600")-1]...), 3},
		{"one byte in the first line and an en dash cut at the end",
			[]byte("note \xff for the file\n" + ssnDash + "\xe2\x80"), 3},
		{"a lead byte fourth from the end", []byte(ssnDash + "\xe2abc"), 1},
		{"a U+FFFD the input spells beside two stray bytes",
			append([]byte("a real \ufffd here, stray \xff and \xfe\n"), accentedProse(1)...), 2},
		// pkg/redact's cases (#1255): a short text with as many damaged bytes as characters.
		{"a run of two bytes beside an SSN with en dashes", []byte("a\xff\xfeb " + ssnDash), 2},
		{"a cut three-byte character, then a letter", []byte("a\xe2\x80b " + ssnDash), 2},
		{"two bytes with a letter between", []byte("a\xffb\xfec " + ssnDash), 2},
		{"one accented letter and one stray byte", []byte("Jos\u00e9 \xff note\n"), 1},
	}
}

func TestDecodeTextReadsUTF8WithStrayBytesAsUTF8(t *testing.T) {
	for _, c := range utf8Inputs() {
		t.Run(c.name, func(t *testing.T) {
			text, dec := DecodeText(c.raw)
			if dec.Encoding != EncodingUTF8 {
				t.Fatalf("read as %v, want utf-8: a UTF-8 file with a stray byte read as single-byte turns "+
					"every multi-byte character into two or three, and a value written with one is lost (#1255)",
					dec.Encoding)
			}
			if !utf8.ValidString(text) {
				t.Fatal("the decoded text is not valid UTF-8")
			}
			if want := perByte(c.raw); text != want {
				t.Errorf("decoded text differs from one U+FFFD per byte:\n got %q\nwant %q", text, want)
			}
			if got := dec.Replaced(); got != c.replaced {
				t.Errorf("Replaced() = %d, want %d", got, c.replaced)
			}
		})
	}
}

// Decoys: single-byte text must stay single-byte, or its accented names are lost (#668).
func TestDecodeTextKeepsSingleByteTextSingleByte(t *testing.T) {
	cyrillic := bytes.Repeat([]byte{0xD3, 0xE2, 0xE0, 0xE6, 0xE0, 0xE5, 0xEC, 0xFB, 0xE9, 0x20}, 20)
	// "Пётр Фёдор " in cp1251: an upper-case letter before ё (0xB8) is well-formed UTF-8 by accident.
	russianNames := bytes.Repeat([]byte{0xCF, 0xB8, 0xF2, 0xF0, 0x20, 0xD4, 0xB8, 0xE4, 0xEE, 0xF0, 0x20}, 10)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"a Latin-1 roster", []byte("Name: Jos\xe9 Garc\xeda   SSN: 449-87-4100\r\nNotes: caf\xe9 \xa350, \xb020C\r\nBj\xf6rn \xd8stergaard\r\n")},
		{"Windows-1252 smart quotes and dashes", []byte("See \x93quoted\x94 \x96 dash \x85 ellip\n")},
		{"Windows-1251 Cyrillic prose", cyrillic},
		{"Windows-1251 names with accidental UTF-8 pairs", russianNames},
		{"Windows-1253 Greek", bytes.Repeat([]byte{0xC1, 0xE3, 0xE1, 0xF0, 0xE7, 0xF4, 0xDD, 0x20}, 25)},
		// The two corpus shapes (#1255 Width): well-formed UTF-8 runs by accident, against many more
		// other bytes above 127.
		{"1 accidental pair against 1,013 other bytes", append(bytes.Repeat([]byte("caf\xe9 "), 1013), 0xC3, 0xA9)},
		{"14 accidental pairs against 107 other bytes", append(bytes.Repeat([]byte("caf\xe9 "), 107), bytes.Repeat([]byte{0xC3, 0xA9, ' '}, 14)...)},
		{"Ã© typed twice beside a Latin-1 name and a third Latin-1 letter", []byte("Jos\xc3\xa9, caf\xc3\xa9\nDr. Jos\xe9 Garc\xeda, n\xe9e\n")},
		// GB18030, Shift-JIS and EUC-KR text, as Python's codecs write it: read single-byte before and
		// after this change, so the rule is not worse for them.
		{"GB18030", []byte("\xd5\xc5\xce\xb0\xb5\xc4\xc9\xe7\xbb\xe1\xb1\xa3\xd5\xcf\xba\xc5\xc2\xeb\xca\xc7 130-07-5728\n")},
		{"Shift-JIS", []byte("\x8eR\x93c\x91\xbe\x98Y\x82\xcc\x94\xd4\x8d\x86\x82\xcd 130-07-5728 \x82\xc5\x82\xb7\n")},
		{"EUC-KR", []byte("\xb1\xe8\xb9\xce\xc1\xd8\xc0\xc7 \xb9\xf8\xc8\xa3\xb4\xc2 130-07-5728 \xc0\xd4\xb4\xcf\xb4\xd9\n")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text, dec := DecodeText(c.raw)
			if dec.Encoding != EncodingLegacy8Bit {
				t.Fatalf("read as %v, want legacy-8bit: a single-byte file read as UTF-8 loses every accented "+
					"letter to U+FFFD, the regression #668 fixed", dec.Encoding)
			}
			if dec.Replaced() != 0 {
				t.Errorf("Replaced() = %d; a single-byte reading reads every byte", dec.Replaced())
			}
			if want, _ := DecodeToUTF8(c.raw, EncodingLegacy8Bit); text != want {
				t.Errorf("text is not the byte-for-byte reading:\n got %q\nwant %q", text, want)
			}
			if got := dec.Encode(text); !bytes.Equal(got, c.raw) {
				t.Errorf("Encode did not write the bytes back:\n got % x\nwant % x", got, c.raw)
			}
		})
	}
}

// TestMostlyUTF8Boundary pins the rule's boundary: at least as many well-formed multi-byte characters
// as bytes that belong to none is UTF-8, one byte more is single-byte, and a character cut at the end
// is not counted. Moving the comparison either way, or counting the cut character, fails it.
func TestMostlyUTF8Boundary(t *testing.T) {
	for _, n := range []int{1, 2, 5, 50} {
		chars := strings.Repeat("\u00e9 ", n)
		bad := strings.Repeat("\xff ", n)
		if got := DetectTextEncoding([]byte(chars + bad + "x\n")); got != EncodingUTF8 {
			t.Errorf("%d characters against %d bytes: %v, want utf-8 (a tie is read as UTF-8)", n, n, got)
		}
		if got := DetectTextEncoding([]byte(chars + bad + "\xfe x\n")); got != EncodingLegacy8Bit {
			t.Errorf("%d characters against %d bytes: %v, want legacy-8bit", n, n+1, got)
		}
	}
	// Two characters, two stray bytes and an en dash cut at the end: a cut character is a cut file,
	// not evidence of a single-byte one, so this is two against two.
	if got := DetectTextEncoding([]byte("\xff \xfe \u00e9 \u00e9 x\xe2\x80")); got != EncodingUTF8 {
		t.Errorf("a character cut at the end was counted against UTF-8: %v, want utf-8", got)
	}
	// Decoy: a byte that is not the start of a cut character counts wherever it is, the last bytes
	// included, so this is two against three.
	if got := DetectTextEncoding([]byte("\xff \xfe \u00e9 \u00e9 x\xfd\n")); got != EncodingLegacy8Bit {
		t.Errorf("a stray byte in the last three bytes was not counted: %v, want legacy-8bit", got)
	}
	// The cost of a tie, pinned so it is a decision and not an accident: Latin-1 text holding Ã©
	// twice (well-formed UTF-8 by accident) beside a name with two Latin-1 letters is read as UTF-8,
	// and the name's letters become U+FFFD. One letter more and it is single-byte again.
	if got := DetectTextEncoding([]byte("Jos\xc3\xa9, caf\xc3\xa9\nDr. Jos\xe9 Garc\xeda\n")); got != EncodingUTF8 {
		t.Errorf("a tie: %v, want utf-8", got)
	}
	if got := DetectTextEncoding([]byte("Jos\xc3\xa9, caf\xc3\xa9\nDr. Jos\xe9 Garc\xeda, n\xe9e\n")); got != EncodingLegacy8Bit {
		t.Errorf("two against three: %v, want legacy-8bit", got)
	}
	// ASCII and stray bytes only: no character speaks for UTF-8.
	if got := DetectTextEncoding([]byte("note \xff and \xfe here\n")); got != EncodingLegacy8Bit {
		t.Errorf("ASCII with stray bytes: %v, want legacy-8bit", got)
	}
}

// TestEscapeAndEncodeWriteEveryByteBack is the writer's half: whatever DecodeText read, Escape and
// Encode put back byte for byte, so a copy can differ from the original in its masked values only.
func TestEscapeAndEncodeWriteEveryByteBack(t *testing.T) {
	check := func(t *testing.T, raw []byte) {
		t.Helper()
		text, dec := DecodeText(raw)
		esc, writeBack, ok := dec.Escape(text, nil)
		if !ok {
			t.Fatalf("Escape refused the text DecodeText returned for % x", raw)
		}
		if len(esc) != len(text) {
			t.Fatalf("escaping changed the length %d -> %d, so a finding's offsets would point elsewhere", len(text), len(esc))
		}
		if got := writeBack.Encode(esc); !bytes.Equal(got, raw) {
			t.Fatalf("not written back byte for byte:\n got % x\nwant % x", got, raw)
		}
	}
	for _, c := range utf8Inputs() {
		t.Run(c.name, func(t *testing.T) { check(t, c.raw) })
	}
	t.Run("a byte order mark and a stray byte", func(t *testing.T) {
		check(t, []byte("\xef\xbb\xbfnote \xff\n\u00e9\u00e9\n"))
	})

	// Random UTF-8 text with bytes that are never valid UTF-8 put between its characters, read either
	// way, always written back.
	rng := rand.New(rand.NewSource(1255))
	alphabet := []rune("abc 019\n\u00e9\u00fc\u2013\u4e2d\U0001F600\uFFFD\uE001\uF7A0")
	stray := []byte{0xFF, 0xFE, 0xC0, 0xC1, 0xF8, 0x80, 0xBF, 0xE2, 0xF0}
	for i := 0; i < 2000; i++ {
		var raw []byte
		for j := 0; j < 1+rng.Intn(60); j++ {
			if rng.Intn(5) == 0 {
				raw = append(raw, stray[rng.Intn(len(stray))])
			}
			raw = utf8.AppendRune(raw, alphabet[rng.Intn(len(alphabet))])
		}
		text, dec := DecodeText(raw)
		esc, writeBack, ok := dec.Escape(text, nil)
		if !ok || !bytes.Equal(writeBack.Encode(esc), raw) {
			t.Fatalf("random input %d (% x) read as %v did not round-trip", i, raw, dec.Encoding)
		}
	}
}

// TestEscapeKeepsWhatItIsTold is the other half: a U+FFFD inside a reported value stays U+FFFD, so the
// redactor still finds the value by its text.
func TestEscapeKeepsWhatItIsTold(t *testing.T) {
	raw := []byte("a\xffb c\xfed\n\u00e9\u00e9\u00e9\n")
	text, dec := DecodeText(raw)
	second := strings.LastIndex(text, "\uFFFD")
	esc, writeBack, ok := dec.Escape(text, func(at int) bool { return at == second })
	if !ok {
		t.Fatal("Escape refused")
	}
	if strings.Count(esc, "\uFFFD") != 1 || strings.LastIndex(esc, "\uFFFD") != second {
		t.Fatalf("the kept U+FFFD did not stay where it was: %q", esc)
	}
	// The escaped one comes back as its byte; the kept one as U+FFFD, because a value that held it
	// would have been masked with it.
	want := []byte("a\xffb c\uFFFDd\n\u00e9\u00e9\u00e9\n")
	if got := writeBack.Encode(esc); !bytes.Equal(got, want) {
		t.Errorf("Encode = % x, want % x", got, want)
	}
}

func TestEscapeAvoidsPrivateUseCharactersTheTextHolds(t *testing.T) {
	// The first run of 128 private-use characters is in use (a Nerd Font prompt glyph sits there),
	// so the escape must come from another run, and the glyph must be written back as itself.
	raw := []byte("prompt \ue000 \ue07f \uf7a0 \uf8ff and \xff\n\u00e9\u00e9\n")
	text, dec := DecodeText(raw)
	esc, writeBack, ok := dec.Escape(text, nil)
	if !ok {
		t.Fatal("Escape refused")
	}
	if got := writeBack.Encode(esc); !bytes.Equal(got, raw) {
		t.Errorf("private-use characters of the input or its stray byte were not written back:\n got % x\nwant % x", got, raw)
	}

	// Every run in use: Escape says it cannot, rather than writing one character back as a byte.
	var all strings.Builder
	for r := rune(0xE000); r <= 0xF8FF; r += escapeBlock {
		all.WriteRune(r)
	}
	all.WriteString("\xff \u00e9\u00e9\n")
	text, dec = DecodeText([]byte(all.String()))
	if _, _, ok := dec.Escape(text, nil); ok {
		t.Error("Escape claimed a run of private-use characters the text uses")
	}
}

func TestEscapeRefusesATextItDidNotDecode(t *testing.T) {
	_, dec := DecodeText([]byte("a\xffb\xfec \u00e9\u00e9\u00e9\n"))
	for _, other := range []string{"no replacement at all", "one \uFFFD only", "three \uFFFD\uFFFD\uFFFD"} {
		if _, _, ok := dec.Escape(other, nil); ok {
			t.Errorf("Escape accepted %q, which does not hold the two U+FFFD it recorded", other)
		}
	}
}

func TestDecodeStringLeavesValidUTF8AsItIs(t *testing.T) {
	s := "SSN 130" + enDash + "07" + enDash + "5728 and \uFFFD spelled out\n"
	got, dec := DecodeString(s)
	if unsafe.StringData(got) != unsafe.StringData(s) || dec.Encoding != EncodingUTF8 || dec.Replaced() != 0 {
		t.Errorf("valid UTF-8 was not returned as it is (copied, or read as %v with %d replaced)", dec.Encoding, dec.Replaced())
	}
	if got, dec := DecodeString("\uFEFFhello"); got != "hello" || dec.Encoding != EncodingUTF8BOM {
		t.Errorf("a byte order mark: %q read as %v, want \"hello\" as utf-8-bom", got, dec.Encoding)
	}
	raw := "note \xff\nSSN 130" + enDash + "07" + enDash + "5728\n"
	if got, dec := DecodeString(raw); got != perByte([]byte(raw)) || dec.Replaced() != 1 {
		t.Errorf("invalid UTF-8: %q (%d replaced), want DecodeText's reading", got, dec.Replaced())
	}
}

func TestReadFragmentReadsAPieceAsItsInput(t *testing.T) {
	_, latin := DecodeText([]byte("Jos\xe9 Garc\xeda\n"))
	if got := latin.ReadFragment("Jos\xe9"); got != "Jos\u00e9" {
		t.Errorf("single-byte fragment = %q, want %q", got, "Jos\u00e9")
	}
	_, u8 := DecodeText([]byte("a\xffb \u00e9\u00e9\n"))
	if got := u8.ReadFragment("a\xffb"); got != "a\uFFFDb" {
		t.Errorf("UTF-8 fragment = %q, want %q", got, "a\uFFFDb")
	}
	if got := latin.ReadFragment("already \u00e9"); got != "already \u00e9" {
		t.Errorf("a valid fragment was changed: %q", got)
	}
}

// TestSniffReadsUTF8WithAStrayByteAsText: the 512-byte sniff judges a mostly-UTF-8 window by the
// reader's rule. A Chinese UTF-8 file with one stray byte used to be skipped as binary when its name
// did not say it was text.
func TestSniffReadsUTF8WithAStrayByteAsText(t *testing.T) {
	zh := strings.Repeat("\u5f20\u4f1f\u7684\u793e\u4f1a\u4fdd\u969c\u53f7\u7801\u662f\u4fdd\u5bc6\u8d44\u6599\n", 12)
	ru := strings.Repeat("\u0423\u0432\u0430\u0436\u0430\u0435\u043c\u044b\u0439 \u043a\u043b\u0438\u0435\u043d\u0442\n", 20)
	for name, body := range map[string]string{"Chinese": zh, "Russian": ru} {
		buf := []byte("note \xff\nSSN 130-07-5728, jane.doe@example.com\n" + body)
		if len(buf) > 512 {
			buf = buf[:512]
		}
		if got := ClassifyTextBytes(buf); got != TextSniffText {
			t.Errorf("%s UTF-8 with one stray byte sniffed as %v, want text", name, got)
		}
		p := filepath.Join(t.TempDir(), "notes") // no extension: only the sniff decides
		if err := os.WriteFile(p, buf, 0o600); err != nil {
			t.Fatal(err)
		}
		if !NewPlainTextPreprocessorWithConfig(false).CanProcess(p) {
			t.Errorf("%s UTF-8 with one stray byte and no extension is not claimed as text", name)
		}
	}
	// Decoy: structureless high bytes stay binary (the window is not mostly UTF-8).
	if LooksLikeText(bytes.Repeat([]byte{0x81, 0x8D, 0x8F, 0x90, 0x9D, 0xC3, 0xF7, 0x85}, 16)) {
		t.Error("random high-byte binary must remain binary")
	}
}

// TestPlainTextProcessCarriesItsDecoding: the reader declares the one section the router would record
// anyway, carrying how it decoded the file, so the writer of the copy reads the decision instead of
// making one (#1254).
func TestPlainTextProcessCarriesItsDecoding(t *testing.T) {
	p := filepath.Join(t.TempDir(), "in.txt")
	raw := []byte("note \xff for the file\nSSN 130" + enDash + "07" + enDash + "5728 on file\n")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := NewPlainTextPreprocessorWithConfig(true).Process(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Text != perByte(raw) {
		t.Fatalf("Text = %q, want %q", got.Text, perByte(raw))
	}
	if len(got.Sections) != 1 {
		t.Fatalf("got %d sections, want 1", len(got.Sections))
	}
	s := got.Sections[0]
	if s.Name != "Plain Text Preprocessor" || s.Kind != SectionKindBody || s.Type != "" || s.SourceFile != "" || s.LineOffset != 0 {
		t.Errorf("section %+v is not the one the router records for a text file", s)
	}
	if unsafe.StringData(s.Text) != unsafe.StringData(got.Text) {
		t.Error("the section's text is a copy of the file's text, not a reference to it")
	}
	if s.Decoding == nil || s.Decoding.Encoding != EncodingUTF8 || s.Decoding.Replaced() != 1 {
		t.Fatalf("Decoding = %+v, want utf-8 with one byte replaced", s.Decoding)
	}
}

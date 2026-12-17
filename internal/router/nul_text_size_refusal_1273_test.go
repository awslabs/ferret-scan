// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
)

// A text file with a NUL byte in its first 512 bytes is refused as "text the tool was supposed to
// scan" below the size limit. Above the limit the same bytes were answered "not a type we read" by
// CanProcessType, so the size refusal was dropped in silence and --fail-on-incomplete exited 0
// (#1273). One mapping from the sniff verdict now serves both questions.
func TestOutcomeOfVerdictCoversEveryVerdict(t *testing.T) {
	cases := []struct {
		v    preprocessors.TextSniffVerdict
		want sniffOutcome
	}{
		{preprocessors.TextSniffText, sniffProcessable},
		{preprocessors.TextSniffTextWithNUL, sniffRefused},
		{preprocessors.TextSniffBinary, sniffUnsupported},
	}
	for _, c := range cases {
		if got := outcomeOfVerdict(c.v); got != c.want {
			t.Errorf("outcomeOfVerdict(%v) = %v, want %v", c.v, got, c.want)
		}
	}
}

func textWithNULAt(at int) []byte {
	b := bytes.Repeat([]byte("setting = a value for the payroll export, nothing personal\n"), 20)
	b[at] = 0
	return b
}

// CanProcessType must say true exactly when CanProcessFile either accepts the file or refuses it as
// text it could not read. Both are read from the same bytes, so a file in either state is a coverage
// loss when it is over the limit.
func TestCanProcessTypeAgreesWithCanProcessFile(t *testing.T) {
	dir := t.TempDir()
	utf16 := []byte{0xff, 0xfe}
	for _, r := range strings.Repeat("plain text in utf sixteen\n", 30) {
		utf16 = append(utf16, byte(r), 0)
	}
	files := []struct {
		name string
		body []byte
		want bool
	}{
		{"plain.txt", []byte("plain text\n"), true},
		{"empty.txt", nil, true},
		{"nul40.txt", textWithNULAt(40), true},
		{"nul40.log", textWithNULAt(40), true},
		{"nul40", textWithNULAt(40), true},
		{"nul511.txt", textWithNULAt(511), true},
		{"nul600.txt", textWithNULAt(600), true},
		{"utf16.txt", utf16, true},
		{"elf.bin", append([]byte("\x7fELF\x02\x01\x01\x00"), make([]byte, 600)...), false},
		{"zeros.dat", make([]byte, 600), false},
		{"pk.zip", append([]byte("PK\x03\x04"), bytes.Repeat([]byte{0x80, 0x01, 0xfe}, 300)...), false},
		{"binary.rtf", append([]byte("\x7fELF\x02\x01\x01\x00"), make([]byte, 600)...), true},
	}
	fr := newRouterForTest(t)
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		if err := os.WriteFile(p, f.body, 0o600); err != nil {
			t.Fatal(err)
		}
		ok, reason := fr.CanProcessFile(p, true)
		viaFile := ok || strings.HasPrefix(reason, ReasonRefusedNotText)
		viaType := CanProcessType(p, true)
		if viaType != f.want {
			t.Errorf("%s: CanProcessType = %v, want %v (CanProcessFile: %v %q)", f.name, viaType, f.want, ok, reason)
		}
		if viaType != viaFile {
			t.Errorf("%s: CanProcessType = %v but CanProcessFile gives ok=%v reason=%q", f.name, viaType, ok, reason)
		}
	}
}

// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package replacement

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/redactors"
)

// Built from pieces so the fixture is a card-SHAPED frame, not a literal number.
const trackPANDigits = "4111" + "1111" + "1111" + "1111"

func TestTrackPAN(t *testing.T) {
	for _, tc := range []struct {
		in         string
		start, end int
		ok         bool
	}{
		{"%B" + trackPANDigits + "^DOE/JANE^2512", 2, 18, true},
		{";" + trackPANDigits + "=25121011?", 1, 17, true},
		{"x" + trackPANDigits + "D2512", 1, 17, true},        // a tag 57 value: PAN first, then D and the expiry
		{"%B123456789012^X", 0, 0, false},                    // 12 digits: too short
		{"%B" + strings.Repeat("7", 20) + "^X", 0, 0, false}, // 20 digits: too long
		{"no digits at all", 0, 0, false},
		{"", 0, 0, false},
	} {
		s, e, ok := trackPAN(tc.in)
		if ok != tc.ok || (ok && (s != tc.start || e != tc.end)) {
			t.Errorf("trackPAN(%q) = %d,%d,%v; want %d,%d,%v", tc.in, s, e, ok, tc.start, tc.end, tc.ok)
		}
	}
}

func TestTrackHasName(t *testing.T) {
	v := "%B" + trackPANDigits + "^DOE/JANE^"
	if !trackHasName(v, 18) {
		t.Error("a '^' right after the PAN marks a Track 1 name")
	}
	if trackHasName(";"+trackPANDigits+"=2512", 17) {
		t.Error("a '=' after the PAN is Track 2, which has no name")
	}
	if trackHasName(trackPANDigits, len(trackPANDigits)) {
		t.Error("a PAN at the end of the value has nothing after it")
	}
}

func TestSyntheticTrackKeepsStructureAndDropsTheValues(t *testing.T) {
	const name = "DOE/JANE"
	frame := "%B" + trackPANDigits + "^" + name + "^25121011000000000000?"

	out := gen(t, frame, "CARD_TRACK_DATA", redactors.RedactionSynthetic)
	if len(out) != len(frame) {
		t.Fatalf("length changed: %q -> %q", frame, out)
	}
	for _, i := range []int{0, 1, 18, 19 + len(name), len(frame) - 1} { // % B ^ ^ ?
		if out[i] != frame[i] {
			t.Errorf("sentinel at %d changed: %q -> %q", i, frame, out)
		}
	}
	if strings.Contains(out, trackPANDigits) || strings.Contains(out, name) {
		t.Errorf("PAN or name survived: %q", out)
	}
	if out[2:6] != trackPANDigits[:4] {
		t.Errorf("the issuer prefix must be kept: %q", out)
	}
	pan := out[2:18]
	digits := make([]int, len(pan))
	for i := range pan {
		if pan[i] < '0' || pan[i] > '9' {
			t.Fatalf("PAN holds a non-digit: %q", pan)
		}
		digits[i] = int(pan[i] - '0')
	}
	if luhnCheck(digits[:len(digits)-1]) == digits[len(digits)-1] {
		t.Errorf("the synthetic PAN %q passes Luhn, so a re-scan would read it as a card", pan)
	}
	// Letters stay letters of the same case; the '/' separator stays.
	nm := out[19 : 19+len(name)]
	if nm[3] != '/' {
		t.Errorf("name separator lost: %q", nm)
	}
	for i := range nm {
		if i != 3 && (nm[i] < 'A' || nm[i] > 'Z') {
			t.Errorf("name byte %d is not an upper-case letter: %q", i, nm)
		}
	}

	// Copies lists what the rendering repeats: the sentinels and the issuer prefix, never the name.
	r := rend(t, frame, "CARD_TRACK_DATA", redactors.RedactionSynthetic)
	kept := map[int]bool{}
	for _, c := range r.Copies {
		for i := 0; i < c.Len; i++ {
			kept[c.In+i] = true
		}
	}
	for i := 2; i < 6; i++ {
		if !kept[i] {
			t.Errorf("issuer prefix byte %d is not listed as copied: %v", i, r.Copies)
		}
	}
	for i := 19; i < 19+len(name); i++ {
		if i != 22 && kept[i] {
			t.Errorf("name byte %d is redrawn, yet listed as copied: %v", i, r.Copies)
		}
	}
}

func TestSyntheticTrackWithoutAPANOnlyDrawsDigits(t *testing.T) {
	out := gen(t, "%B12^ABC^34?", "CARD_TRACK_DATA", redactors.RedactionSynthetic)
	if len(out) != len("%B12^ABC^34?") || out[0] != '%' || out[1] != 'B' || out[4] != '^' || !strings.HasSuffix(out[8:], "?") {
		t.Fatalf("structure changed: %q", out)
	}
	if out[5:8] != "ABC" {
		t.Errorf("without a PAN the letters are structural and must be kept: %q", out)
	}
}

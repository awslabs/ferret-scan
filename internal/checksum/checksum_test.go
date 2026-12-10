// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package checksum

import (
	"math"
	"math/big"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

// This package reads no file, no environment variable and no config
// directory, so no test here touches the user's ferret-scan files.

const (
	digitAlphabet = "0123456789"
	modAlphabet   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// ---------------------------------------------------------------------------
// Independent reference implementations. They are written differently from the
// package code (a left-to-right Luhn, group arithmetic instead of tables for
// Verhoeff, math/big for mod 97) so that the two can disagree.
// ---------------------------------------------------------------------------

func asciiDigits(s string) []int {
	var out []int
	for _, r := range s {
		if r >= '0' && r <= '9' {
			out = append(out, int(r-'0'))
		}
	}
	return out
}

func luhnRef(s string) bool {
	d := asciiDigits(s)
	if len(d) < 2 {
		return false
	}
	sum := 0
	for i, v := range d {
		// From the left, the check digit is at index len-1 and is not doubled;
		// the digit before it is, and so on.
		if (len(d)-1-i)%2 == 1 {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

// verhoeffMul multiplies two elements of D5: 0-4 are rotations, 5-9 reflections.
func verhoeffMul(a, b int) int {
	switch {
	case a < 5 && b < 5:
		return (a + b) % 5
	case a < 5:
		return (a+b)%5 + 5
	case b < 5:
		return ((a-b)%5+5)%5 + 5
	}
	return ((a-b)%5 + 5) % 5
}

func verhoeffRef(s string) bool {
	d := asciiDigits(s)
	if len(d) < 2 {
		return false
	}
	// The permutation of position 1 is fixed by the scheme; position i applies
	// it i times.
	base := [10]int{1, 5, 7, 6, 2, 8, 3, 0, 9, 4}
	c := 0
	for i := 0; i < len(d); i++ {
		v := d[len(d)-1-i]
		for k := 0; k < i%8; k++ {
			v = base[v]
		}
		c = verhoeffMul(c, v)
	}
	return c == 0
}

func mod97Ref(s string) bool {
	if len(s) < 3 {
		return false
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case isDigit(b):
			sb.WriteByte(b)
		case b >= 'A' && b <= 'Z':
			sb.WriteString(big.NewInt(int64(b-'A') + 10).String())
		default:
			return false
		}
	}
	n, _ := new(big.Int).SetString(sb.String(), 10)
	return new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

func iso11649Ref(s string) bool {
	if len(s) < 5 || len(s) > 25 || !strings.HasPrefix(s, "RF") || !isDigit(s[2]) || !isDigit(s[3]) {
		return false
	}
	return mod97Ref(s[4:] + s[:4])
}

// ---------------------------------------------------------------------------
// 1. Published vectors, each with an invalid twin one character away.
// ---------------------------------------------------------------------------

func TestPublishedVectors(t *testing.T) {
	tests := []struct {
		scheme string
		input  string
		want   bool
		note   string
	}{
		// luhn. 79927398713 is the example of the Luhn algorithm article on
		// Wikipedia; 7990000015 and its twin are the values of #1120 section 2.
		{Luhn, "7990000015", true, "valid"},
		{Luhn, "7990000016", false, "invalid twin: last digit"},
		{Luhn, "799-000-0015", true, "separators are dropped"},
		{Luhn, "79927398713", true, "Wikipedia Luhn example"},
		{Luhn, "79927398714", false, "invalid twin of the Wikipedia example"},
		{Luhn, "4255550107", true, "fictional 425-555-0107: a decoy that passes on purpose"},
		{Luhn, "4255550108", false, "twin of the decoy"},

		// verhoeff. 2363 and 236 -> check digit 3 are the example of the
		// Verhoeff algorithm article on Wikipedia; 999900001119 and its twin
		// are the values of #1120 section 2.
		{Verhoeff, "999900001119", true, "valid"},
		{Verhoeff, "999900001118", false, "invalid twin: last digit"},
		{Verhoeff, "2363", true, "Wikipedia Verhoeff example"},
		{Verhoeff, "2364", false, "invalid twin of the Wikipedia example"},

		// iso7064_mod97_10. 79444 is the value of #1120 section 2.
		{ISO7064Mod97_10, "79444", true, "valid"},
		{ISO7064Mod97_10, "79445", false, "invalid twin"},

		// iso11649. RF18539007547034 is the example of the ISO 11649 article
		// on Wikipedia; RF51EXAMPLE0001 is the value of #1120 section 2.
		{ISO11649, "RF51EXAMPLE0001", true, "valid"},
		{ISO11649, "RF52EXAMPLE0001", false, "invalid twin: check digit"},
		{ISO11649, "RF18539007547034", true, "Wikipedia ISO 11649 example"},
		{ISO11649, "RF18539007547035", false, "invalid twin of the Wikipedia example"},
	}
	for _, tt := range tests {
		t.Run(tt.scheme+"/"+tt.input, func(t *testing.T) {
			fn, ok := Lookup(tt.scheme)
			if !ok {
				t.Fatalf("Lookup(%q) not found", tt.scheme)
			}
			if got := fn(tt.input); got != tt.want {
				t.Errorf("%s(%q) = %v, want %v (%s)", tt.scheme, tt.input, got, tt.want, tt.note)
			}
		})
	}
}

// luhnCheckDigit returns the digit that makes payload+digit valid, found with
// the independent reference.
func luhnCheckDigit(t *testing.T, payload string, ref func(string) bool) string {
	t.Helper()
	for _, d := range digitAlphabet {
		if ref(payload + string(d)) {
			return string(d)
		}
	}
	t.Fatalf("no check digit for %q", payload)
	return ""
}

func TestIMEIShapedValuePassesLuhn(t *testing.T) {
	// An IMEI is 14 digits and a Luhn check digit. This one is built from the
	// algorithm on a made-up reporting body and serial, not copied from a
	// device.
	payload := "35999900123456"
	imei := payload + luhnCheckDigit(t, payload, luhnRef)
	if len(imei) != 15 {
		t.Fatalf("IMEI-shaped value %q has %d characters, want 15", imei, len(imei))
	}
	if !ValidLuhn(imei) {
		t.Errorf("ValidLuhn(%q) = false, want true", imei)
	}
	twin := imei[:14] + string(rune('0'+(int(imei[14]-'0')+1)%10))
	if ValidLuhn(twin) {
		t.Errorf("ValidLuhn(%q) = true for the invalid twin", twin)
	}
}

// ---------------------------------------------------------------------------
// 2. What each scheme catches, pinned by exhaustive loops.
// ---------------------------------------------------------------------------

// validDigitValues returns n valid values of lengths 2..16 for a digit scheme.
func validDigitValues(t *testing.T, ref func(string) bool, n int, seed uint64) []string {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 1))
	var out []string
	for len(out) < n {
		length := 1 + r.IntN(15) // payload length, so 2..16 with the check digit
		var sb strings.Builder
		for i := 0; i < length; i++ {
			sb.WriteByte(digitAlphabet[r.IntN(10)])
		}
		p := sb.String()
		out = append(out, p+luhnCheckDigit(t, p, ref))
	}
	return out
}

func TestSingleDigitChangeCaught(t *testing.T) {
	schemes := []struct {
		name string
		fn   Func
		ref  func(string) bool
	}{
		{Luhn, ValidLuhn, luhnRef},
		{Verhoeff, ValidVerhoeff, verhoeffRef},
	}
	for _, sc := range schemes {
		t.Run(sc.name, func(t *testing.T) {
			vals := validDigitValues(t, sc.ref, 400, 11)
			checked := 0
			for _, v := range vals {
				if !sc.fn(v) {
					t.Fatalf("generated value %q is not valid", v)
				}
				for i := 0; i < len(v); i++ {
					for _, d := range digitAlphabet {
						if byte(d) == v[i] {
							continue
						}
						w := v[:i] + string(d) + v[i+1:]
						checked++
						if sc.fn(w) {
							t.Fatalf("%s(%q) = true: one digit of valid %q changed at %d", sc.name, w, v, i)
						}
					}
				}
			}
			t.Logf("%s: %d single-digit changes of %d valid values, all invalid", sc.name, checked, len(vals))
		})
	}
}

// validModValues returns n valid mod-97 values with 1..12 payload characters
// of [0-9A-Z] followed by two check digits.
func validModValues(t *testing.T, n int, seed uint64) []string {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 2))
	var out []string
	for len(out) < n {
		length := 1 + r.IntN(12)
		b := make([]byte, length)
		for i := range b {
			b[i] = modAlphabet[r.IntN(36)]
		}
		found := false
		for k := 0; k < 100 && !found; k++ {
			v := string(b) + string([]byte{'0' + byte(k/10), '0' + byte(k%10)})
			if mod97Ref(v) {
				out = append(out, v)
				found = true
			}
		}
		if !found {
			t.Fatalf("no check digits for %q", b)
		}
	}
	return out
}

func TestMod97SameClassChangeCaught(t *testing.T) {
	vals := validModValues(t, 400, 21)
	checked := 0
	for _, v := range vals {
		if !ValidMod97_10(v) {
			t.Fatalf("generated value %q is not valid", v)
		}
		for i := 0; i < len(v); i++ {
			var class string
			if isDigit(v[i]) {
				class = modAlphabet[:10]
			} else {
				class = modAlphabet[10:]
			}
			for _, c := range class {
				if byte(c) == v[i] {
					continue
				}
				w := v[:i] + string(c) + v[i+1:]
				checked++
				if ValidMod97_10(w) {
					t.Fatalf("ValidMod97_10(%q) = true: one character of valid %q changed at %d", w, v, i)
				}
			}
		}
	}
	t.Logf("%d same-class changes of %d valid values, all invalid", checked, len(vals))
}

func TestISO11649SameClassChangeCaught(t *testing.T) {
	r := rand.New(rand.NewPCG(31, 3))
	checked := 0
	for n := 0; n < 300; n++ {
		body := make([]byte, 1+r.IntN(21))
		for i := range body {
			body[i] = modAlphabet[r.IntN(36)]
		}
		var v string
		for k := 0; k < 100; k++ {
			c := "RF" + string([]byte{'0' + byte(k/10), '0' + byte(k%10)}) + string(body)
			if iso11649Ref(c) {
				v = c
				break
			}
		}
		if v == "" {
			t.Fatalf("no check digits for %q", body)
		}
		if !ValidISO11649(v) {
			t.Fatalf("generated value %q is not valid", v)
		}
		// Positions 0 and 1 are the fixed prefix: changing them fails on the
		// prefix rule, which TestEdgeCases pins. Walk the check digits and body.
		for i := 2; i < len(v); i++ {
			class := modAlphabet[10:]
			if isDigit(v[i]) {
				class = modAlphabet[:10]
			}
			for _, c := range class {
				if byte(c) == v[i] {
					continue
				}
				w := v[:i] + string(c) + v[i+1:]
				checked++
				if ValidISO11649(w) {
					t.Fatalf("ValidISO11649(%q) = true: one character of valid %q changed at %d", w, v, i)
				}
			}
		}
	}
	t.Logf("%d same-class changes, all invalid", checked)
}

// TestMod97CrossClassLimit pins the documented limit: a letter stands for two
// decimal digits, so some digit-to-letter substitutions still pass. This is
// a property of the scheme, not a bug.
func TestMod97CrossClassLimit(t *testing.T) {
	const valid, changed = "000195", "0001G5"
	if !ValidMod97_10(valid) || !ValidMod97_10(changed) {
		t.Fatalf("limit pair %q -> %q: valid=%v changed=%v, want both true",
			valid, changed, ValidMod97_10(valid), ValidMod97_10(changed))
	}
	if !mod97Ref(valid) || !mod97Ref(changed) {
		t.Fatalf("the independent reference disagrees about %q / %q", valid, changed)
	}
	// And the rate is small: count the cross-class substitutions that pass over
	// the generated values, to back the 'about 1 in 100' of the package doc.
	vals := validModValues(t, 400, 41)
	pass, total := 0, 0
	for _, v := range vals {
		for i := 0; i < len(v); i++ {
			to := modAlphabet[10:] // a digit becomes a letter
			if !isDigit(v[i]) {
				to = modAlphabet[:10] // a letter becomes a digit
			}
			for _, c := range to {
				w := v[:i] + string(c) + v[i+1:]
				total++
				if ValidMod97_10(w) {
					pass++
				}
			}
		}
	}
	rate := 100 * float64(pass) / float64(total)
	t.Logf("cross-class substitutions passing: %d of %d (%.2f%%)", pass, total, rate)
	if pass == 0 {
		t.Error("no cross-class substitution passed: the documented limit is not reproduced")
	}
	if rate > 3 {
		t.Errorf("cross-class pass rate %.2f%% is far above the documented 'about 1 in 100'", rate)
	}
}

func TestVerhoeffCatchesEveryAdjacentSwap(t *testing.T) {
	vals := validDigitValues(t, verhoeffRef, 400, 51)
	checked := 0
	for _, v := range vals {
		for i := 0; i+1 < len(v); i++ {
			if v[i] == v[i+1] {
				continue
			}
			w := v[:i] + string([]byte{v[i+1], v[i]}) + v[i+2:]
			checked++
			if ValidVerhoeff(w) {
				t.Fatalf("ValidVerhoeff(%q) = true: adjacent swap at %d of valid %q", w, i, v)
			}
		}
	}
	t.Logf("%d adjacent swaps, all invalid", checked)
}

// TestLuhnAdjacentSwapLimit pins the documented limit: luhn misses 09 <-> 90
// and catches every other swap of two different adjacent digits.
func TestLuhnAdjacentSwapLimit(t *testing.T) {
	// 09 <-> 90 at the front of a value built from the algorithm.
	payload := "0910"
	v := payload + luhnCheckDigit(t, payload, luhnRef)
	w := "9010" + v[4:]
	if !ValidLuhn(v) || !ValidLuhn(w) {
		t.Errorf("09 <-> 90 swap %q -> %q: valid=%v/%v, want both true (documented limit)", v, w, ValidLuhn(v), ValidLuhn(w))
	}
	// Every other swap is caught.
	vals := validDigitValues(t, luhnRef, 400, 61)
	caught, missed := 0, 0
	for _, val := range vals {
		for i := 0; i+1 < len(val); i++ {
			if val[i] == val[i+1] {
				continue
			}
			x := val[:i] + string([]byte{val[i+1], val[i]}) + val[i+2:]
			pair := string([]byte{val[i], val[i+1]})
			if ValidLuhn(x) {
				missed++
				if pair != "09" && pair != "90" {
					t.Fatalf("ValidLuhn(%q) = true: swap of %q at %d of valid %q is not the documented 09/90 limit", x, pair, i, val)
				}
			} else {
				caught++
			}
		}
	}
	t.Logf("luhn swaps: %d caught, %d missed (only 09/90)", caught, missed)
	if caught == 0 {
		t.Error("no swap caught")
	}
}

// TestMod97SwapLimit pins the documented limit: an adjacent digit-letter swap
// can pass for the two mod-97 schemes.
func TestMod97SwapLimit(t *testing.T) {
	const valid, swapped = "01B56", "0B156"
	if !ValidMod97_10(valid) || !ValidMod97_10(swapped) {
		t.Errorf("swap pair %q <-> %q: valid=%v/%v, want both true (documented limit)", valid, swapped, ValidMod97_10(valid), ValidMod97_10(swapped))
	}
	// The same limit through iso11649.
	const rfValid, rfSwapped = "RF741B56", "RF74B156"
	if !ValidISO11649(rfValid) || !ValidISO11649(rfSwapped) || !iso11649Ref(rfValid) || !iso11649Ref(rfSwapped) {
		t.Errorf("swap pair %q <-> %q: want both valid (documented limit)", rfValid, rfSwapped)
	}
}

// ---------------------------------------------------------------------------
// 3. Pass rate of random strings.
// ---------------------------------------------------------------------------

func TestRandomPassRates(t *testing.T) {
	const n = 200000
	randStr := func(r *rand.Rand, prefix string, count int, alphabet string) string {
		b := make([]byte, 0, len(prefix)+count)
		b = append(b, prefix...)
		for i := 0; i < count; i++ {
			b = append(b, alphabet[r.IntN(len(alphabet))])
		}
		return string(b)
	}
	// want is the percentage; the three first rows are the measured table of
	// #1120 section 7; the mod-97 row has no row there and pins what this test
	// measured (1 in 97 is expected: 1.03%).
	rows := []struct {
		name string
		fn   Func
		gen  func(r *rand.Rand) string
		want float64
	}{
		{"luhn/10 digits", ValidLuhn, func(r *rand.Rand) string { return randStr(r, "", 10, digitAlphabet) }, 10.0},
		{"verhoeff/12 digits", ValidVerhoeff, func(r *rand.Rand) string { return randStr(r, "", 12, digitAlphabet) }, 10.0},
		{"iso11649/RF+2 digits+11", ValidISO11649, func(r *rand.Rand) string {
			return randStr(r, "RF", 2, digitAlphabet) + randStr(r, "", 11, modAlphabet)
		}, 1.0},
		{"iso7064_mod97_10/13 chars", ValidMod97_10, func(r *rand.Rand) string { return randStr(r, "", 13, modAlphabet) }, 1.07},
	}
	for i, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := rand.New(rand.NewPCG(2026, uint64(i)))
			pass := 0
			for k := 0; k < n; k++ {
				if row.fn(row.gen(r)) {
					pass++
				}
			}
			got := 100 * float64(pass) / n
			t.Logf("%s: %d of %d pass = %.3f%% (table %.1f%%)", row.name, pass, n, got, row.want)
			if math.Abs(got-row.want) > 1.0 {
				t.Errorf("pass rate %.3f%% is not within 1 point of %.1f%%", got, row.want)
			}
			// A narrower bound that fails a scheme that accepts too much or
			// too little by a fraction: statistical error at n=200000 is
			// below 0.07 points at 10%.
			if math.Abs(got-row.want) > 0.5 {
				t.Errorf("pass rate %.3f%% is not within 0.5 points of %.1f%%", got, row.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 4. The alphabet and edge cases decided in the package doc, one row each.
// ---------------------------------------------------------------------------

func TestEdgeCases(t *testing.T) {
	const (
		validLuhn = "7990000015"
		validVerh = "999900001119"
		validMod  = "79444"
		validRF   = "RF51EXAMPLE0001"
	)
	tests := []struct {
		name   string
		scheme string
		input  string
		want   bool
	}{
		{"empty/luhn", Luhn, "", false},
		{"empty/verhoeff", Verhoeff, "", false},
		{"empty/mod97", ISO7064Mod97_10, "", false},
		{"empty/iso11649", ISO11649, "", false},

		{"no digit/luhn", Luhn, "abcdef", false},
		{"no digit/verhoeff", Verhoeff, "abcdef", false},
		{"separators only/luhn", Luhn, "- - -", false},
		{"single digit zero/luhn", Luhn, "0", false},
		{"single digit zero/verhoeff", Verhoeff, "0", false},
		{"two zeros/luhn", Luhn, "00", true},
		{"two zeros/verhoeff", Verhoeff, "00", false}, // the check digit of 0 is 4, not 0
		{"zero and its check digit/verhoeff", Verhoeff, "04", true},
		{"luhn letters and separators dropped", Luhn, "ID 799-000-0015.", true},
		{"verhoeff separators dropped", Verhoeff, "9999 0000 1119", true},

		// Non-ASCII digits are dropped characters, never digits.
		{"arabic-indic only/luhn", Luhn, "\u0667\u0669\u0669\u0660\u0660\u0660\u0660\u0660\u0661\u0665", false},
		{"fullwidth only/luhn", Luhn, "\uff17\uff19\uff19\uff10\uff10\uff10\uff10\uff10\uff11\uff15", false},
		{"fullwidth only/verhoeff", Verhoeff, "\uff12\uff13\uff16\uff13", false},
		{"valid with an arabic-indic digit inserted/luhn", Luhn, validLuhn[:5] + "\u0663" + validLuhn[5:], true},
		{"valid with a fullwidth digit inserted/verhoeff", Verhoeff, validVerh[:3] + "\uff19" + validVerh[3:], true},
		{"fullwidth in mod97", ISO7064Mod97_10, "\uff17\uff19\uff14\uff14\uff14", false},

		// Strict alphabet [0-9A-Z] for the two mod-97 schemes.
		{"mod97 valid", ISO7064Mod97_10, validMod, true},
		{"mod97 lower case letter", ISO7064Mod97_10, "ab" + validMod, false},
		{"mod97 separator", ISO7064Mod97_10, "794-44", false},
		{"mod97 space", ISO7064Mod97_10, " 79444", false},
		{"mod97 non-ASCII letter", ISO7064Mod97_10, "\u00c9" + validMod, false},
		{"mod97 one char", ISO7064Mod97_10, "1", false},
		{"mod97 two chars", ISO7064Mod97_10, "01", false},
		{"mod97 minimum, three chars", ISO7064Mod97_10, "001", true},
		{"mod97 leading zeros keep the answer", ISO7064Mod97_10, "000" + validMod, true},

		// iso11649 shape.
		{"rf valid", ISO11649, validRF, true},
		{"rf lower-case prefix", ISO11649, "rf51EXAMPLE0001", false},
		{"rf lower-case body", ISO11649, "RF51example0001", false},
		{"rf without prefix", ISO11649, "51EXAMPLE0001", false},
		{"rf other prefix", ISO11649, "XF51EXAMPLE0001", false},
		{"rf letter in check digits", ISO11649, "RFAAEXAMPLE0001", false},
		{"rf with spaces", ISO11649, "RF51 EXAMPLE 0001", false},
		{"rf too short, 4 chars", ISO11649, "RF51", false},
		{"rf body of one char", ISO11649, "RF" + "00" + "1", false},
		{"rf prefix only", ISO11649, "RF", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn, ok := Lookup(tt.scheme)
			if !ok {
				t.Fatalf("Lookup(%q) not found", tt.scheme)
			}
			if got := fn(tt.input); got != tt.want {
				t.Errorf("%s(%q) = %v, want %v", tt.scheme, tt.input, got, tt.want)
			}
		})
	}
}

// TestISO11649LengthRange pins the 5..25 length range: a valid reference is
// built at each length from the independent reference.
func TestISO11649LengthRange(t *testing.T) {
	for bodyLen := 0; bodyLen <= 22; bodyLen++ {
		body := strings.Repeat("7", bodyLen)
		var v string
		for k := 0; k < 100; k++ {
			c := "RF" + string([]byte{'0' + byte(k/10), '0' + byte(k%10)}) + body
			if mod97Ref(c[4:] + c[:4]) {
				v = c
				break
			}
		}
		if v == "" {
			t.Fatalf("no check digits for body length %d", bodyLen)
		}
		want := bodyLen >= 1 && bodyLen <= 21
		if got := ValidISO11649(v); got != want {
			t.Errorf("body length %d (total %d): ValidISO11649(%q) = %v, want %v", bodyLen, len(v), v, got, want)
		}
	}
}

// TestLongInputs: no length panics or overflows, and the answers still agree
// with the big-integer reference where the reference is affordable.
func TestLongInputs(t *testing.T) {
	r := rand.New(rand.NewPCG(71, 7))
	// Agreement with math/big at a few thousand characters.
	for n := 0; n < 20; n++ {
		b := make([]byte, 3000+r.IntN(2000))
		for i := range b {
			b[i] = modAlphabet[r.IntN(36)]
		}
		s := string(b)
		for k := 0; k < 100; k++ {
			v := s + string([]byte{'0' + byte(k/10), '0' + byte(k%10)})
			if got, want := ValidMod97_10(v), mod97Ref(v); got != want {
				t.Fatalf("len %d: ValidMod97_10 = %v, reference %v", len(v), got, want)
			}
		}
	}
	// A few megabytes of digits: no panic, and a deterministic answer.
	big := strings.Repeat("7", 4<<20)
	for name, fn := range map[string]Func{
		Luhn: ValidLuhn, Verhoeff: ValidVerhoeff, ISO7064Mod97_10: ValidMod97_10, ISO11649: ValidISO11649,
	} {
		a, b := fn(big), fn(big)
		if a != b {
			t.Errorf("%s: two calls on the same long input disagree", name)
		}
	}
	// 4 MiB of one digit has a known Luhn answer through the reference on a
	// shorter string with the same structure; here only the absence of
	// overflow matters, and the long-valid case is: a long run of zeros for luhn.
	zeros := strings.Repeat("0", 4<<20)
	if !ValidLuhn(zeros) {
		t.Error("ValidLuhn(4 MiB of zeros) = false, want true (sum 0)")
	}
	if ValidMod97_10(zeros) {
		t.Error("ValidMod97_10(4 MiB of zeros) = true, want false (remainder 0)")
	}
}

// ---------------------------------------------------------------------------
// 5. The name list.
// ---------------------------------------------------------------------------

func TestNames(t *testing.T) {
	want := []string{"luhn", "verhoeff", "iso7064_mod97_10", "iso11649"}
	if got := Names(); !reflect.DeepEqual(got, want) {
		t.Errorf("Names() = %v, want %v", got, want)
	}
	// The returned slice is a copy.
	n := Names()
	n[0] = "changed"
	if got := Names(); got[0] != "luhn" {
		t.Errorf("modifying the result of Names() changed the list: %v", got)
	}
	for _, name := range want {
		if fn, ok := Lookup(name); !ok || fn == nil {
			t.Errorf("Lookup(%q) = %v, %v, want a function", name, fn != nil, ok)
		}
	}
	for _, bad := range []string{"mod11", "MOD11", "Luhn", "LUHN", " luhn", "luhn ", "iso7064", "iso_11649", "verhoef", "", "all"} {
		if fn, ok := Lookup(bad); ok || fn != nil {
			t.Errorf("Lookup(%q) accepted a name outside the closed list", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// 6. Fuzz targets: no panic, same answer for the same input, agreement with the
// independent reference. The seed corpus is given by f.Add; there is no
// testdata/fuzz directory.
// ---------------------------------------------------------------------------

func fuzzScheme(f *testing.F, fn Func, ref func(string) bool, seeds ...string) {
	for _, s := range seeds {
		f.Add(s)
	}
	f.Add("")
	f.Add("\u0667\u0669 \uff11")
	f.Add("\xff\xfe\x00 9 9")
	f.Fuzz(func(t *testing.T, s string) {
		got := fn(s)
		if again := fn(strings.Clone(s)); again != got {
			t.Fatalf("answer for %q changed between calls: %v then %v", s, got, again)
		}
		if want := ref(s); got != want {
			t.Fatalf("%q: got %v, independent reference %v", s, got, want)
		}
	})
}

func FuzzLuhn(f *testing.F) {
	fuzzScheme(f, ValidLuhn, luhnRef, "7990000015", "799-000-0015", "7990000016", "4255550107")
}

func FuzzVerhoeff(f *testing.F) {
	fuzzScheme(f, ValidVerhoeff, verhoeffRef, "999900001119", "999900001118", "2363")
}

func FuzzMod97(f *testing.F) {
	fuzzScheme(f, ValidMod97_10, mod97Ref, "79444", "79445", "ab79444", "0001G5")
}

func FuzzISO11649(f *testing.F) {
	fuzzScheme(f, ValidISO11649, iso11649Ref, "RF51EXAMPLE0001", "RF52EXAMPLE0001", "RF18539007547034", "rf51example0001")
}

// ---------------------------------------------------------------------------
// 7. Allocation guard: a valid ASCII input allocates nothing, so the step-3
// validator can call a Func on a hot path once per regex match.
// ---------------------------------------------------------------------------

func TestNoAllocationPerCall(t *testing.T) {
	inputs := map[string]string{
		Luhn:            "799-000-0015",
		Verhoeff:        "999900001119",
		ISO7064Mod97_10: "79444",
		ISO11649:        "RF51EXAMPLE0001",
	}
	for _, name := range Names() {
		t.Run(name, func(t *testing.T) {
			fn, ok := Lookup(name)
			if !ok {
				t.Fatalf("Lookup(%q) not found", name)
			}
			in := inputs[name]
			if !fn(in) {
				t.Fatalf("%s(%q) = false, the guard needs a valid input", name, in)
			}
			var sink bool
			allocs := testing.AllocsPerRun(1000, func() { sink = fn(in) })
			_ = sink
			if allocs != 0 {
				t.Errorf("%s allocates %v per call on a valid ASCII input, want 0", name, allocs)
			}
			// An invalid input must not allocate either.
			bad := in[:len(in)-1] + "x"
			allocs = testing.AllocsPerRun(1000, func() { sink = fn(bad) })
			if allocs != 0 {
				t.Errorf("%s allocates %v per call on an invalid input, want 0", name, allocs)
			}
		})
	}
}

// TestAgreeWithReference cross-checks every Func against the independent
// reference on random short strings drawn from a mixed alphabet.
func TestAgreeWithReference(t *testing.T) {
	r := rand.New(rand.NewPCG(81, 8))
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-ab \u0663"
	runes := []rune(alphabet)
	for n := 0; n < 20000; n++ {
		l := r.IntN(30)
		var sb strings.Builder
		if r.IntN(4) == 0 {
			sb.WriteString("RF")
		}
		for i := 0; i < l; i++ {
			sb.WriteRune(runes[r.IntN(len(runes))])
		}
		s := sb.String()
		if ValidLuhn(s) != luhnRef(s) || ValidVerhoeff(s) != verhoeffRef(s) ||
			ValidMod97_10(s) != mod97Ref(s) || ValidISO11649(s) != iso11649Ref(s) {
			t.Fatalf("a Func disagrees with the reference on %q", s)
		}
	}
}

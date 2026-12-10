// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package checksum holds the four check-digit schemes that an opt-in custom
// data type may name in its `checksum:` field (#1150, design note
// docs/proposals/CUSTOM_DATA_TYPES.md section 3, step 1 of 8).
//
// The package is self-contained and changes no scanner behaviour: nothing
// calls it yet. Step 2 (the config loader) asks Names and Lookup whether a
// declared name is one of the four, and step 3 (the CUSTOM_TYPES validator)
// calls the function Lookup returned once per regex match.
//
// # The closed list
//
// Exactly four names, in this order (Names returns them in this order, so a
// load error can list them stably):
//
//	luhn              the digits of the input, every other character dropped;
//	                  valid when the weighted sum is 0 mod 10.
//	verhoeff          the dihedral-group D5 scheme, same digit extraction.
//	iso7064_mod97_10  characters [0-9A-Z], A=10 ... Z=35; valid when the
//	                  number the characters spell is 1 mod 97.
//	iso11649          the same after the first four characters move to the end
//	                  (the structured creditor reference, "RF" + 2 check digits
//	                  + 1 to 21 characters).
//
// `mod11` is NOT shipped: every string that satisfies the usual weighting is
// also a valid ISBN-10, so a mod-11 gate cannot tell an organisation's
// identifier from a book number (design note section 3).
//
// # Decisions on the cases the design leaves open
//
//   - Empty input, and input with fewer than the minimum characters, is
//     invalid for every scheme. A string with no digit at all is invalid for
//     luhn and verhoeff: "other characters dropped" must not leave an empty
//     digit string that sums to 0. Minimum: 2 digits for luhn and verhoeff (a
//     payload digit and the check digit), 3 characters for iso7064_mod97_10
//     (one payload character and two check digits), 5 for iso11649.
//   - luhn and verhoeff drop every character that is not an ASCII digit 0 to
//     9, so separators ("-", " ") are fine. A digit of another script
//     (Arabic-Indic, full-width, ...) is a dropped character, never a digit:
//     inserting one into a valid value does not change the answer, and a
//     string made only of them is invalid.
//   - iso7064_mod97_10 and iso11649 have a strict alphabet [0-9A-Z]. Any other
//     character, including a lower-case letter, a space, a separator or a
//     non-ASCII letter, makes the input invalid. The caller normalises case
//     and strips separators (the `(?P<check>...)` group of a custom pattern)
//     before asking; the package does not guess.
//   - iso11649 requires the literal prefix "RF", two decimal digits right
//     after it, and a total length of 5 to 25 characters (the prefix, the two
//     check digits and 1 to 21 characters of [0-9A-Z]), which is the
//     `RF[0-9]{2}[0-9A-Z]{1,21}` shape of the standard.
//   - Very long input is fine. The mod-97 remainder is carried one character
//     at a time (rem*10+digit, or rem*100+value for a letter, reduced mod 97
//     after each step), so no big integer, no digit string and no overflow:
//     the remainder stays below 97 and the largest intermediate is 9635
//     (96*100 + 35, a Z after a remainder of 96). The luhn sum grows by at
//     most 9 per digit and cannot overflow an int on any input that fits in
//     memory.
//
// # What each scheme catches, and what it does not
//
//   - luhn: every change of one digit to another digit. An adjacent swap of
//     two different digits, except the pair 09 and 90, which it misses.
//   - verhoeff: every change of one digit to another digit, and every swap of
//     two different adjacent digits.
//   - iso7064_mod97_10 and iso11649: every change of a digit to another digit
//     and of a letter to another letter. NOT every change between classes: a
//     letter stands for two decimal digits, so about 1 substitution in 100 of
//     a digit by a letter (or a letter by a digit) still passes. Some swaps of
//     an adjacent digit and letter pass too. Transposition detection is not
//     claimed for these two.
//
// Each of these claims is pinned by an exhaustive loop in checksum_test.go.
//
// # A checksum alone is not evidence
//
// A valid check digit tells you the string is well formed, not that it is the
// identifier you are looking for. Issue #1120 (section 7a) measured it:
// on 9.4 MB of public text a bare ten-digit pattern matched 430 times and the
// Luhn check alone let 42 of them through, while a keyword gate let none
// through. A random digit string of n digits passes luhn and verhoeff one time
// in 10, and a random mod-97 string one time in 97. The checksum narrows the
// matches of a pattern that already has a label or a distinctive shape; it
// does not replace one.
//
// # API
//
// The smallest surface that serves both callers: Names (stable order),
// Lookup (name to a Func, resolved once at load time) and the four Funcs. A
// Func takes a string and returns a bool; it neither allocates nor panics on
// any input, valid or not.
package checksum

// Canonical scheme names, as written in a custom type's `checksum:` field.
const (
	Luhn            = "luhn"
	Verhoeff        = "verhoeff"
	ISO7064Mod97_10 = "iso7064_mod97_10"
	ISO11649        = "iso11649"
)

// Func reports whether s satisfies one scheme. It is safe for concurrent use.
type Func func(s string) bool

// names is the closed list, in documentation order. It is never exposed
// directly, so a caller cannot change it.
var names = [...]string{Luhn, Verhoeff, ISO7064Mod97_10, ISO11649}

// Names returns the four valid scheme names in the documented order. Each call
// returns a new slice, so the caller may keep or modify it.
func Names() []string {
	out := make([]string, len(names))
	copy(out, names[:])
	return out
}

// Lookup returns the Func of the named scheme, and false for any other name
// (including "mod11", an upper-case spelling, or the empty string). Matching
// is exact: the config loader decides whether to fold case before it asks.
func Lookup(name string) (Func, bool) {
	switch name {
	case Luhn:
		return ValidLuhn, true
	case Verhoeff:
		return ValidVerhoeff, true
	case ISO7064Mod97_10:
		return ValidMod97_10, true
	case ISO11649:
		return ValidISO11649, true
	}
	return nil, false
}

// ValidLuhn reports whether the ASCII digits of s, every other character
// dropped, have a Luhn sum of 0 mod 10. At least 2 digits are required.
func ValidLuhn(s string) bool {
	sum, digits := 0, 0
	// Walk the bytes from the right. A byte of a multi-byte UTF-8 sequence is
	// always >= 0x80, so it is never mistaken for an ASCII digit.
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if c < '0' || c > '9' {
			continue
		}
		d := int(c - '0')
		if digits%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		digits++
	}
	return digits >= 2 && sum%10 == 0
}

// Verhoeff tables: d is the multiplication table of the dihedral group D5, p
// the position permutation, applied to the digits from the right.
var (
	verhoeffD = [10][10]uint8{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]uint8{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
		{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

// ValidVerhoeff reports whether the ASCII digits of s, every other character
// dropped, satisfy the Verhoeff scheme. At least 2 digits are required.
func ValidVerhoeff(s string) bool {
	var c uint8
	digits := 0
	for i := len(s) - 1; i >= 0; i-- {
		b := s[i]
		if b < '0' || b > '9' {
			continue
		}
		c = verhoeffD[c][verhoeffP[digits%8][b-'0']]
		digits++
	}
	return digits >= 2 && c == 0
}

// modAdd folds one character of the [0-9A-Z] alphabet into the running
// remainder: a digit is one decimal place, a letter (10 to 35) is two. ok is
// false for a character outside the alphabet.
func modAdd(rem int, b byte) (int, bool) {
	switch {
	case b >= '0' && b <= '9':
		return (rem*10 + int(b-'0')) % 97, true
	case b >= 'A' && b <= 'Z':
		return (rem*100 + int(b-'A') + 10) % 97, true
	}
	return 0, false
}

// ValidMod97_10 reports whether s, made only of [0-9A-Z] (A=10 ... Z=35),
// spells a number that is 1 mod 97. At least 3 characters are required.
func ValidMod97_10(s string) bool {
	if len(s) < 3 {
		return false
	}
	rem := 0
	for i := 0; i < len(s); i++ {
		var ok bool
		if rem, ok = modAdd(rem, s[i]); !ok {
			return false
		}
	}
	return rem == 1
}

// ValidISO11649 reports whether s is a structured creditor reference: the
// prefix "RF", two decimal digits, then 1 to 21 characters of [0-9A-Z], with
// the first four characters moved to the end the number is 1 mod 97.
func ValidISO11649(s string) bool {
	if len(s) < 5 || len(s) > 25 {
		return false
	}
	if s[0] != 'R' || s[1] != 'F' || s[2] < '0' || s[2] > '9' || s[3] < '0' || s[3] > '9' {
		return false
	}
	rem := 0
	for i := 4; i < len(s); i++ {
		var ok bool
		if rem, ok = modAdd(rem, s[i]); !ok {
			return false
		}
	}
	for i := 0; i < 4; i++ {
		rem, _ = modAdd(rem, s[i]) // the prefix and check digits are in the alphabet
	}
	return rem == 1
}

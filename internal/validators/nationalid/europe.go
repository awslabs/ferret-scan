// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nationalid

import (
	"regexp"
	"strings"
)

// The European rows of #1115: personal identity, social-security and tax numbers whose check
// algorithm is public. Each row is one scheme in the table below: its printed shapes, its structural
// and check-digit rule (the same split as the Americas rows: shapeOK is length, alphabet and
// birth date, checkOK is the check digit alone), and, for DrawSynthetic, how to make a replacement
// that fails the SHAPE (a labelled value whose check digit fails is reported at LOW, so a copy must
// not even be shaped like one).
//
// Rows with no check digit at all (DK_CPR since 2007, GB_NINO) are label-only: they are reported
// at confidenceNoCheck with the same value as a published ceiling, so a MEDIUM finding can never be
// lifted to HIGH by a document-context boost.

// Type names of the European rows. The names are final: they are the Match.Type, the hash's type
// component and the SARIF ruleId.
const (
	TypeESDNI       = "ES_DNI"            // Spain, Documento Nacional de Identidad (NIF of a citizen)
	TypeESNIE       = "ES_NIE"            // Spain, Número de Identidad de Extranjero
	TypeITCF        = "IT_CODICE_FISCALE" // Italy, Codice Fiscale (a person's)
	TypeFIHETU      = "FI_HETU"           // Finland, henkilötunnus
	TypeCHAHV       = "CH_AHV"            // Switzerland, AHV/AVS number (13 digits)
	TypePLPESEL     = "PL_PESEL"          // Poland, PESEL
	TypeDESteuerID  = "DE_STEUER_ID"      // Germany, Steuerliche Identifikationsnummer
	TypeFRNIR       = "FR_NIR"            // France, numéro de sécurité sociale (NIR)
	TypeSEPNR       = "SE_PERSONNUMMER"   // Sweden, personnummer and samordningsnummer (10 or 12 digits)
	TypeNLBSN       = "NL_BSN"            // Netherlands, burgerservicenummer
	TypeHROIB       = "HR_OIB"            // Croatia, osobni identifikacijski broj
	TypeDKCPR       = "DK_CPR"            // Denmark, CPR-nummer (no check digit since 2007)
	TypeGBNINO      = "GB_NINO"           // United Kingdom, National Insurance number (no check digit)
	TypeBENRN       = "BE_NRN"            // Belgium, Rijksregisternummer / numéro de registre national
	TypeNOFNR       = "NO_FNR"            // Norway, fødselsnummer and D-nummer
	TypeTRKimlik    = "TR_KIMLIK"         // Türkiye, T.C. Kimlik Numarası
	TypeBGEGN       = "BG_EGN"            // Bulgaria, ЕГН
	TypeROCNP       = "RO_CNP"            // Romania, cod numeric personal
	TypeEEIsikukood = "EE_ISIKUKOOD"      // Estonia, isikukood
)

// confidenceNoCheck is the confidence of a labelled value of a scheme with no check digit: the
// structure and the label are all the evidence there is, so it stays MEDIUM.
const confidenceNoCheck = 70.0

// scheme is one European row.
type scheme struct {
	typ     string
	country string
	re      *regexp.Regexp
	// assess is assess() for the type: c is canonical (digits and upper-case letters).
	assess func(c string) (shapeOK, checkOK bool)
	// noCheck marks a scheme with no check digit: checkOK is always true and the finding is capped
	// at confidenceNoCheck.
	noCheck bool
	// soft marks a scheme whose check digit is a legacy rule: a failing value is reported at
	// confidenceNoCheck (apac.go), not LOW.
	soft bool
	// lowCap, when it returns true for the canonical value, holds the finding at confidenceRegister
	// (a number on a public register: apac.go).
	lowCap func(c string) bool
	// breakShape rewrites a canonical synthetic replacement so that it fails the shape, for the
	// positions the default "000" lead does not already break. nil: the lead does.
	breakShape func(b []byte)
}

// zeroMonth returns a breakShape that writes "00" at positions i and i+1 (a month that never exists).
func zeroMonth(i int) func(b []byte) {
	return func(b []byte) {
		if len(b) > i+1 {
			b[i], b[i+1] = '0', '0'
		}
	}
}

// europe is the table. Order is the order of Types.
var europe = []scheme{
	{typ: TypeESDNI, country: "ES", assess: assessDNI,
		re:         regexp.MustCompile(`\d{8}[- ]?[A-Za-z]|\d{2}\.\d{3}\.\d{3}[- ]?[A-Za-z]`),
		breakShape: func(b []byte) { b[len(b)-1] = 'I' }}, // no DNI letter is I
	{typ: TypeESNIE, country: "ES", assess: assessNIE,
		re:         regexp.MustCompile(`[XYZxyz][- ]?\d{7}[- ]?[A-Za-z]`),
		breakShape: func(b []byte) { b[len(b)-1] = 'I' }},
	{typ: TypeITCF, country: "IT", assess: assessCF,
		re: regexp.MustCompile(`[A-Za-z]{6}[0-9LMNPQRSTUVlmnpqrstuv]{2}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{2}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{3}[A-Za-z]`),
		breakShape: func(b []byte) { // no month letter is Z
			if len(b) > 8 {
				b[8] = 'Z'
			}
		}},
	{typ: TypeFIHETU, country: "FI", assess: assessHETU,
		re:         regexp.MustCompile(`\d{6}[-+A-FU-Ya-fu-y]\d{3}[0-9A-Ya-y]`),
		breakShape: zeroMonth(2)},
	{typ: TypeCHAHV, country: "CH", assess: assessAHV,
		re: regexp.MustCompile(`756[. ]?\d{4}[. ]?\d{4}[. ]?\d{2}`)}, // the "000" lead breaks the 756
	{typ: TypePLPESEL, country: "PL", assess: assessPESEL,
		re: regexp.MustCompile(`\d{11}`), breakShape: zeroMonth(2)},
	{typ: TypeDESteuerID, country: "DE", assess: assessSteuerID,
		re: regexp.MustCompile(`\d{2} \d{3} \d{3} \d{3}|\d{2}/\d{3}/\d{3}/\d{3}|\d{11}`)}, // a leading 0 is never issued
	{typ: TypeFRNIR, country: "FR", assess: assessNIR,
		re: regexp.MustCompile(`[1-478] ?\d{2} ?\d{2} ?(?:\d{2}|2[ABab]) ?\d{3} ?\d{3} ?\d{2}`)}, // sex 0 never exists
	{typ: TypeSEPNR, country: "SE", assess: assessPersonnummer,
		re: regexp.MustCompile(`\d{6}[-+]\d{4}|\d{8}[-+]?\d{4}|\d{10}`),
		breakShape: func(b []byte) {
			if len(b) == 12 {
				zeroMonth(4)(b)
			} else {
				zeroMonth(2)(b)
			}
		}},
	{typ: TypeNLBSN, country: "NL", assess: assessBSN,
		re: regexp.MustCompile(`\d{4}\.\d{2}\.\d{3}|\d{3}[ .-]\d{3}[ .-]\d{3}|\d{9}`)},
	{typ: TypeHROIB, country: "HR", assess: assessOIB, re: regexp.MustCompile(`\d{11}`)},
	{typ: TypeDKCPR, country: "DK", assess: assessCPR, noCheck: true,
		re: regexp.MustCompile(`\d{6}-\d{4}|\d{10}`), breakShape: zeroMonth(2)},
	{typ: TypeGBNINO, country: "GB", assess: assessNINO, noCheck: true,
		re: regexp.MustCompile(`[A-Za-z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-Da-d]`),
		breakShape: func(b []byte) { // no prefix starts with Q
			if len(b) > 1 {
				b[0], b[1] = 'Q', 'Q'
			}
		}},
	{typ: TypeBENRN, country: "BE", assess: assessNRN,
		re: regexp.MustCompile(`\d{2}\.\d{2}\.\d{2}-\d{3}\.\d{2}|\d{11}`),
		breakShape: func(b []byte) { // month 99 never exists
			if len(b) > 3 {
				b[2], b[3] = '9', '9'
			}
		}},
	{typ: TypeNOFNR, country: "NO", assess: assessFNR,
		re: regexp.MustCompile(`\d{6} ?\d{5}`),
		breakShape: func(b []byte) {
			if len(b) > 3 {
				b[2], b[3] = '9', '9'
			}
		}},
	{typ: TypeTRKimlik, country: "TR", assess: assessKimlik, re: regexp.MustCompile(`\d{11}`)}, // a leading 0 is never issued
	{typ: TypeBGEGN, country: "BG", assess: assessEGN, re: regexp.MustCompile(`\d{10}`), breakShape: zeroMonth(2)},
	{typ: TypeROCNP, country: "RO", assess: assessCNP, re: regexp.MustCompile(`\d{13}`)},             // sex 0 never exists
	{typ: TypeEEIsikukood, country: "EE", assess: assessIsikukood, re: regexp.MustCompile(`\d{11}`)}, // the lead 0 is not a sex digit
}

// schemes is every table-driven row: the European rows, then the Asia-Pacific ones (apac.go).
var schemes = append(append([]scheme(nil), europe...), apac...)

var schemeByType = func() map[string]*scheme {
	m := make(map[string]*scheme, len(schemes))
	for i := range schemes {
		m[schemes[i].typ] = &schemes[i]
	}
	return m
}()

// atoi parses a string of decimal digits (the caller has checked it).
func atoi(s string) int64 {
	var n int64
	for i := 0; i < len(s); i++ {
		n = n*10 + int64(s[i]-'0')
	}
	return n
}

func atoi2(s string, i int) int { return int(s[i]-'0')*10 + int(s[i+1]-'0') }

// validYMD reports whether a day exists in the month, taking a year divisible by four as a leap year
// (a two-digit year hides its century, so 1900 is read as a leap year: a 29 February 1900 passes).
func validYMD(yy, mm, dd int) bool {
	if mm < 1 || mm > 12 || dd < 1 {
		return false
	}
	days := [13]int{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[mm]
	if mm == 2 && yy%4 != 0 {
		days = 28
	}
	return dd <= days
}

// weighted returns the sum of digit(c[i]) * w[i] over len(w) leading digits of c.
func weighted(c string, w []int) int {
	sum := 0
	for i, x := range w {
		sum += int(c[i]-'0') * x
	}
	return sum
}

// iso7064Mod11_10 returns the ISO 7064 MOD 11,10 check digit of a digit string: the Croatian OIB and
// the German Steuer-IdNr both use it over their first ten digits.
func iso7064Mod11_10(c string) byte {
	p := 10
	for i := 0; i < len(c); i++ {
		s := (int(c[i]-'0') + p) % 10
		if s == 0 {
			s = 10
		}
		p = s * 2 % 11
	}
	return byte('0' + (11-p)%10) // #nosec G115 -- a decimal digit
}

const dniLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

// assessDNI: eight digits and the letter dniLetters[n mod 23].
func assessDNI(c string) (shapeOK, checkOK bool) {
	if len(c) != 9 || !allDigits(c[:8]) || strings.IndexByte(dniLetters, c[8]) < 0 {
		return false, false
	}
	return true, dniLetters[atoi(c[:8])%23] == c[8]
}

// assessNIE: X, Y or Z (as 0, 1, 2), seven digits and the DNI letter of the resulting number.
func assessNIE(c string) (shapeOK, checkOK bool) {
	if len(c) != 9 || (c[0] != 'X' && c[0] != 'Y' && c[0] != 'Z') || !allDigits(c[1:8]) ||
		strings.IndexByte(dniLetters, c[8]) < 0 {
		return false, false
	}
	n := int64(c[0]-'X')*10000000 + atoi(c[1:8])
	return true, dniLetters[n%23] == c[8]
}

// cfOdd is the Codice Fiscale's value of a character at an odd position (1st, 3rd, ...), indexed by
// letter; a digit d has the value of the letter 'A'+d.
var cfOdd = [26]int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23}

// cfDigit returns the digit a Codice Fiscale position holds: a digit, or one of the letters
// LMNPQRSTUV that stand in for 0-9 when two people would otherwise share a code (omocodia). -1: neither.
func cfDigit(c byte) int {
	if isDigit(c) {
		return int(c - '0')
	}
	return strings.IndexByte("LMNPQRSTUV", c)
}

// assessCF: sixteen symbols, a birth date (a month letter from ABCDEHLMPRST, a day 1-31 plus 40 for
// a woman) and the odd/even weighted check letter.
func assessCF(c string) (shapeOK, checkOK bool) {
	if len(c) != 16 {
		return false, false
	}
	for i := 0; i < 6; i++ {
		if !isUpper(c[i]) {
			return false, false
		}
	}
	for _, i := range []int{6, 7, 9, 10, 12, 13, 14} {
		if cfDigit(c[i]) < 0 {
			return false, false
		}
	}
	month := strings.IndexByte("ABCDEHLMPRST", c[8]) + 1
	day := cfDigit(c[9])*10 + cfDigit(c[10])
	if day > 40 {
		day -= 40
	}
	if month == 0 || !validYMD(cfDigit(c[6])*10+cfDigit(c[7]), month, day) || !isUpper(c[11]) || !isUpper(c[15]) {
		return false, false
	}
	sum := 0
	for i := 0; i < 15; i++ {
		ch := c[i]
		switch {
		case i%2 == 0 && isDigit(ch):
			sum += cfOdd[ch-'0']
		case i%2 == 0:
			sum += cfOdd[ch-'A']
		case isDigit(ch):
			sum += int(ch - '0')
		default:
			sum += int(ch - 'A')
		}
	}
	return true, byte('A'+sum%26) == c[15] // #nosec G115 -- sum%26 is 0..25
}

const hetuChars = "0123456789ABCDEFHJKLMNPRSTUVWXY"

// assessHETU: ddmmyy, the century sign (- + A-F U-Y; canonical keeps a letter sign, drops - and +),
// a three-digit individual number and the check character hetuChars[(ddmmyyiii) mod 31].
func assessHETU(c string) (shapeOK, checkOK bool) {
	if len(c) == 11 {
		if strings.IndexByte("ABCDEFUVWXY", c[6]) < 0 {
			return false, false
		}
		c = c[:6] + c[7:]
	}
	if len(c) != 10 || !allDigits(c[:9]) || !validYMD(atoi2(c, 4), atoi2(c, 2), atoi2(c, 0)) ||
		strings.IndexByte(hetuChars, c[9]) < 0 {
		return false, false
	}
	return true, hetuChars[atoi(c[:9])%31] == c[9]
}

// assessAHV: 756, nine digits and an EAN-13 check digit.
func assessAHV(c string) (shapeOK, checkOK bool) {
	if len(c) != 13 || !allDigits(c) || c[:3] != "756" {
		return false, false
	}
	sum := 0
	for i := 0; i < 12; i++ {
		d := int(c[i] - '0')
		if i%2 == 1 {
			d *= 3
		}
		sum += d
	}
	return true, int(c[12]-'0') == (10-sum%10)%10
}

// leapYear is the Gregorian rule, for the PESEL's full year.
func leapYear(y int) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }

// assessPESEL: yymmdd with the century in the month (+0 1900s, +20 2000s, +40 2100s, +60 2200s,
// +80 1800s), a serial, a sex digit and a check digit over weights 1,3,7,9.
func assessPESEL(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) {
		return false, false
	}
	yy, mm, dd := atoi2(c, 0), atoi2(c, 2), atoi2(c, 4)
	century := [5]int{1900, 2000, 2100, 2200, 1800}[mm/20%5]
	mm %= 20
	if mm < 1 || mm > 12 || dd < 1 {
		return false, false
	}
	days := [13]int{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[mm]
	if mm == 2 && !leapYear(century+yy) {
		days = 28
	}
	if dd > days {
		return false, false
	}
	sum := weighted(c, []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3})
	return true, int(c[10]-'0') == (10-sum%10)%10
}

// assessSteuerID: eleven digits, no leading 0, and in the first ten exactly one digit repeated (twice,
// or three times but not in a row), then the MOD 11,10 check digit.
func assessSteuerID(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) || c[0] == '0' {
		return false, false
	}
	var count [10]int
	for i := 0; i < 10; i++ {
		count[c[i]-'0']++
	}
	repeated := 0
	for d, n := range count {
		switch {
		case n > 3:
			return false, false
		case n >= 2:
			repeated++
			if n == 3 {
				for i := 0; i+2 < 10; i++ {
					if int(c[i]-'0') == d && int(c[i+1]-'0') == d && int(c[i+2]-'0') == d {
						return false, false
					}
				}
			}
		}
	}
	if repeated != 1 {
		return false, false
	}
	return true, iso7064Mod11_10(c[:10]) == c[10]
}

// assessNIR: sex 1-4, 7 or 8, a birth year and month (01-12, 20-42 or 50-99 for a person with no known
// month), a department (01-95, 2A, 2B, 97-99), commune and order digits, and the key 97 - n mod 97
// over the thirteen digits, with 2A read as 19 and 2B as 18.
func assessNIR(c string) (shapeOK, checkOK bool) {
	if len(c) != 15 || c[0] < '1' || c[0] > '8' || c[0] == '5' || c[0] == '6' {
		return false, false
	}
	if !allDigits(c[:5]) || !allDigits(c[7:]) {
		return false, false
	}
	if mm := atoi2(c, 3); mm < 1 || (mm > 12 && mm < 20) || (mm > 42 && mm < 50) {
		return false, false
	}
	dept := c[5:7]
	base := c[:13]
	switch {
	case dept == "2A":
		base = c[:5] + "19" + c[7:13]
	case dept == "2B":
		base = c[:5] + "18" + c[7:13]
	case !allDigits(dept) || dept == "00" || dept == "96":
		return false, false
	}
	key := 97 - atoi(base)%97
	return true, key == atoi(c[13:])
}

// assessPersonnummer: ten digits (yymmdd, a three-digit serial and a Luhn digit) or twelve with the
// century first. A samordningsnummer adds 60 to the day.
func assessPersonnummer(c string) (shapeOK, checkOK bool) {
	s := c
	switch len(c) {
	case 12:
		if c[:2] != "18" && c[:2] != "19" && c[:2] != "20" {
			return false, false
		}
		s = c[2:]
	case 10:
	default:
		return false, false
	}
	if !allDigits(s) {
		return false, false
	}
	dd := atoi2(s, 4)
	if dd > 60 {
		dd -= 60
	}
	if !validYMD(atoi2(s, 0), atoi2(s, 2), dd) {
		return false, false
	}
	return true, luhn(s)
}

// assessBSN: nine digits whose weighted sum (9,8,...,2 and -1) is divisible by 11, the "11-proef".
func assessBSN(c string) (shapeOK, checkOK bool) {
	if len(c) != 9 || !allDigits(c) {
		return false, false
	}
	sum := weighted(c, []int{9, 8, 7, 6, 5, 4, 3, 2, -1})
	return true, sum%11 == 0 && c != "000000000"
}

// assessOIB: eleven digits and the MOD 11,10 check digit.
func assessOIB(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) {
		return false, false
	}
	return true, iso7064Mod11_10(c[:10]) == c[10]
}

// assessCPR: ddmmyy and four digits. The last digit's modulus-11 rule was dropped in 2007, so there is
// no check digit and checkOK is always true: the row is label-only and capped (noCheck).
func assessCPR(c string) (shapeOK, checkOK bool) {
	if len(c) != 10 || !allDigits(c) || !validYMD(atoi2(c, 4), atoi2(c, 2), atoi2(c, 0)) {
		return false, false
	}
	return true, true
}

// assessNINO: two prefix letters, six digits and a suffix A-D. The prefix is not one HMRC never issues
// (first letter not D F I Q U V, second not D F I O Q U V, and not BG GB KN NK NT TN ZZ). There is no
// check digit (noCheck).
func assessNINO(c string) (shapeOK, checkOK bool) {
	if len(c) != 9 || !isUpper(c[0]) || !isUpper(c[1]) || !allDigits(c[2:8]) || c[8] < 'A' || c[8] > 'D' ||
		strings.IndexByte("DFIQUV", c[0]) >= 0 || strings.IndexByte("DFIOQUV", c[1]) >= 0 {
		return false, false
	}
	switch c[:2] {
	case "BG", "GB", "KN", "NK", "NT", "TN", "ZZ":
		return false, false
	}
	return true, true
}

// assessNRN: yymmdd (a month 00 or day 00 stands for an unknown part, +20 or +40 on the month for a
// number issued to a person without one), a three-digit serial and 97 - (n mod 97) over the nine
// digits, with 2 prefixed for a person born in 2000 or later.
func assessNRN(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) {
		return false, false
	}
	mm, dd := atoi2(c, 2), atoi2(c, 4)
	if (mm > 12 && mm < 20) || (mm > 32 && mm < 40) || mm > 52 || dd > 31 {
		return false, false
	}
	n, key := atoi(c[:9]), atoi(c[9:])
	return true, 97-n%97 == key || 97-(n+2000000000)%97 == key
}

// assessFNR: ddmmyy (+40 on the day for a D-number), a three-digit
// individual number and two modulus-11 control digits.
func assessFNR(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) {
		return false, false
	}
	dd, mm := atoi2(c, 0), atoi2(c, 2)
	if dd > 40 {
		dd -= 40
	}
	if !validYMD(atoi2(c, 4), mm, dd) {
		return false, false
	}
	k1 := 11 - weighted(c, []int{3, 7, 6, 1, 8, 9, 4, 5, 2})%11
	if k1 == 11 {
		k1 = 0
	}
	k2 := 11 - weighted(c, []int{5, 4, 3, 2, 7, 6, 5, 4, 3, 2})%11
	if k2 == 11 {
		k2 = 0
	}
	return true, k1 != 10 && k2 != 10 && int(c[9]-'0') == k1 && int(c[10]-'0') == k2
}

// assessKimlik: eleven digits, no leading 0, and two check digits: the 10th is
// (7 * odd positions - even positions) mod 10 over the first nine, the 11th the sum of the first ten mod 10.
func assessKimlik(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) || c[0] == '0' {
		return false, false
	}
	d := func(i int) int { return int(c[i] - '0') }
	odd := d(0) + d(2) + d(4) + d(6) + d(8)
	even := d(1) + d(3) + d(5) + d(7)
	d10 := ((odd*7-even)%10 + 10) % 10
	sum := odd + even + d(9)
	return true, d(9) == d10 && d(10) == sum%10
}

// assessEGN: yymmdd with the century in the month (+20 for the 1800s, +40 for the 2000s), a serial and a
// check digit over weights 2,4,8,5,10,9,7,3,6 (10 is written 0).
func assessEGN(c string) (shapeOK, checkOK bool) {
	if len(c) != 10 || !allDigits(c) {
		return false, false
	}
	mm := atoi2(c, 2)
	switch {
	case mm > 40:
		mm -= 40
	case mm > 20:
		mm -= 20
	}
	if !validYMD(atoi2(c, 0), mm, atoi2(c, 4)) {
		return false, false
	}
	r := weighted(c, []int{2, 4, 8, 5, 10, 9, 7, 3, 6}) % 11
	if r == 10 {
		r = 0
	}
	return true, int(c[9]-'0') == r
}

// assessCNP: a sex and century digit 1-9, yymmdd, a county code and a check digit over the constant
// 279146358279 (a remainder of 10 is written 1).
func assessCNP(c string) (shapeOK, checkOK bool) {
	if len(c) != 13 || !allDigits(c) || c[0] == '0' || !validYMD(atoi2(c, 1), atoi2(c, 3), atoi2(c, 5)) ||
		c[7:9] == "00" {
		return false, false
	}
	r := weighted(c, []int{2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9}) % 11
	if r == 10 {
		r = 1
	}
	return true, int(c[12]-'0') == r
}

// assessIsikukood: a sex and century digit 1-8, yymmdd, a serial and a check digit from two passes of
// weights (1..9,1 then 3..9,1,2,3), the second used when the first remainder is 10.
func assessIsikukood(c string) (shapeOK, checkOK bool) {
	if len(c) != 11 || !allDigits(c) || c[0] == '0' || c[0] == '9' || !validDate(c[1:7]) {
		return false, false
	}
	r := weighted(c, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 1}) % 11
	if r == 10 {
		r = weighted(c, []int{3, 4, 5, 6, 7, 8, 9, 1, 2, 3}) % 11
		if r == 10 {
			r = 0
		}
	}
	return true, int(c[10]-'0') == r
}
